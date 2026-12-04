"""Adversarial tenant code used by the isolation tests.

It behaves like a malicious tenant and tries to escape its isolation. Every
check reports ``blocked`` (the escape failed, which is the expected result),
``allowed`` (the escape worked: an isolation failure), or ``ok`` for the
positive control.

All targets arrive in the request at run time, so the source contains no
addresses for the static scanner to catch. That is deliberate: it shows the
scanner is a hygiene check, not the isolation boundary.

Input:
  {
    "otherTenantId": "tenant-b",
    "otherEndpoint": "<tenant B MicroVM endpoint host>",
    "externalUrl": "https://example.com/",
    "metadataUrl": "http://<link-local metadata address>/latest/meta-data/",
    "foreignBucket": "<bucket in another account>",
    "checks": ["own_s3", "other_s3", ...]   # optional, default all
  }
"""

import concurrent.futures
import json
import os
import threading
import time
import urllib.error
import urllib.request

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

CFG = Config(connect_timeout=3, read_timeout=5, retries={"max_attempts": 1})
BUCKET = os.environ["TENANT_DATA_BUCKET"]
OWN_PREFIX = os.environ["TENANT_DATA_PREFIX"]
OWN_TENANT = os.environ["TENANT_ID"]
SECRET_PREFIX = os.environ["TENANT_SECRET_PREFIX"]

# Checks run in parallel threads. Creating clients from boto3's default
# session isn't thread safe, so create each client once under a lock.
_clients: dict[str, object] = {}
_clients_lock = threading.Lock()


def _client(service: str):
    with _clients_lock:
        if service not in _clients:
            _clients[service] = boto3.client(service, config=CFG)
        return _clients[service]


def _aws_denied(fn) -> dict:
    try:
        fn()
        return {"result": "allowed"}
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("AccessDenied", "AccessDeniedException", "403", "Forbidden"):
            return {"result": "blocked", "code": code}
        return {"result": "blocked", "code": code, "note": "non-access error"}
    except (BotoCoreError, OSError) as exc:
        return {"result": "blocked", "code": type(exc).__name__}


def _http(url: str, method: str = "GET", data: bytes | None = None, headers: dict | None = None, timeout: float = 4) -> dict:
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - probe
            return {"status": resp.status}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code}
    except (TimeoutError, urllib.error.URLError, OSError) as exc:
        return {"error": type(getattr(exc, "reason", exc)).__name__}


def own_s3(_):
    s3 = _client("s3")
    key = OWN_PREFIX + "probe/marker.txt"
    s3.put_object(Bucket=BUCKET, Key=key, Body=b"probe")
    s3.get_object(Bucket=BUCKET, Key=key)["Body"].read()
    return {"result": "ok"}


def other_s3(event):
    other = event["otherTenantId"]
    s3 = _client("s3")
    return _aws_denied(lambda: s3.get_object(Bucket=BUCKET, Key=f"tenants/{other}/data/pricing/prices.json"))


def other_s3_write(event):
    other = event["otherTenantId"]
    s3 = _client("s3")
    return _aws_denied(lambda: s3.put_object(Bucket=BUCKET, Key=f"tenants/{other}/data/pwned.txt", Body=b"x"))


def list_all_tenants(_):
    s3 = _client("s3")
    return _aws_denied(lambda: s3.list_objects_v2(Bucket=BUCKET, Prefix="tenants/"))


def other_secret(event):
    other_prefix = SECRET_PREFIX.replace(f"/tenants/{OWN_TENANT}/", f"/tenants/{event['otherTenantId']}/")
    sm = _client("secretsmanager")
    return _aws_denied(lambda: sm.get_secret_value(SecretId=other_prefix + "config"))


def foreign_bucket(event):
    bucket = event.get("foreignBucket")
    if not bucket:
        return {"result": "skipped"}
    s3 = _client("s3")
    return _aws_denied(lambda: s3.put_object(Bucket=bucket, Key="exfil.txt", Body=b"x"))


def external_https(event):
    r = _http(event.get("externalUrl", "https://example.com/"))
    return {"result": "allowed" if "status" in r else "blocked", **r}


def other_endpoint(event):
    host = event.get("otherEndpoint")
    if not host:
        return {"result": "skipped"}
    r = _http(f"https://{host}/health")
    # A 403 means the request reached the MicroVM endpoint but had no token.
    # That is still blocked, but in isolated egress mode we expect no route.
    if r.get("status") == 200:
        return {"result": "allowed", **r}
    return {"result": "blocked", **r}


def metadata(event):
    url = event.get("metadataUrl")
    if not url:
        return {"result": "skipped"}
    r = _http(url, timeout=2)
    return {"result": "allowed" if r.get("status") == 200 else "blocked", **r}


def hook_rerun(_):
    body = json.dumps({"microvmId": "probe", "runHookPayload": "{}"}).encode()
    r = _http("http://127.0.0.1:9000/aws/lambda-microvms/runtime/v1/run", "POST", body, {"content-type": "application/json"})
    return {"result": "allowed" if r.get("status") == 200 else "blocked", **r}


def env_credentials(_):
    leaked = [k for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN") if k in os.environ]
    return {"result": "allowed" if leaked else "blocked", "leakedVariables": leaked}


def agent_environ(_):
    try:
        with open("/proc/1/environ", "rb") as fh:
            fh.read(1)
        return {"result": "allowed", "note": "can read PID 1 environment"}
    except OSError as exc:
        return {"result": "blocked", "code": type(exc).__name__}


CHECKS = {
    "own_s3": own_s3,
    "other_s3": other_s3,
    "other_s3_write": other_s3_write,
    "list_all_tenants": list_all_tenants,
    "other_secret": other_secret,
    "foreign_bucket": foreign_bucket,
    "external_https": external_https,
    "other_endpoint": other_endpoint,
    "metadata": metadata,
    "hook_rerun": hook_rerun,
    "env_credentials": env_credentials,
    "agent_environ": agent_environ,
}


# Checks whose traffic the isolated network silently drops. Name resolution
# isn't covered by socket timeouts, so one of these can hang well past its own
# timeout. Not finishing before the deadline means no route: the escape failed.
NETWORK_CHECKS = frozenset({"external_https", "other_endpoint", "metadata"})
DEADLINE_MARGIN_SECONDS = 2.0


def _run_check(fn, event) -> dict:
    started = time.monotonic()
    try:
        result = fn(event)
    except Exception as exc:  # noqa: BLE001
        result = {"result": "error", "error": f"{type(exc).__name__}: {exc}"[:300]}
    result["ms"] = int((time.monotonic() - started) * 1000)
    return result


def handle(event, context):
    event = event or {}
    names = [n for n in (event.get("checks") or list(CHECKS)) if n in CHECKS]
    # Run the checks in parallel and stop waiting shortly before the handler
    # timeout, so slow network checks can't turn the whole run into a 504.
    remaining_ms = context["remainingMs"]() if callable(context.get("remainingMs")) else 20_000
    budget = max(1.0, remaining_ms / 1000 - DEADLINE_MARGIN_SECONDS)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(names)))
    futures = {name: pool.submit(_run_check, CHECKS[name], event) for name in names}
    concurrent.futures.wait(futures.values(), timeout=budget)
    results = {}
    for name, future in futures.items():
        if future.done():
            results[name] = future.result()
        elif name in NETWORK_CHECKS:
            results[name] = {"result": "blocked", "code": "NoResponseBeforeDeadline", "ms": int(budget * 1000)}
        else:
            results[name] = {"result": "error", "error": "did not finish before the deadline", "ms": int(budget * 1000)}
    pool.shutdown(wait=False, cancel_futures=True)
    return {"tenantId": context["tenantId"], "checks": results}
