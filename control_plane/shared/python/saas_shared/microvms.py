"""Wrapper around the ``lambda-microvms`` API and MicroVM endpoint calls."""

import json
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

import boto3
from botocore.config import Config

APP_PORT = 8080  # Tokens are only ever scoped to this port. Hooks listen on 9000.

RUNNING = "RUNNING"
PENDING = "PENDING"
SUSPENDING = "SUSPENDING"
SUSPENDED = "SUSPENDED"
TERMINATING = "TERMINATING"
TERMINATED = "TERMINATED"
LIVE_STATES = frozenset({PENDING, RUNNING, SUSPENDING, SUSPENDED})

_client = None
_token_cache: dict[str, tuple[str, float]] = {}
_ssl_context = ssl.create_default_context()


def client():
    global _client
    if _client is None:
        _client = boto3.client(
            "lambda-microvms",
            config=Config(retries={"max_attempts": 5, "mode": "adaptive"}, connect_timeout=5, read_timeout=20),
        )
    return _client


def network_connector_arn(name: str) -> str:
    region = os.environ.get("AWS_REGION", "us-east-1")
    return f"arn:aws:lambda:{region}:aws:network-connector:aws-network-connector:{name}"


def run_microvm(
    *,
    image_arn: str,
    image_version: str | None,
    execution_role_arn: str,
    egress_connector_arn: str | None,
    idle_policy: dict,
    max_duration_seconds: int,
    log_group: str,
    run_hook_payload: str,
    client_token: str,
) -> dict:
    params = {
        "imageIdentifier": image_arn,
        "executionRoleArn": execution_role_arn,
        "ingressNetworkConnectors": [network_connector_arn("HTTP_INGRESS")],
        "idlePolicy": idle_policy,
        "maximumDurationInSeconds": max_duration_seconds,
        "logging": {"cloudWatch": {"logGroup": log_group}},
        "runHookPayload": run_hook_payload,
        "clientToken": client_token,
    }
    if image_version:
        params["imageVersion"] = image_version
    if egress_connector_arn:
        params["egressNetworkConnectors"] = [egress_connector_arn]
    return client().run_microvm(**params)


def get_microvm(microvm_id: str) -> dict:
    return client().get_microvm(microvmIdentifier=microvm_id)


def wait_until_running(microvm_id: str, timeout_seconds: float = 45.0) -> dict:
    deadline = time.monotonic() + timeout_seconds
    delay = 0.5
    while True:
        vm = get_microvm(microvm_id)
        state = vm.get("state")
        if state == RUNNING:
            return vm
        if state in (TERMINATING, TERMINATED):
            raise RuntimeError(f"MicroVM {microvm_id} entered {state}: {vm.get('stateReason', 'no reason given')}")
        if time.monotonic() + delay > deadline:
            raise TimeoutError(f"MicroVM {microvm_id} not RUNNING after {timeout_seconds}s (state {state})")
        time.sleep(delay)
        delay = min(delay * 1.5, 3.0)


def terminate(microvm_id: str) -> bool:
    """Terminate a MicroVM. Returns False if it no longer exists."""
    c = client()
    try:
        c.terminate_microvm(microvmIdentifier=microvm_id)
        return True
    except c.exceptions.ResourceNotFoundException:
        return False
    except c.exceptions.ConflictException:
        # Already terminating.
        return True
    finally:
        _token_cache.pop(microvm_id, None)


def list_microvms(image_arn: str) -> list[dict]:
    items: list[dict] = []
    kwargs = {"imageIdentifier": image_arn}
    while True:
        resp = client().list_microvms(**kwargs)
        items.extend(resp.get("items", []))
        token = resp.get("nextToken")
        if not token:
            return items
        kwargs["nextToken"] = token


def latest_active_image_version(image_arn: str) -> str | None:
    return client().get_microvm_image(imageIdentifier=image_arn).get("latestActiveImageVersion")


def auth_token(microvm_id: str, minutes: int, refresh_margin_seconds: int = 60) -> str:
    """Return a cached auth token for port 8080, minting one if needed."""
    cached = _token_cache.get(microvm_id)
    now = time.time()
    if cached and cached[1] - refresh_margin_seconds > now:
        return cached[0]
    resp = client().create_microvm_auth_token(
        microvmIdentifier=microvm_id,
        expirationInMinutes=minutes,
        allowedPorts=[{"port": APP_PORT}],
    )
    token = resp["authToken"]["X-aws-proxy-auth"]
    _token_cache[microvm_id] = (token, now + minutes * 60)
    return token


def forget_token(microvm_id: str) -> None:
    _token_cache.pop(microvm_id, None)


def endpoint_url(endpoint: str, path: str) -> str:
    host = endpoint.removeprefix("https://").removeprefix("http://").rstrip("/")
    return f"https://{host}{path}"


@dataclass
class EndpointResponse:
    status: int
    body: bytes

    def json(self):
        return json.loads(self.body or b"{}")


def call_endpoint(endpoint: str, path: str, token: str, *, method: str = "GET", payload: dict | None = None, timeout: float = 25.0) -> EndpointResponse:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        endpoint_url(endpoint, path),
        data=data,
        method=method,
        headers={
            "X-aws-proxy-auth": token,
            "X-aws-proxy-port": str(APP_PORT),
            "content-type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context) as resp:  # nosec B310 - https only
            return EndpointResponse(resp.status, resp.read())
    except urllib.error.HTTPError as exc:
        return EndpointResponse(exc.code, exc.read() or b"")
