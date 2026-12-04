"""Router: ``POST /tenants/{tenantId}/run``.

Authorizes the caller for the tenant, finds the tenant's MicroVM in the
registry, and forwards the request with:

* a MicroVM auth token scoped to port 8080 (the platform enforces it), and
* short-lived tenant credentials tagged ``tenantId=<id>`` (ABAC).

Every failure returns an error. The Router never falls back to another
tenant's MicroVM or to a shared runtime.
"""

import json
import os
import time
import urllib.error
import uuid

import boto3
from botocore.config import Config
from botocore.exceptions import ConnectTimeoutError, ReadTimeoutError

from saas_shared import claims, events, metrics, microvms, registry, responses, tenant_credentials

ALLOWED_GROUPS = (claims.TENANT_USER, claims.TENANT_ADMIN)
MAX_BODY_BYTES = int(os.environ.get("MAX_BODY_BYTES", 262_144))
ENSURE_TIMEOUT_SECONDS = int(os.environ.get("ENSURE_TIMEOUT_SECONDS", 20))

_lambda = None


def _lambda_client():
    global _lambda
    if _lambda is None:
        # Stop waiting well inside the Router's 29-second timeout, and never
        # retry: a retried Invoke would start a second provisioning run.
        _lambda = boto3.client(
            "lambda",
            config=Config(read_timeout=ENSURE_TIMEOUT_SECONDS, connect_timeout=3, retries={"total_max_attempts": 1}),
        )
    return _lambda


def _ensure_microvm(tenant_id: str) -> dict | None:
    """Ask the Provisioner to start a MicroVM for a Basic-tier tenant.

    Returns ``None`` if the MicroVM isn't ready within the cold-start budget.
    The Provisioner keeps running after the Router stops waiting, so the
    caller's retry (503 with Retry-After) finds the tenant ACTIVE.
    """
    try:
        resp = _lambda_client().invoke(
            FunctionName=os.environ["PROVISIONER_FUNCTION"],
            InvocationType="RequestResponse",
            Payload=json.dumps({"action": "ensure", "tenantId": tenant_id, "reason": "router-cold-start"}).encode(),
        )
    except ReadTimeoutError, ConnectTimeoutError:
        metrics.emit({"RouterColdStartTimeout": 1}, {"Tier": "basic"}, tenantId=tenant_id)
        return None
    if resp.get("FunctionError"):
        return None
    result = json.loads(resp["Payload"].read() or b"{}")
    return result if result.get("status") == "ACTIVE" else None


def _target(tenant_id: str, item: dict) -> tuple[dict | None, dict | None]:
    """Return ``(target, error_response)`` for the tenant's live MicroVM."""
    if item.get("state") == registry.ACTIVE and item.get("microvmId") and item.get("endpoint"):
        return {"microvmId": item["microvmId"], "endpoint": item["endpoint"], "tier": item.get("tier")}, None
    if item.get("tier") == "basic":
        result = _ensure_microvm(tenant_id)
        if result:
            return {"microvmId": result["microvmId"], "endpoint": result["endpoint"], "tier": "basic"}, None
        return None, responses.error(503, "unavailable", headers={"retry-after": "5"})
    # Premium tenants should never be cold. Ask for a rotation and tell the
    # caller to retry; the alarm on PremiumColdRequest flags the gap.
    events.publish(events.TENANT_ROTATION_REQUESTED, {"tenantId": tenant_id, "reason": "premium-cold"})
    metrics.emit({"PremiumColdRequest": 1}, {"Tier": item.get("tier", "")}, tenantId=tenant_id)
    return None, responses.error(503, "unavailable", headers={"retry-after": "10"})


def _forward(target: dict, envelope: dict, timeout: float) -> microvms.EndpointResponse:
    token = microvms.auth_token(target["microvmId"], int(os.environ.get("AUTH_TOKEN_MINUTES", 5)))
    return microvms.call_endpoint(target["endpoint"], "/invoke", token, method="POST", payload=envelope, timeout=timeout)


def handler(event, context):
    started = time.monotonic()
    request_id = getattr(context, "aws_request_id", None) or str(uuid.uuid4())
    caller, tenant_id, err = claims.authorize_tenant_route(event, ALLOWED_GROUPS)
    if err:
        metrics.emit({"RouterDenied": 1}, {"Route": "run"})
        return responses.error(403, err, request_id)

    try:
        body = responses.parse_json_body(event, MAX_BODY_BYTES)
    except ValueError, json.JSONDecodeError:
        return responses.error(400, "bad_request", request_id)

    item = registry.get(tenant_id)
    if item is None or item.get("state") in registry.BLOCKED_STATES:
        return responses.error(403, "forbidden", request_id)
    if item.get("codeStatus") != registry.CODE_APPROVED and not item.get("microvmId"):
        return responses.error(409, "conflict", request_id)

    target, error_resp = _target(tenant_id, item)
    if error_resp:
        return error_resp

    envelope = {
        "v": 1,
        "tenantId": tenant_id,
        "requestId": request_id,
        "credentials": tenant_credentials.for_tenant(tenant_id, int(os.environ.get("TENANT_CREDENTIAL_SECONDS", 900))),
        "input": body,
    }
    # Stay inside the 30-second HTTP API limit, even after a cold-start
    # provisioning call used part of the budget.
    timeout = float(os.environ.get("MICROVM_TIMEOUT_SECONDS", 25))
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    if remaining:
        timeout = min(timeout, remaining() / 1000 - 1.5)
    if timeout < 2:
        return responses.error(503, "unavailable", request_id, headers={"retry-after": "2"})

    try:
        resp = _forward(target, envelope, timeout)
        if resp.status in (403, 502):
            # The token may be stale, or a rotation may have replaced the
            # MicroVM between our read and the call. Re-read once and retry.
            microvms.forget_token(target["microvmId"])
            fresh = registry.get(tenant_id)
            if fresh is None or fresh.get("state") in registry.BLOCKED_STATES:
                return responses.error(403, "forbidden", request_id)
            target, error_resp = _target(tenant_id, fresh)
            if error_resp:
                return error_resp
            resp = _forward(target, envelope, timeout)
    except TimeoutError:
        metrics.emit({"RouterTimeout": 1}, {"Tier": target.get("tier") or ""}, tenantId=tenant_id)
        return responses.error(504, "timeout", request_id)
    except urllib.error.URLError:
        return responses.error(503, "unavailable", request_id, headers={"retry-after": "5"})

    elapsed_ms = (time.monotonic() - started) * 1000
    tier = target.get("tier") or ""
    registry.touch_last_active(tenant_id, int(time.time()))

    if resp.status != 200:
        metrics.emit({"RouterUpstreamError": 1, "RouterLatencyMs": elapsed_ms}, {"TenantId": tenant_id, "Tier": tier})
        try:
            detail = resp.json()
        except ValueError, json.JSONDecodeError:
            detail = {}
        body = {"error": "upstream_error", "message": "The tenant runtime returned an error.", "requestId": request_id}
        if isinstance(detail, dict) and detail.get("error"):
            # The error comes from this tenant's own code, so it is safe to
            # return to this tenant. Truncate to keep responses bounded.
            body["detail"] = str(detail["error"])[:1000]
        status = 504 if resp.status == 504 else 502
        return responses.json_response(status, body)

    metrics.emit({"RouterRequests": 1, "RouterLatencyMs": elapsed_ms}, {"TenantId": tenant_id, "Tier": tier})
    result = resp.json()
    return responses.json_response(200, {"requestId": request_id, "result": result.get("result")})
