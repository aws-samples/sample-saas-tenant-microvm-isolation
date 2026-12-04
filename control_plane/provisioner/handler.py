"""Provisioner: starts a tenant's MicroVM and records it in the registry.

Invocation sources:

* EventBridge ``TenantCodeApproved`` and ``TenantRotationRequested`` events
  (asynchronous; failures retry and then go to the DLQ).
* The Router, synchronously, with ``{"action": "ensure", "tenantId": ...}``
  when a Basic-tier tenant has no running MicroVM.

Modes:

* ``ensure``: return the current MicroVM if it is live, otherwise start one.
* ``rotate``: always start a new MicroVM, switch the registry to it, and mark
  the old one as draining. The Reconciler terminates it after a grace period.
  Used for new code versions, tier changes, image updates, and the 8-hour
  maximum lifetime.
"""

import hashlib
import json
import os
import time
import uuid

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from saas_shared import events, metrics, microvms, naming, registry, tenant_ids, tiers

ENSURE = "ensure"
ROTATE = "rotate"
RUN_HOOK_PAYLOAD_LIMIT = 4096  # API model limit; the guide says 16 KB. Keep to the lower one.

_s3 = None
_logs = None


def _s3_client():
    global _s3
    if _s3 is None:
        region = os.environ.get("AWS_REGION", "us-east-1")
        _s3 = boto3.client(
            "s3",
            region_name=region,
            endpoint_url=f"https://s3.{region}.amazonaws.com",
            config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"}),
        )
    return _s3


def _logs_client():
    global _logs
    if _logs is None:
        _logs = boto3.client("logs")
    return _logs


def _env_int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def ensure_log_group(tenant_id: str) -> str:
    name = naming.log_group(tenant_id)
    try:
        kwargs = {"logGroupName": name, "tags": {"tenantId": tenant_id}}
        if os.environ.get("LOGS_KMS_KEY_ARN"):
            kwargs["kmsKeyId"] = os.environ["LOGS_KMS_KEY_ARN"]
        _logs_client().create_log_group(**kwargs)
        _logs_client().put_retention_policy(logGroupName=name, retentionInDays=_env_int("LOG_RETENTION_DAYS", 30))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
    return name


def build_run_hook_payload(item: dict, generation: int) -> str:
    tenant_id = item["tenantId"]
    version = item["approvedVersion"]
    url = _s3_client().generate_presigned_url(
        "get_object",
        Params={"Bucket": os.environ["CODE_BUCKET"], "Key": naming.code_approved_key(tenant_id, version)},
        ExpiresIn=_env_int("CODE_URL_TTL_SECONDS", 900),
    )
    payload = json.dumps(
        {
            "v": 1,
            "tenantId": tenant_id,
            "tier": item["tier"],
            "codeVersion": version,
            "codeSha256": item["approvedSha256"],
            "codeUrl": url,
            "generation": generation,
            "dataBucket": os.environ["DATA_BUCKET"],
            "secretPrefix": naming.secret_prefix(tenant_id),
            "region": os.environ.get("AWS_REGION", "us-east-1"),
        },
        separators=(",", ":"),
    )
    if len(payload) > RUN_HOOK_PAYLOAD_LIMIT:
        raise ValueError(f"runHookPayload is {len(payload)} bytes, limit {RUN_HOOK_PAYLOAD_LIMIT}")
    return payload


def _is_live(microvm_id: str | None) -> bool:
    if not microvm_id:
        return False
    try:
        return microvms.get_microvm(microvm_id).get("state") in microvms.LIVE_STATES
    except microvms.client().exceptions.ResourceNotFoundException:
        return False


def _health_check(tenant_id: str, microvm_id: str, endpoint: str) -> None:
    token = microvms.auth_token(microvm_id, _env_int("AUTH_TOKEN_MINUTES", 5))
    last = None
    for _ in range(5):
        resp = microvms.call_endpoint(endpoint, "/health", token, timeout=5)
        if resp.status == 200:
            body = resp.json()
            if body.get("tenantId") != tenant_id or body.get("status") != "ready":
                raise RuntimeError("health check returned wrong tenant or not ready")
            return
        last = resp.status
        time.sleep(1)
    raise RuntimeError(f"health check failed with HTTP {last}")


def _active_result(item: dict) -> dict:
    return {"status": "ACTIVE", "microvmId": item["microvmId"], "endpoint": item["endpoint"], "generation": item.get("generation", 0)}


def _wait_for_other_provisioner(tenant_id: str, seconds: float) -> dict:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        time.sleep(1)
        item = registry.get(tenant_id)
        if item and item.get("state") == registry.ACTIVE and item.get("microvmId") and not item.get("leaseOwner"):
            return _active_result(item)
    return {"status": "BUSY"}


def provision(tenant_id: str, mode: str, request_id: str, reason: str = "") -> dict:
    tenant_ids.require(tenant_id)
    item = registry.get(tenant_id)
    if item is None or item.get("state") in registry.BLOCKED_STATES:
        return {"status": "SKIPPED", "reason": "tenant not provisionable"}
    if item.get("codeStatus") != registry.CODE_APPROVED or not item.get("approvedVersion"):
        return {"status": "SKIPPED", "reason": "no approved code"}

    if mode == ENSURE and item.get("state") == registry.ACTIVE and _is_live(item.get("microvmId")):
        return _active_result(item)

    owner = request_id or str(uuid.uuid4())
    lease_seconds = _env_int("LEASE_SECONDS", 120)
    try:
        item = registry.acquire_lease(tenant_id, owner, lease_seconds)
    except registry.ConditionFailed:
        if mode == ENSURE:
            return _wait_for_other_provisioner(tenant_id, _env_int("ENSURE_WAIT_SECONDS", 15))
        # A rotation is already running; this event's work is covered by it.
        return {"status": "BUSY"}

    started = time.monotonic()
    new_vm_id = None
    try:
        if mode == ENSURE and item.get("state") == registry.ACTIVE and _is_live(item.get("microvmId")):
            registry.release_lease(tenant_id, owner)
            return _active_result(item)

        tier = tiers.get(item["tier"])
        image_arn = tier["imageArn"]
        image_version = microvms.latest_active_image_version(image_arn)
        generation = int(item.get("generation", 0))
        payload = build_run_hook_payload(item, generation + 1)
        log_group = ensure_log_group(tenant_id)

        token_seed = f"{tenant_id}:{generation + 1}:{owner}:{uuid.uuid4()}"
        resp = microvms.run_microvm(
            image_arn=image_arn,
            image_version=image_version,
            execution_role_arn=os.environ["MICROVM_EXECUTION_ROLE_ARN"],
            egress_connector_arn=os.environ.get("EGRESS_CONNECTOR_ARN") or None,
            idle_policy=tiers.idle_policy(item["tier"]),
            max_duration_seconds=_env_int("MAX_DURATION_SECONDS", 28800),
            log_group=log_group,
            run_hook_payload=payload,
            client_token=hashlib.sha256(token_seed.encode()).hexdigest()[:64],
        )
        new_vm_id = resp["microvmId"]
        vm = microvms.wait_until_running(new_vm_id, _env_int("RUN_TIMEOUT_SECONDS", 45))
        endpoint = vm.get("endpoint") or resp["endpoint"]
        _health_check(tenant_id, new_vm_id, endpoint)

        old_vm = item.get("microvmId")
        stale_draining = item.get("drainingMicrovmId")
        if stale_draining and stale_draining != old_vm:
            microvms.terminate(stale_draining)

        started_at = int(time.time())
        updated = registry.activate(
            tenant_id,
            expected_generation=generation,
            owner=owner,
            vm={
                "microvmId": new_vm_id,
                "endpoint": endpoint,
                "imageArn": image_arn,
                "imageVersion": vm.get("imageVersion") or image_version or "",
                "codeVersion": item["approvedVersion"],
                "runningTier": item["tier"],
                "startedAt": started_at,
                "expiresAt": started_at + _env_int("MAX_DURATION_SECONDS", 28800),
            },
            draining_microvm_id=old_vm if old_vm and old_vm != new_vm_id else None,
        )
        elapsed_ms = (time.monotonic() - started) * 1000
        metrics.emit({"ProvisionMs": elapsed_ms, "Provisioned": 1}, {"Tier": item["tier"]}, tenantId=tenant_id, mode=mode, reason=reason)
        events.publish(events.TENANT_PROVISIONED, {"tenantId": tenant_id, "microvmId": new_vm_id, "mode": mode, "reason": reason})
        return _active_result(updated)
    except Exception as exc:
        if new_vm_id:
            microvms.terminate(new_vm_id)
        quota = isinstance(exc, ClientError) and exc.response["Error"]["Code"] in ("ServiceQuotaExceededException", "InsufficientCapacityException")
        registry.record_error(tenant_id, f"{type(exc).__name__}: {exc}", owner=owner)
        metrics.emit({"ProvisionFailed": 1, "QuotaExceeded": 1 if quota else 0}, {"Tier": item.get("tier", "unknown")}, tenantId=tenant_id, mode=mode)
        try:
            events.publish(events.TENANT_PROVISIONING_FAILED, {"tenantId": tenant_id, "mode": mode, "error": type(exc).__name__})
        except Exception as publish_exc:  # noqa: BLE001 - never hide the original error
            print(f"could not publish failure event: {type(publish_exc).__name__}")
        if quota:
            return {"status": "FAILED", "reason": "capacity"}
        raise


def handler(event, context):
    request_id = getattr(context, "aws_request_id", "") or str(uuid.uuid4())
    if "detail-type" in event:
        # New code, tier change, image update, or expiry: always start a fresh
        # MicroVM. Code inside a running MicroVM never changes.
        detail = event.get("detail") or {}
        return provision(detail["tenantId"], ROTATE, request_id, reason=detail.get("reason") or event["detail-type"])
    action = event.get("action")
    if action not in (ENSURE, ROTATE):
        raise ValueError("unsupported action")
    return provision(event["tenantId"], action, request_id, reason=event.get("reason", "direct"))
