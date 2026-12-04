"""Offboarding task handler, called by the offboarding Step Functions workflow.

The workflow calls this function once per step with ``{"step": ..., "tenantId": ...}``.
Each step is idempotent, so Step Functions retries are safe. ``purge_s3``
deletes in batches and returns ``{"more": true}`` until the prefixes are empty.

Before this workflow starts, the tenant admin API sets the tenant to
OFFBOARDING, so the Router already rejects every request for the tenant.
"""

import os
import time

import boto3
from botocore.exceptions import ClientError

from saas_shared import events, microvms, naming, registry, tenant_ids

BATCH_LIMIT = 5000


def _terminate_microvms(tenant_id: str) -> dict:
    item = registry.get(tenant_id) or {}
    terminated = []
    for vm_id in (item.get("microvmId"), item.get("drainingMicrovmId")):
        if vm_id and microvms.terminate(vm_id):
            terminated.append(vm_id)
    registry.set_fields(
        tenant_id,
        {},
        removes=("microvmId", "endpoint", "drainingMicrovmId", "drainingSince", "expiresAt", "startedAt"),
    )
    return {"terminated": terminated}


def _purge_prefix(s3, bucket: str, prefix: str, budget: int) -> tuple[int, bool]:
    deleted = 0
    paginator = s3.get_paginator("list_object_versions")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix, PaginationConfig={"PageSize": 1000}):
        objects = [{"Key": v["Key"], "VersionId": v["VersionId"]} for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if not objects:
            continue
        s3.delete_objects(Bucket=bucket, Delete={"Objects": objects, "Quiet": True})
        deleted += len(objects)
        if deleted >= budget:
            return deleted, True
    return deleted, False


def _purge_s3(tenant_id: str) -> dict:
    s3 = boto3.client("s3")
    total = 0
    more = False
    for bucket in (os.environ["CODE_BUCKET"], os.environ["DATA_BUCKET"]):
        count, has_more = _purge_prefix(s3, bucket, f"tenants/{tenant_id}/", BATCH_LIMIT - total)
        total += count
        if has_more:
            more = True
            break
    return {"deleted": total, "more": more}


def _delete_secrets(tenant_id: str) -> dict:
    sm = boto3.client("secretsmanager")
    prefix = naming.secret_prefix(tenant_id)
    deleted = []
    paginator = sm.get_paginator("list_secrets")
    for page in paginator.paginate(Filters=[{"Key": "name", "Values": [prefix]}]):
        for secret in page.get("SecretList", []):
            if not secret["Name"].startswith(prefix):
                continue
            try:
                sm.delete_secret(SecretId=secret["ARN"], RecoveryWindowInDays=int(os.environ.get("SECRET_RECOVERY_DAYS", 7)))
                deleted.append(secret["Name"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "InvalidRequestException"):
                    raise
    return {"scheduledForDeletion": deleted}


def _delete_log_group(tenant_id: str) -> dict:
    logs = boto3.client("logs")
    try:
        logs.delete_log_group(logGroupName=naming.log_group(tenant_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return {"logGroup": naming.log_group(tenant_id)}


def _disable_users(tenant_id: str) -> dict:
    # ListUsers can't filter on custom attributes, so page through the pool.
    # Fine for a sample; a large pool would use a tenant-to-user index instead.
    cognito = boto3.client("cognito-idp")
    pool = os.environ["USER_POOL_ID"]
    disabled = []
    paginator = cognito.get_paginator("list_users")
    for page in paginator.paginate(UserPoolId=pool):
        for user in page.get("Users", []):
            attrs = {a["Name"]: a["Value"] for a in user.get("Attributes", [])}
            if attrs.get("custom:tenantId") == tenant_id and user.get("Enabled", True):
                cognito.admin_disable_user(UserPoolId=pool, Username=user["Username"])
                cognito.admin_user_global_sign_out(UserPoolId=pool, Username=user["Username"])
                disabled.append(user["Username"])
    return {"disabledUsers": len(disabled)}


def _finalize(tenant_id: str) -> dict:
    keep = {"tenantId", "tier", "state", "createdAt", "offboardingStartedAt", "generation"}
    item = registry.get(tenant_id) or {}
    removes = tuple(k for k in item if k not in keep)
    registry.set_fields(tenant_id, {"state": registry.OFFBOARDED, "offboardedAt": int(time.time())}, removes=removes)
    events.publish(events.TENANT_OFFBOARDED, {"tenantId": tenant_id})
    return {"state": registry.OFFBOARDED}


STEPS = {
    "terminate_microvms": _terminate_microvms,
    "purge_s3": _purge_s3,
    "delete_secrets": _delete_secrets,
    "delete_log_group": _delete_log_group,
    "disable_users": _disable_users,
    "finalize": _finalize,
}


def handler(event, context):
    tenant_id = tenant_ids.require(event.get("tenantId"))
    item = registry.get(tenant_id)
    if item is None or item.get("state") not in (registry.OFFBOARDING, registry.OFFBOARDED):
        raise RuntimeError("tenant is not offboarding")
    step = event.get("step")
    if step not in STEPS:
        raise ValueError("unknown step")
    return STEPS[step](tenant_id)
