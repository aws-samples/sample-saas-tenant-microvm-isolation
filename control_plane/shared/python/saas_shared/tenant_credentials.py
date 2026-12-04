"""Vend short-lived, tenant-scoped AWS credentials (ABAC).

The Router assumes ``TenantAccessRole`` with the session tag
``tenantId=<id>``. The role's policies use ``${aws:PrincipalTag/tenantId}`` in
resource ARNs, so the credentials can reach only that tenant's S3 prefix and
secrets. This runs in the trusted control plane, never inside a MicroVM:
code in the MicroVM could otherwise ask for any tenant's tag.
"""

import os
import time

import boto3

from saas_shared import tenant_ids

_sts = None
_cache: dict[str, tuple[dict, float]] = {}


def _client():
    global _sts
    if _sts is None:
        region = os.environ.get("AWS_REGION", "us-east-1")
        _sts = boto3.client("sts", region_name=region, endpoint_url=f"https://sts.{region}.amazonaws.com")
    return _sts


def for_tenant(tenant_id: str, duration_seconds: int = 900, refresh_margin_seconds: int = 120) -> dict:
    tenant_ids.require(tenant_id)
    cached = _cache.get(tenant_id)
    now = time.time()
    if cached and cached[1] - refresh_margin_seconds > now:
        return cached[0]
    resp = _client().assume_role(
        RoleArn=os.environ["TENANT_ACCESS_ROLE_ARN"],
        RoleSessionName=f"tenant-{tenant_id}"[:64],
        DurationSeconds=duration_seconds,
        Tags=[{"Key": "tenantId", "Value": tenant_id}],
    )
    c = resp["Credentials"]
    creds = {
        "AccessKeyId": c["AccessKeyId"],
        "SecretAccessKey": c["SecretAccessKey"],
        "Token": c["SessionToken"],
        "Expiration": c["Expiration"].isoformat(),
    }
    _cache[tenant_id] = (creds, c["Expiration"].timestamp())
    return creds


def clear_cache() -> None:
    _cache.clear()
