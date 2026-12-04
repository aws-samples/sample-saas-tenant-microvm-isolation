"""Tenant-facing admin routes.

* ``POST /tenants/{tenantId}/code-uploads``: returns a presigned S3 POST for a
  new code bundle. The policy fixes the key, the size range, and the declared
  SHA-256, so the scanner can check the uploaded bytes against it.
* ``GET /tenants/{tenantId}/status``: tier, lifecycle state, and code status.

Both require the ``tenant-admin`` group and a ``tenantId`` claim equal to the
path parameter.
"""

import os
import re
import uuid

import boto3
from botocore.config import Config

from saas_shared import claims, naming, registry, responses

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_s3 = None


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


def create_upload(tenant_id: str, body: dict) -> dict:
    sha = str(body.get("sha256", "")).lower()
    size = body.get("sizeBytes")
    max_bytes = int(os.environ.get("MAX_CODE_BUNDLE_BYTES", 50 * 1024 * 1024))
    if not SHA256_RE.fullmatch(sha) or not isinstance(size, int) or not 0 < size <= max_bytes:
        return responses.error(400, "bad_request")
    item = registry.get(tenant_id)
    if item is None or item.get("state") in registry.BLOCKED_STATES:
        return responses.error(403, "forbidden")

    upload_id = uuid.uuid4().hex
    key = f"{naming.code_upload_prefix(tenant_id)}{upload_id}.zip"
    post = _s3_client().generate_presigned_post(
        Bucket=os.environ["CODE_BUCKET"],
        Key=key,
        Fields={"x-amz-meta-declared-sha256": sha},
        Conditions=[
            ["content-length-range", size, size],
            {"x-amz-meta-declared-sha256": sha},
        ],
        ExpiresIn=int(os.environ.get("UPLOAD_URL_TTL_SECONDS", 900)),
    )
    return responses.json_response(201, {"uploadId": upload_id, "url": post["url"], "fields": post["fields"]})


def get_status(tenant_id: str) -> dict:
    item = registry.get(tenant_id)
    if item is None or item.get("state") == registry.OFFBOARDED:
        return responses.error(403, "forbidden")
    public = {k: item.get(k) for k in ("tenantId", "tier", "state", "codeStatus", "approvedVersion", "codeVersion", "lastActive", "expiresAt")}
    # The last rejection stays visible even when an earlier approved version
    # keeps running (codeStatus is then APPROVED).
    if item.get("lastRejection"):
        public["rejection"] = item["lastRejection"]
    return responses.json_response(200, public)


def handler(event, context):
    _, tenant_id, err = claims.authorize_tenant_route(event, (claims.TENANT_ADMIN,))
    if err:
        return responses.error(403, err)
    route = event.get("routeKey", "")
    if route == "POST /tenants/{tenantId}/code-uploads":
        try:
            body = responses.parse_json_body(event, 16_384)
        except ValueError:
            return responses.error(400, "bad_request")
        if not isinstance(body, dict):
            return responses.error(400, "bad_request")
        return create_upload(tenant_id, body)
    if route == "GET /tenants/{tenantId}/status":
        return get_status(tenant_id)
    return responses.error(404, "not_found")
