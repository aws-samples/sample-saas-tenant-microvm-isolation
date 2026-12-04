"""Scan workflow last step: record the verdict and publish the lifecycle event.

On approval the bundle is copied to ``tenants/{id}/code/approved/{version}.zip``
(the only prefix the Provisioner presigns), the registry gets the new
``approvedVersion`` and SHA-256, and ``TenantCodeApproved`` starts a rotation.
"""

import json
import os
import time

import boto3

from saas_shared import events, naming, registry, tenant_ids


def _read_report(bucket: str, key: str | None) -> dict:
    if not key:
        return {"passed": False, "summary": "scan report missing"}
    try:
        body = boto3.client("s3").get_object(Bucket=bucket, Key=key)["Body"].read()
        return json.loads(body)
    except Exception:  # noqa: BLE001 - any read problem means the scan did not pass
        return {"passed": False, "summary": "scan report unreadable"}


def handler(event, context):
    validation = event["validation"]
    tenant_id = validation.get("tenantId")
    if not tenant_ids.is_valid(tenant_id) or validation.get("skipRecord"):
        return {"recorded": False}
    bucket = validation["bucket"]
    upload_id = validation["uploadId"]

    reasons = list(validation.get("reasons") or [])
    report_key = None
    if validation.get("valid"):
        report_key = naming.code_report_key(tenant_id, upload_id)
        report = _read_report(bucket, report_key)
        if not report.get("passed"):
            reasons.append(report.get("summary") or "security scan failed")
    if event.get("scanError"):
        reasons.append("security scan did not complete")

    if reasons:
        registry.set_fields(
            tenant_id,
            {
                "codeStatus": registry.CODE_REJECTED,
                "lastRejection": {"uploadId": upload_id, "reasons": reasons[:20], "reportKey": report_key, "at": int(time.time())},
            },
            removes=("pendingUploadKey",),
        )
        # Keep the previously approved version running, if there is one.
        item = registry.get(tenant_id) or {}
        if item.get("approvedVersion"):
            registry.set_fields(tenant_id, {"codeStatus": registry.CODE_APPROVED})
        events.publish(events.TENANT_CODE_REJECTED, {"tenantId": tenant_id, "uploadId": upload_id, "reasons": reasons[:5]})
        return {"recorded": True, "approved": False, "reasons": reasons}

    version = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + upload_id[:8]
    copy_source = {"Bucket": bucket, "Key": validation["key"]}
    if validation.get("versionId"):
        copy_source["VersionId"] = validation["versionId"]
    boto3.client("s3").copy_object(
        Bucket=bucket,
        Key=naming.code_approved_key(tenant_id, version),
        CopySource=copy_source,
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=os.environ["KMS_KEY_ARN"],
        MetadataDirective="REPLACE",
        Metadata={"sha256": validation["sha256"], "upload-id": upload_id},
    )
    registry.set_fields(
        tenant_id,
        {"codeStatus": registry.CODE_APPROVED, "approvedVersion": version, "approvedSha256": validation["sha256"]},
        removes=("pendingUploadKey", "lastRejection"),
    )
    events.publish(events.TENANT_CODE_APPROVED, {"tenantId": tenant_id, "version": version, "reason": "code-approved"})
    return {"recorded": True, "approved": True, "version": version}
