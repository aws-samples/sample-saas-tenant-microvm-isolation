"""Scan workflow step 1: validate an uploaded tenant code bundle.

Input is the ``detail`` of an S3 ``Object Created`` EventBridge event. The
function never runs or imports the uploaded code. It checks:

* the key is ``tenants/{tenantId}/code/uploads/{uploadId}.zip`` with a valid tenant
* the tenant exists and is not suspended or offboarding
* the bytes match the SHA-256 declared when the upload URL was issued
* zip structure: file count, total uncompressed size, no absolute paths,
  no ``..`` segments, no symlinks, no duplicate names
* ``manifest.json`` at the root with a supported runtime and entrypoint
"""

import hashlib
import json
import os
import re
import stat
import tempfile
import zipfile

import boto3

from saas_shared import naming, registry, tenant_ids

KEY_RE = re.compile(r"^tenants/(?P<tenant>[^/]+)/code/uploads/(?P<upload>[0-9a-f]{32})\.zip$")
ENTRYPOINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\.[A-Za-z_][A-Za-z0-9_]*$")
SUPPORTED_RUNTIMES = {"python3.14"}


def _limits() -> dict:
    return {
        "max_bytes": int(os.environ.get("MAX_CODE_BUNDLE_BYTES", 50 * 1024 * 1024)),
        "max_files": int(os.environ.get("MAX_CODE_FILES", 2000)),
        "max_uncompressed": int(os.environ.get("MAX_UNCOMPRESSED_BYTES", 200 * 1024 * 1024)),
        "max_timeout": int(os.environ.get("MAX_HANDLER_TIMEOUT_SECONDS", 20)),
    }


def check_zip(path: str, limits: dict) -> tuple[list[str], dict | None]:
    """Return ``(reasons, manifest)``. An empty reasons list means the zip passed."""
    reasons: list[str] = []
    manifest = None
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        return ["not a valid zip archive"], None
    with zf:
        infos = zf.infolist()
        if len(infos) > limits["max_files"]:
            reasons.append(f"too many files ({len(infos)} > {limits['max_files']})")
        total = sum(i.file_size for i in infos)
        if total > limits["max_uncompressed"]:
            reasons.append("uncompressed size exceeds limit")
        seen: set[str] = set()
        for info in infos:
            name = info.filename
            parts = name.replace("\\", "/").split("/")
            if name.startswith("/") or "\\" in name or ".." in parts or re.match(r"^[A-Za-z]:", name):
                reasons.append(f"unsafe path: {name[:100]}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                reasons.append(f"symlink not allowed: {name[:100]}")
            if name in seen:
                reasons.append(f"duplicate entry: {name[:100]}")
            seen.add(name)
        if "manifest.json" not in seen:
            reasons.append("manifest.json missing at archive root")
        else:
            try:
                manifest = json.loads(zf.read("manifest.json")[:65536])
            except ValueError, UnicodeDecodeError:
                reasons.append("manifest.json is not valid JSON")
    if manifest is not None:
        reasons.extend(check_manifest(manifest, seen, limits))
    return reasons, manifest


def check_manifest(manifest: object, names: set[str], limits: dict) -> list[str]:
    if not isinstance(manifest, dict):
        return ["manifest.json must be an object"]
    reasons = []
    if manifest.get("runtime") not in SUPPORTED_RUNTIMES:
        reasons.append(f"runtime must be one of {sorted(SUPPORTED_RUNTIMES)}")
    entry = manifest.get("entrypoint")
    if not isinstance(entry, str) or not ENTRYPOINT_RE.fullmatch(entry):
        reasons.append("entrypoint must look like module.function")
    else:
        module_path = entry.rsplit(".", 1)[0].replace(".", "/")
        if f"{module_path}.py" not in names and f"{module_path}/__init__.py" not in names:
            reasons.append("entrypoint module not found in archive")
    timeout = manifest.get("timeoutSeconds", 10)
    if not isinstance(timeout, int) or not 1 <= timeout <= limits["max_timeout"]:
        reasons.append(f"timeoutSeconds must be 1-{limits['max_timeout']}")
    return reasons


def handler(event, context):
    detail = event.get("detail", event)
    bucket = detail["bucket"]["name"]
    key = detail["object"]["key"]
    match = KEY_RE.fullmatch(key)
    if not match or not tenant_ids.is_valid(match["tenant"]):
        # Not a key this workflow handles. Nothing to record against a tenant.
        return {"valid": False, "tenantId": None, "reasons": ["unexpected object key"], "key": key}
    tenant_id = match["tenant"]
    upload_id = match["upload"]
    result = {"tenantId": tenant_id, "uploadId": upload_id, "bucket": bucket, "key": key}

    item = registry.get(tenant_id)
    if item is None or item.get("state") in registry.BLOCKED_STATES:
        return {**result, "valid": False, "reasons": ["tenant cannot accept code"], "skipRecord": True}
    registry.set_code_scanning(tenant_id, key)

    limits = _limits()
    s3 = boto3.client("s3")
    head = s3.head_object(Bucket=bucket, Key=key)
    declared = head.get("Metadata", {}).get("declared-sha256", "")
    if head["ContentLength"] > limits["max_bytes"]:
        return {**result, "valid": False, "reasons": ["bundle too large"]}

    with tempfile.NamedTemporaryFile(suffix=".zip") as tmp:
        s3.download_fileobj(Bucket=bucket, Key=key, Fileobj=tmp, ExtraArgs={"VersionId": head["VersionId"]} if head.get("VersionId") else None)
        tmp.flush()
        digest = hashlib.sha256()
        with open(tmp.name, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        sha = digest.hexdigest()
        reasons = [] if sha == declared else ["sha256 does not match the value declared at upload"]
        zip_reasons, manifest = check_zip(tmp.name, limits)
        reasons.extend(zip_reasons)

    return {
        **result,
        "versionId": head.get("VersionId") or "",
        "reportKey": naming.code_report_key(tenant_id, upload_id),
        "sha256": sha,
        "valid": not reasons,
        "reasons": reasons[:20],
        "manifest": manifest if not reasons else None,
    }
