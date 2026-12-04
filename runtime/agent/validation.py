"""Input validation for data that enters the MicroVM from outside.

Two inputs cross the trust boundary into the runtime agent:

* ``runHookPayload`` from the Provisioner, delivered by Lambda to ``/run``
* the request envelope from the Router, delivered to ``/invoke``

Both come from the trusted control plane, but the agent still validates them
strictly: a bug upstream should fail here, not run the wrong tenant's code.
"""

import re
from dataclasses import dataclass
from urllib.parse import urlparse

TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,128}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
CRED_KEYS = ("AccessKeyId", "SecretAccessKey", "Token", "Expiration")


class ValidationError(ValueError):
    pass


@dataclass(frozen=True)
class RunPayload:
    tenant_id: str
    tier: str
    code_version: str
    code_sha256: str
    code_url: str
    generation: int
    data_bucket: str
    secret_prefix: str
    region: str


def parse_run_payload(obj: object) -> RunPayload:
    if not isinstance(obj, dict) or obj.get("v") != 1:
        raise ValidationError("unsupported payload version")
    tenant_id = obj.get("tenantId")
    if not isinstance(tenant_id, str) or not TENANT_ID_RE.fullmatch(tenant_id):
        raise ValidationError("invalid tenantId")
    version = obj.get("codeVersion")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise ValidationError("invalid codeVersion")
    sha = obj.get("codeSha256")
    if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
        raise ValidationError("invalid codeSha256")
    url = obj.get("codeUrl")
    parsed = urlparse(url if isinstance(url, str) else "")
    if parsed.scheme != "https" or not (parsed.hostname or "").endswith(".amazonaws.com"):
        raise ValidationError("codeUrl must be an https S3 URL")
    generation = obj.get("generation")
    if not isinstance(generation, int) or generation < 1:
        raise ValidationError("invalid generation")
    bucket = obj.get("dataBucket")
    if not isinstance(bucket, str) or not BUCKET_RE.fullmatch(bucket):
        raise ValidationError("invalid dataBucket")
    secret_prefix = obj.get("secretPrefix")
    if not isinstance(secret_prefix, str) or not secret_prefix.endswith(f"/tenants/{tenant_id}/"):
        raise ValidationError("invalid secretPrefix")
    region = obj.get("region")
    if not isinstance(region, str) or not REGION_RE.fullmatch(region):
        raise ValidationError("invalid region")
    tier = obj.get("tier")
    if not isinstance(tier, str) or not re.fullmatch(r"^[a-z]{1,16}$", tier):
        raise ValidationError("invalid tier")
    return RunPayload(tenant_id, tier, version, sha, url, generation, bucket, secret_prefix, region)


@dataclass(frozen=True)
class Envelope:
    tenant_id: str
    request_id: str
    credentials: dict
    input: object


def parse_envelope(obj: object, bound_tenant_id: str) -> Envelope:
    """Validate a Router envelope. Raises ValidationError, or PermissionError on tenant mismatch."""
    if not isinstance(obj, dict) or obj.get("v") != 1:
        raise ValidationError("unsupported envelope version")
    tenant_id = obj.get("tenantId")
    if tenant_id != bound_tenant_id:
        raise PermissionError("envelope tenant does not match this MicroVM")
    request_id = obj.get("requestId")
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        raise ValidationError("invalid requestId")
    creds = obj.get("credentials")
    if not isinstance(creds, dict) or any(not isinstance(creds.get(k), str) or not creds.get(k) for k in CRED_KEYS):
        raise ValidationError("invalid credentials")
    return Envelope(tenant_id, request_id, {k: creds[k] for k in CRED_KEYS}, obj.get("input"))
