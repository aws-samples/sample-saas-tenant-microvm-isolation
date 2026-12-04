"""Helpers shared by the demo scripts.

Operator actions (reading stack outputs, creating Cognito users, writing
secrets) use your normal AWS credentials. Tenant and admin API calls use
Cognito access tokens, exactly like a real client would.
"""

import hashlib
import io
import json
import os
import secrets
import string
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from functools import cache
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parents[1]
USERS_FILE = ROOT / ".demo-users.json"


def prefix() -> str:
    return json.loads((ROOT / "cdk.json").read_text())["context"]["prefix"]


def stack_name(short: str) -> str:
    return f"{prefix().title().replace('-', '')}-{short}"


def region() -> str:
    return os.environ.get("AWS_REGION") or boto3.session.Session().region_name or "us-east-1"


@cache
def outputs() -> dict[str, str]:
    cfn = boto3.client("cloudformation", region_name=region())
    result = {}
    for short in ("Foundation", "Network", "Identity", "RuntimeImage", "ControlPlane"):
        try:
            stack = cfn.describe_stacks(StackName=stack_name(short))["Stacks"][0]
        except cfn.exceptions.ClientError:
            continue
        for o in stack.get("Outputs", []):
            result[o["OutputKey"]] = o["OutputValue"]
    missing = {"ApiUrl", "UserPoolId", "UserPoolClientId"} - result.keys()
    if missing:
        sys.exit(f"Stack outputs missing {sorted(missing)}. Deploy the stacks first (make deploy).")
    return result


# ----------------------------------------------------------------- users
def _password() -> str:
    alphabet = string.ascii_letters + string.digits
    core = "".join(secrets.choice(alphabet) for _ in range(20))
    return core + "aA1!"


def load_users() -> dict:
    return json.loads(USERS_FILE.read_text()) if USERS_FILE.exists() else {}


def save_users(users: dict) -> None:
    USERS_FILE.write_text(json.dumps(users, indent=2))
    os.chmod(USERS_FILE, 0o600)


def ensure_user(email: str, group: str, tenant_id: str | None = None) -> dict:
    """Create a Cognito user (if needed) with a permanent random password."""
    users = load_users()
    if email in users:
        return users[email]
    idp = boto3.client("cognito-idp", region_name=region())
    pool = outputs()["UserPoolId"]
    attrs = [{"Name": "email", "Value": email}, {"Name": "email_verified", "Value": "true"}]
    if tenant_id:
        attrs.append({"Name": "custom:tenantId", "Value": tenant_id})
    password = _password()
    try:
        idp.admin_create_user(UserPoolId=pool, Username=email, UserAttributes=attrs, MessageAction="SUPPRESS")
    except idp.exceptions.UsernameExistsException:
        pass
    idp.admin_set_user_password(UserPoolId=pool, Username=email, Password=password, Permanent=True)
    idp.admin_add_user_to_group(UserPoolId=pool, Username=email, GroupName=group)
    users[email] = {"password": password, "group": group, "tenantId": tenant_id}
    save_users(users)
    return users[email]


_tokens: dict[str, tuple[dict, float]] = {}


def access_token(email: str) -> str:
    return _tokens_for(email)["AccessToken"]


def id_token(email: str) -> str:
    return _tokens_for(email)["IdToken"]


def _tokens_for(email: str) -> dict:
    cached = _tokens.get(email)
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    user = load_users().get(email)
    if not user:
        sys.exit(f"Unknown demo user {email}. Run scripts/demo_bootstrap.py first.")
    idp = boto3.client("cognito-idp", region_name=region())
    resp = idp.initiate_auth(
        ClientId=outputs()["UserPoolClientId"],
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": email, "PASSWORD": user["password"]},
    )
    result = resp["AuthenticationResult"]
    _tokens[email] = (result, time.time() + result["ExpiresIn"])
    return result


# ----------------------------------------------------------------- HTTP
def api(method: str, path: str, user: str | None, body: object = None, timeout: float = 35, token: str | None = None) -> tuple[int, dict]:
    """Call the HTTP API as ``user`` (access token), or with an explicit ``token``, or with none."""
    url = outputs()["ApiUrl"].rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    headers = {"content-type": "application/json"}
    bearer = token if token is not None else (access_token(user) if user else None)
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw.decode(errors="replace")}


def zip_dir(src: Path) -> bytes:
    """Deterministic zip of a sample tenant directory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(p for p in src.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
            info = zipfile.ZipInfo(str(path.relative_to(src)), date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            zf.writestr(info, path.read_bytes())
    return buf.getvalue()


def presigned_post(url: str, fields: dict, payload: bytes) -> int:
    boundary = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="bundle.zip"\r\nContent-Type: application/zip\r\n\r\n'.encode())
    parts.append(payload)
    parts.append(f"\r\n--{boundary}--\r\n".encode())
    body = b"".join(parts)
    req = urllib.request.Request(url, data=body, method="POST", headers={"content-type": f"multipart/form-data; boundary={boundary}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        print(exc.read().decode(errors="replace"), file=sys.stderr)
        return exc.code


def upload_code(tenant_id: str, admin_email: str, src: Path) -> str:
    payload = zip_dir(src)
    sha = hashlib.sha256(payload).hexdigest()
    status, body = api("POST", f"/tenants/{tenant_id}/code-uploads", admin_email, {"sha256": sha, "sizeBytes": len(payload)})
    if status != 201:
        sys.exit(f"upload URL request failed: {status} {body}")
    code = presigned_post(body["url"], body["fields"], payload)
    if code not in (200, 201, 204):
        sys.exit(f"S3 upload failed with HTTP {code}")
    return body["uploadId"]


def wait_for(tenant_id: str, admin_email: str, predicate, timeout: float = 900, label: str = "") -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        status, body = api("GET", f"/tenants/{tenant_id}/status", admin_email)
        if status == 200:
            if body != last:
                print(f"  {tenant_id}: state={body.get('state')} code={body.get('codeStatus')} version={body.get('codeVersion')}")
                last = body
            if predicate(body):
                return body
            if body.get("codeStatus") == "REJECTED" and (body.get("rejection") or {}).get("at", 0) > time.time() - timeout:
                return body
        time.sleep(10)
    sys.exit(f"timed out waiting for {tenant_id} {label}")
