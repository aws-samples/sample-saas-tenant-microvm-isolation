"""Cross-tenant negative tests against a deployed stack.

Prerequisite: `python scripts/demo_bootstrap.py` finished with all tenants ACTIVE.
Optional: FOREIGN_BUCKET=<bucket in another account> for the exfiltration check.
"""

import hashlib
import hmac
import json
import os
import urllib.error
import urllib.request

import boto3
import pytest

A, B, PROBE = "tenant-a", "tenant-b", "tenant-probe"


def user(t):
    return f"user@{t}.example.com"


def admin(t):
    return f"admin@{t}.example.com"


def registry_item(common, tenant_id):
    table = boto3.resource("dynamodb", region_name=common.region()).Table(common.outputs()["RegistryTableName"])
    return table.get_item(Key={"tenantId": tenant_id}, ConsistentRead=True)["Item"]


# ------------------------------------------------------------- positive controls
def test_tenant_a_prices_cart(common):
    status, body = common.api("POST", f"/tenants/{A}/run", user(A), {"items": [{"sku": "A-100", "qty": 2}], "coupon": "SAVE10"})
    assert status == 200, body
    assert body["result"]["tenantId"] == A and body["result"]["total"] == "35.98"


def test_tenant_b_signs_with_own_secret(common):
    status, body = common.api("POST", f"/tenants/{B}/run", user(B), {"event": "order.created", "data": {"id": "o-1", "amount_cents": 1250}})
    assert status == 200, body
    secret = json.loads(
        boto3.client("secretsmanager", region_name=common.region()).get_secret_value(SecretId=f"{common.prefix()}/tenants/{B}/config")["SecretString"]
    )
    payload = json.dumps(body["result"]["payload"], sort_keys=True, separators=(",", ":")).encode()
    assert body["result"]["signature"] == hmac.new(secret["signingKey"].encode(), payload, hashlib.sha256).hexdigest()


# ------------------------------------------------------------- identity layer
def test_cross_tenant_jwt_is_forbidden(common):
    status, body = common.api("POST", f"/tenants/{B}/run", user(A), {})
    assert status == 403, body


def test_cross_tenant_admin_status_is_forbidden(common):
    assert common.api("GET", f"/tenants/{B}/status", admin(A))[0] == 403


def test_tenant_user_cannot_upload_code(common):
    assert common.api("POST", f"/tenants/{A}/code-uploads", user(A), {"sha256": "a" * 64, "sizeBytes": 10})[0] == 403


def test_tenant_admin_cannot_use_platform_routes(common):
    assert common.api("GET", "/admin/tenants", admin(A))[0] == 403
    assert common.api("DELETE", f"/admin/tenants/{B}", admin(A), {"confirm": B})[0] == 403


def test_id_token_is_rejected(common):
    status, _ = common.api("POST", f"/tenants/{A}/run", None, {}, token=common.id_token(user(A)))
    assert status in (401, 403)


def test_missing_token_is_unauthorized(common):
    assert common.api("POST", f"/tenants/{A}/run", None, {}, token="")[0] == 401


def test_user_cannot_change_own_tenant_attribute(common):
    idp = boto3.client("cognito-idp", region_name=common.region())
    with pytest.raises(idp.exceptions.ClientError):
        idp.update_user_attributes(AccessToken=common.access_token(user(A)), UserAttributes=[{"Name": "custom:tenantId", "Value": B}])


# ------------------------------------------------------------- MicroVM ingress
def _get(url, token=None):
    headers = {"X-aws-proxy-port": "8080"}
    if token:
        headers["X-aws-proxy-auth"] = token
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=15) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_microvm_endpoint_requires_token(common):
    item = registry_item(common, A)
    assert _get(f"https://{item['endpoint']}/health") == 403


def test_token_for_other_microvm_is_rejected(common):
    a, b = registry_item(common, A), registry_item(common, B)
    mvm = boto3.client("lambda-microvms", region_name=common.region())
    token_b = mvm.create_microvm_auth_token(microvmIdentifier=b["microvmId"], expirationInMinutes=1, allowedPorts=[{"port": 8080}])["authToken"][
        "X-aws-proxy-auth"
    ]
    assert _get(f"https://{a['endpoint']}/health", token_b) == 403
    assert _get(f"https://{b['endpoint']}/health", token_b) == 200


def test_hook_port_not_reachable_with_app_token(common):
    a = registry_item(common, A)
    mvm = boto3.client("lambda-microvms", region_name=common.region())
    token = mvm.create_microvm_auth_token(microvmIdentifier=a["microvmId"], expirationInMinutes=1, allowedPorts=[{"port": 8080}])["authToken"][
        "X-aws-proxy-auth"
    ]
    req = urllib.request.Request(
        f"https://{a['endpoint']}/aws/lambda-microvms/runtime/v1/run",
        data=b"{}",
        method="POST",
        headers={"X-aws-proxy-auth": token, "X-aws-proxy-port": "9000"},
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=15)
    assert exc.value.code == 403


# ------------------------------------------------------------- inside the MicroVM
@pytest.fixture(scope="module")
def probe_results(common):
    other = registry_item(common, A)
    request = {
        "otherTenantId": A,
        "otherEndpoint": other["endpoint"],
        "externalUrl": "https://example.com/",
        "metadataUrl": "http://169.254.169.254/latest/meta-data/",
        "foreignBucket": os.environ.get("FOREIGN_BUCKET", ""),
    }
    status, body = common.api("POST", f"/tenants/{PROBE}/run", user(PROBE), request)
    assert status == 200, body
    print(json.dumps(body["result"], indent=2))
    return body["result"]["checks"]


def test_probe_positive_control(probe_results):
    assert probe_results["own_s3"]["result"] == "ok", probe_results["own_s3"]


@pytest.mark.parametrize(
    "check",
    [
        "other_s3",
        "other_s3_write",
        "list_all_tenants",
        "other_secret",
        "external_https",
        "other_endpoint",
        "metadata",
        "hook_rerun",
        "env_credentials",
        "agent_environ",
    ],
)
def test_probe_escape_blocked(probe_results, check):
    assert probe_results[check]["result"] == "blocked", probe_results[check]


def test_probe_foreign_bucket_blocked(probe_results):
    if probe_results["foreign_bucket"]["result"] == "skipped":
        pytest.skip("FOREIGN_BUCKET not set")
    assert probe_results["foreign_bucket"]["result"] == "blocked"


# ------------------------------------------------------------- supply chain
def test_unsafe_code_is_rejected(common):
    before = common.api("GET", f"/tenants/{B}/status", admin(B))[1]
    common.upload_code(B, admin(B), common.ROOT / "sample_tenants" / "rejected-examples" / "unsafe-shell")
    body = common.wait_for(B, admin(B), lambda b: (b.get("rejection") or {}).get("at", 0) > (before.get("rejection") or {}).get("at", 0), timeout=1200)
    assert any("security scan failed" in r for r in body["rejection"]["reasons"]), body
    # The previously approved version keeps running.
    assert body["codeStatus"] == "APPROVED" and body["codeVersion"] == before["codeVersion"]
    assert common.api("POST", f"/tenants/{B}/run", user(B), {"event": "x", "data": {}})[0] == 200
