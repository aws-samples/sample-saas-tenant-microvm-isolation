import hashlib
import io
import json
import os
import stat
import zipfile

import boto3
import pytest

from saas_shared import registry
from tests.conftest import claims_for, http_event, load_handler

LIMITS = {"max_bytes": 50 * 1024 * 1024, "max_files": 100, "max_uncompressed": 10 * 1024 * 1024, "max_timeout": 20}
MANIFEST = json.dumps({"runtime": "python3.14", "entrypoint": "handler.handle", "timeoutSeconds": 10})


def make_zip(path, files: dict[str, str], symlink: str | None = None):
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "/etc/passwd")
    return path


@pytest.fixture
def validator():
    return load_handler("scan/validate_archive")


def test_good_bundle(validator, tmp_path):
    reasons, manifest = validator.check_zip(str(make_zip(tmp_path / "a.zip", {"manifest.json": MANIFEST, "handler.py": "def handle(e,c): return 1"})), LIMITS)
    assert reasons == [] and manifest["entrypoint"] == "handler.handle"


@pytest.mark.parametrize(
    "files,symlink,expected",
    [
        ({"manifest.json": MANIFEST, "handler.py": "", "../evil.py": ""}, None, "unsafe path"),
        ({"manifest.json": MANIFEST, "handler.py": "", "/abs.py": ""}, None, "unsafe path"),
        ({"manifest.json": MANIFEST, "handler.py": ""}, "link", "symlink"),
        ({"handler.py": ""}, None, "manifest.json missing"),
        ({"manifest.json": "{not json", "handler.py": ""}, None, "not valid JSON"),
        ({"manifest.json": json.dumps({"runtime": "python3.9", "entrypoint": "handler.handle"}), "handler.py": ""}, None, "runtime must be"),
        ({"manifest.json": json.dumps({"runtime": "python3.14", "entrypoint": "os.system"}), "handler.py": ""}, None, "entrypoint module not found"),
        ({"manifest.json": json.dumps({"runtime": "python3.14", "entrypoint": "handler.handle; rm"}), "handler.py": ""}, None, "entrypoint must look like"),
        (
            {"manifest.json": json.dumps({"runtime": "python3.14", "entrypoint": "handler.handle", "timeoutSeconds": 99}), "handler.py": ""},
            None,
            "timeoutSeconds",
        ),
    ],
)
def test_bad_bundles(validator, tmp_path, files, symlink, expected):
    reasons, _ = validator.check_zip(str(make_zip(tmp_path / "b.zip", files, symlink)), LIMITS)
    assert any(expected in r for r in reasons), reasons


def test_too_many_files(validator, tmp_path):
    files = {"manifest.json": MANIFEST, "handler.py": ""} | {f"f{i}.txt": "" for i in range(150)}
    reasons, _ = validator.check_zip(str(make_zip(tmp_path / "c.zip", files)), LIMITS)
    assert any("too many files" in r for r in reasons)


def test_zip_bomb_rejected(validator, tmp_path):
    files = {"manifest.json": MANIFEST, "handler.py": "", "big.txt": "0" * (11 * 1024 * 1024)}
    reasons, _ = validator.check_zip(str(make_zip(tmp_path / "d.zip", files)), LIMITS)
    assert any("uncompressed size" in r for r in reasons)


def test_not_a_zip(validator, tmp_path):
    p = tmp_path / "x.zip"
    p.write_bytes(b"not a zip")
    reasons, _ = validator.check_zip(str(p), LIMITS)
    assert reasons == ["not a valid zip archive"]


def test_validate_handler_end_to_end(validator, registry_table, tmp_path):
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="code-bucket")
    registry.create("tenant-a", "basic")
    data = make_zip(io.BytesIO(), {"manifest.json": MANIFEST, "handler.py": "def handle(e,c): return 1"}).getvalue()
    sha = hashlib.sha256(data).hexdigest()
    key = "tenants/tenant-a/code/uploads/" + "a" * 32 + ".zip"
    s3.put_object(Bucket="code-bucket", Key=key, Body=data, Metadata={"declared-sha256": sha})
    out = validator.handler({"detail": {"bucket": {"name": "code-bucket"}, "object": {"key": key}}}, None)
    assert out["valid"] and out["sha256"] == sha and out["reportKey"].endswith(".json")
    assert registry.get("tenant-a")["codeStatus"] == registry.CODE_SCANNING

    s3.put_object(Bucket="code-bucket", Key=key, Body=data, Metadata={"declared-sha256": "0" * 64})
    out = validator.handler({"detail": {"bucket": {"name": "code-bucket"}, "object": {"key": key}}}, None)
    assert not out["valid"] and any("sha256" in r for r in out["reasons"])


def test_validate_rejects_foreign_key(validator, registry_table):
    out = validator.handler({"detail": {"bucket": {"name": "code-bucket"}, "object": {"key": "tenants/../x/code/uploads/" + "a" * 32 + ".zip"}}}, None)
    assert out["valid"] is False and out["tenantId"] is None


def test_record_result_approves_and_rejects(registry_table, monkeypatch):
    rec = load_handler("scan/record_result")
    published = []
    monkeypatch.setattr(rec.events, "publish", lambda dt, d, *a: published.append(dt))
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="code-bucket")
    registry.create("tenant-a", "basic")
    upload = "b" * 32
    src_key = f"tenants/tenant-a/code/uploads/{upload}.zip"
    s3.put_object(Bucket="code-bucket", Key=src_key, Body=b"zip")
    s3.put_object(Bucket="code-bucket", Key=f"tenants/tenant-a/code/reports/{upload}.json", Body=json.dumps({"passed": True}))
    validation = {
        "tenantId": "tenant-a",
        "uploadId": upload,
        "bucket": "code-bucket",
        "key": src_key,
        "sha256": "c" * 64,
        "valid": True,
        "reasons": [],
        "versionId": "",
    }
    out = rec.handler({"validation": validation, "scanError": False}, None)
    assert out["approved"] and published == ["TenantCodeApproved"]
    item = registry.get("tenant-a")
    assert item["codeStatus"] == registry.CODE_APPROVED and item["approvedSha256"] == "c" * 64
    s3.head_object(Bucket="code-bucket", Key=f"tenants/tenant-a/code/approved/{item['approvedVersion']}.zip")

    # A later rejected upload keeps the previously approved version.
    s3.put_object(
        Bucket="code-bucket",
        Key=f"tenants/tenant-a/code/reports/{upload}.json",
        Body=json.dumps({"passed": False, "summary": "security scan failed: bandit=1"}),
    )
    out = rec.handler({"validation": validation, "scanError": False}, None)
    assert not out["approved"] and "security scan failed: bandit=1" in out["reasons"]
    item = registry.get("tenant-a")
    assert item["codeStatus"] == registry.CODE_APPROVED and item["lastRejection"]["uploadId"] == upload


def test_tenant_api_upload_and_status(registry_table):
    api = load_handler("tenant_api")
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="code-bucket")
    registry.create("tenant-a", "basic")
    admin = claims_for("tenant-a", "[tenant-admin]")
    ok = api.handler(http_event("POST /tenants/{tenantId}/code-uploads", "tenant-a", admin, {"sha256": "a" * 64, "sizeBytes": 100}), None)
    body = json.loads(ok["body"])
    assert ok["statusCode"] == 201 and body["fields"]["key"].startswith("tenants/tenant-a/code/uploads/")

    # A tenant user (not admin) can't upload; tenant A's admin can't touch B.
    assert (
        api.handler(http_event("POST /tenants/{tenantId}/code-uploads", "tenant-a", claims_for("tenant-a"), {"sha256": "a" * 64, "sizeBytes": 1}), None)[
            "statusCode"
        ]
        == 403
    )
    assert api.handler(http_event("POST /tenants/{tenantId}/code-uploads", "tenant-b", admin, {"sha256": "a" * 64, "sizeBytes": 1}), None)["statusCode"] == 403
    assert api.handler(http_event("POST /tenants/{tenantId}/code-uploads", "tenant-a", admin, {"sha256": "zz", "sizeBytes": 1}), None)["statusCode"] == 400

    status = api.handler(http_event("GET /tenants/{tenantId}/status", "tenant-a", admin), None)
    assert status["statusCode"] == 200 and json.loads(status["body"])["tier"] == "basic"
    assert "microvmId" not in json.loads(status["body"])


def test_tenant_admin_requires_platform_admin(registry_table, monkeypatch):
    adm = load_handler("tenant_admin")
    monkeypatch.setattr(adm.events, "publish", lambda *a, **k: None)
    tenant_admin = claims_for("tenant-a", "[tenant-admin]")
    assert adm.handler(http_event("POST /admin/tenants", None, tenant_admin, {"tenantId": "tenant-x"}), None)["statusCode"] == 403


def test_tenant_admin_onboard_tier_offboard(registry_table, monkeypatch):
    adm = load_handler("tenant_admin")
    published = []
    monkeypatch.setattr(adm.events, "publish", lambda dt, d, *a: published.append((dt, d)))

    class FakeSecrets:
        def create_secret(self, **kw):
            assert kw["Name"] == "saas-microvm/tenants/tenant-x/config"

    class FakeSfn:
        def start_execution(self, **kw):
            return {"executionArn": "arn:exec"}

    monkeypatch.setattr(adm, "_secrets_client", lambda: FakeSecrets())
    monkeypatch.setattr(adm, "_sfn_client", lambda: FakeSfn())
    monkeypatch.setenv("OFFBOARDING_STATE_MACHINE_ARN", "arn:sm")
    pa = claims_for(None, "[platform-admin]")

    assert adm.handler(http_event("POST /admin/tenants", None, pa, {"tenantId": "tenant-x", "tier": "basic"}), None)["statusCode"] == 201
    assert adm.handler(http_event("POST /admin/tenants", None, pa, {"tenantId": "tenant-x"}), None)["statusCode"] == 409
    assert adm.handler(http_event("POST /admin/tenants", None, pa, {"tenantId": "Bad/Id"}), None)["statusCode"] == 400
    assert adm.handler(http_event("POST /admin/tenants", None, pa, {"tenantId": "tenant-y", "tier": "gold"}), None)["statusCode"] == 400

    registry.set_fields("tenant-x", {"codeStatus": registry.CODE_APPROVED})
    r = adm.handler(http_event("PATCH /admin/tenants/{tenantId}", "tenant-x", pa, {"tier": "premium"}), None)
    assert r["statusCode"] == 200 and registry.get("tenant-x")["tier"] == "premium"
    assert published[-1][0] == "TenantRotationRequested"

    assert adm.handler(http_event("DELETE /admin/tenants/{tenantId}", "tenant-x", pa, {"confirm": "nope"}), None)["statusCode"] == 400
    r = adm.handler(http_event("DELETE /admin/tenants/{tenantId}", "tenant-x", pa, {"confirm": "tenant-x"}), None)
    assert r["statusCode"] == 202 and registry.get("tenant-x")["state"] == registry.OFFBOARDING


def test_pre_token_generation():
    pre = load_handler("pre_token_generation")
    ok = pre.handler({"request": {"userAttributes": {"custom:tenantId": "tenant-a"}}, "response": {}}, None)
    access = ok["response"]["claimsAndScopeOverrideDetails"]["accessTokenGeneration"]
    assert access["claimsToAddOrOverride"] == {"tenantId": "tenant-a"}

    bad = pre.handler({"request": {"userAttributes": {"custom:tenantId": "a/*"}}, "response": {}}, None)
    access = bad["response"]["claimsAndScopeOverrideDetails"]["accessTokenGeneration"]
    assert "tenantId" in access["claimsToSuppress"] and "claimsToAddOrOverride" not in access

    admin = pre.handler({"request": {"userAttributes": {}}, "response": {"claimsAndScopeOverrideDetails": None}}, None)
    assert "tenantId" in admin["response"]["claimsAndScopeOverrideDetails"]["accessTokenGeneration"]["claimsToSuppress"]


def test_offboarding_refuses_active_tenant(registry_table):
    off = load_handler("offboarding")
    registry.create("tenant-a", "basic")
    with pytest.raises(RuntimeError):
        off.handler({"step": "purge_s3", "tenantId": "tenant-a"}, None)


def test_offboarding_purges_only_tenant_prefix(registry_table):
    off = load_handler("offboarding")
    s3 = boto3.client("s3", region_name="us-east-1")
    for b in ("code-bucket", "data-bucket"):
        s3.create_bucket(Bucket=b)
        s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket="data-bucket", Key="tenants/tenant-a/data/x", Body=b"1")
    s3.put_object(Bucket="data-bucket", Key="tenants/tenant-ab/data/x", Body=b"1")
    s3.put_object(Bucket="code-bucket", Key="tenants/tenant-a/code/approved/v.zip", Body=b"1")
    registry.create("tenant-a", "basic")
    registry.set_fields("tenant-a", {"state": registry.OFFBOARDING})
    out = off.handler({"step": "purge_s3", "tenantId": "tenant-a"}, None)
    assert out["deleted"] == 2 and out["more"] is False
    remaining = [o["Key"] for o in s3.list_objects_v2(Bucket="data-bucket").get("Contents", [])]
    assert remaining == ["tenants/tenant-ab/data/x"]


def test_offboarding_finalize_tombstones_tenant(registry_table):
    # finalize removes every attribute outside its keep list while set_fields
    # also sets updatedAt. DynamoDB rejects SET and REMOVE on the same path.
    off = load_handler("offboarding")
    boto3.client("events", region_name="us-east-1").create_event_bus(Name=os.environ["EVENT_BUS_NAME"])
    registry.create("tenant-a", "basic")
    registry.set_fields("tenant-a", {"state": registry.OFFBOARDING, "codeStatus": registry.CODE_APPROVED, "approvedVersion": "v1"})
    for _ in range(2):  # a Step Functions retry runs finalize again
        assert off.handler({"step": "finalize", "tenantId": "tenant-a"}, None) == {"state": registry.OFFBOARDED}
    item = registry.get("tenant-a")
    assert item["state"] == registry.OFFBOARDED and "offboardedAt" in item and "updatedAt" in item
    assert "approvedVersion" not in item and "codeStatus" not in item


def test_update_never_sets_and_removes_the_same_attribute(registry_table, monkeypatch):
    calls = []
    real = registry.table().update_item
    monkeypatch.setattr(registry.table(), "update_item", lambda **kw: (calls.append(kw), real(**kw))[1])
    registry.create("tenant-a", "basic")
    registry.set_fields("tenant-a", {"state": registry.OFFBOARDING}, removes=("updatedAt", "state", "tier"))
    expr, names = calls[-1]["UpdateExpression"], calls[-1]["ExpressionAttributeNames"]
    removed = {names[n.strip()] for n in expr.split("REMOVE", 1)[1].split(",")} if "REMOVE" in expr else set()
    assert removed == {"tier"}
