"""Lifecycle tests: code update, tier change, suspend, offboarding.

These change tenant state. Offboarding at the end deletes ``tenant-probe``.
Run after test_isolation.py, or re-run demo_bootstrap.py to restore it.
"""

import time

import boto3
import pytest

A, PROBE = "tenant-a", "tenant-probe"
PLATFORM_ADMIN = "platform-admin@example.com"


def admin(t):
    return f"admin@{t}.example.com"


def user(t):
    return f"user@{t}.example.com"


def item(common, tenant_id):
    table = boto3.resource("dynamodb", region_name=common.region()).Table(common.outputs()["RegistryTableName"])
    return table.get_item(Key={"tenantId": tenant_id}, ConsistentRead=True).get("Item")


def test_code_update_rotates_microvm(common):
    before = item(common, A)
    common.upload_code(A, admin(A), common.ROOT / "sample_tenants" / "tenant-a-pricing-rules")
    body = common.wait_for(A, admin(A), lambda b: b.get("codeVersion") and b["codeVersion"] != before["codeVersion"], timeout=1200)
    after = item(common, A)
    assert after["microvmId"] != before["microvmId"] and after["generation"] > before["generation"]
    assert common.api("POST", f"/tenants/{A}/run", user(A), {"items": [{"sku": "A-200", "qty": 1}]})[0] == 200
    assert body["state"] == "ACTIVE"


def test_tier_change_moves_to_premium_image_and_back(common):
    status, _ = common.api("PATCH", f"/admin/tenants/{A}", PLATFORM_ADMIN, {"tier": "premium"})
    assert status == 200
    deadline = time.time() + 600
    while time.time() < deadline and item(common, A).get("runningTier") != "premium":
        time.sleep(10)
    assert item(common, A)["imageArn"].endswith("runtime-premium")
    assert common.api("POST", f"/tenants/{A}/run", user(A), {"items": [{"sku": "A-100", "qty": 1}]})[0] == 200
    common.api("PATCH", f"/admin/tenants/{A}", PLATFORM_ADMIN, {"tier": "basic"})
    deadline = time.time() + 600
    while time.time() < deadline and item(common, A).get("runningTier") != "basic":
        time.sleep(10)
    assert item(common, A)["runningTier"] == "basic"


def test_suspend_blocks_and_resume_restores(common):
    assert common.api("PATCH", f"/admin/tenants/{A}", PLATFORM_ADMIN, {"state": "SUSPENDED_BY_ADMIN"})[0] == 200
    assert common.api("POST", f"/tenants/{A}/run", user(A), {})[0] == 403
    assert common.api("PATCH", f"/admin/tenants/{A}", PLATFORM_ADMIN, {"state": "DORMANT"})[0] == 200
    # Basic tier: the next request provisions a MicroVM from the snapshot.
    status, body = common.api("POST", f"/tenants/{A}/run", user(A), {"items": [{"sku": "A-100", "qty": 1}]}, timeout=40)
    if status == 503:
        time.sleep(15)
        status, body = common.api("POST", f"/tenants/{A}/run", user(A), {"items": [{"sku": "A-100", "qty": 1}]}, timeout=40)
    assert status == 200, body


@pytest.mark.destructive
def test_offboarding_removes_everything(common):
    probe = item(common, PROBE)
    status, body = common.api("DELETE", f"/admin/tenants/{PROBE}", PLATFORM_ADMIN, {"confirm": PROBE})
    assert status == 202, body
    assert common.api("POST", f"/tenants/{PROBE}/run", user(PROBE), {})[0] in (401, 403)
    deadline = time.time() + 900
    while time.time() < deadline and item(common, PROBE).get("state") != "OFFBOARDED":
        time.sleep(10)
    assert item(common, PROBE)["state"] == "OFFBOARDED"
    mvm = boto3.client("lambda-microvms", region_name=common.region())
    assert mvm.get_microvm(microvmIdentifier=probe["microvmId"])["state"] in ("TERMINATING", "TERMINATED")
    s3 = boto3.client("s3", region_name=common.region())
    assert s3.list_objects_v2(Bucket=common.outputs()["DataBucketName"], Prefix=f"tenants/{PROBE}/").get("KeyCount", 0) == 0
    idp = boto3.client("cognito-idp", region_name=common.region())
    assert idp.admin_get_user(UserPoolId=common.outputs()["UserPoolId"], Username=user(PROBE))["Enabled"] is False
