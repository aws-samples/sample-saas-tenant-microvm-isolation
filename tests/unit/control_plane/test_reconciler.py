from datetime import UTC, datetime

import pytest

from saas_shared import registry
from tests.conftest import TIERS, load_handler

BASIC = TIERS["basic"]["imageArn"]
PREMIUM = TIERS["premium"]["imageArn"]
NOW = 1_800_000_000


@pytest.fixture
def rec(registry_table, monkeypatch):
    mod = load_handler("reconciler")
    state = {"vms": {BASIC: [], PREMIUM: []}, "terminated": [], "events": [], "latest": {BASIC: "3", PREMIUM: "3"}}
    monkeypatch.setattr(mod.microvms, "list_microvms", lambda arn: state["vms"][arn])
    monkeypatch.setattr(mod.microvms, "latest_active_image_version", lambda arn: state["latest"][arn])
    monkeypatch.setattr(mod.microvms, "terminate", lambda vm_id: state["terminated"].append(vm_id) or True)
    monkeypatch.setattr(mod.events, "publish", lambda dt, d, *a: state["events"].append((dt, d)))
    monkeypatch.setattr(mod.metrics, "emit", lambda *a, **k: None)
    mod.state = state
    return mod


def _vm(vm_id, state="RUNNING", started=NOW - 3600):
    return {"microvmId": vm_id, "state": state, "startedAt": datetime.fromtimestamp(started, UTC)}


def _active(tenant_id, vm_id, tier="basic", **fields):
    registry.create(tenant_id, tier)
    registry.acquire_lease(tenant_id, "o", 60, now=NOW - 7200)
    vm = {
        "microvmId": vm_id,
        "endpoint": "e",
        "imageArn": TIERS[tier]["imageArn"],
        "imageVersion": "3",
        "runningTier": tier,
        "expiresAt": NOW + 20000,
        "lastActive": NOW - 60,
    }
    vm.update(fields)
    registry.activate(tenant_id, 0, "o", vm, None)


def test_missing_microvm_marks_dormant(rec):
    _active("tenant-a", "mvm-a")
    summary = rec.reconcile(NOW)
    assert summary["dormant"] == 1
    assert registry.get("tenant-a")["state"] == registry.DORMANT


def test_orphan_terminated_only_when_old(rec):
    _active("tenant-a", "mvm-a")
    rec.state["vms"][BASIC] = [_vm("mvm-a"), _vm("mvm-orphan-old"), _vm("mvm-orphan-new", started=NOW - 30)]
    rec.reconcile(NOW)
    assert rec.state["terminated"] == ["mvm-orphan-old"]


def test_draining_terminated_after_grace(rec):
    _active("tenant-a", "mvm-a")
    registry.set_fields("tenant-a", {"drainingMicrovmId": "mvm-old", "drainingSince": NOW - 300})
    rec.state["vms"][BASIC] = [_vm("mvm-a"), _vm("mvm-old")]
    rec.reconcile(NOW)
    assert "mvm-old" in rec.state["terminated"]
    assert "drainingMicrovmId" not in registry.get("tenant-a")


def test_near_expiry_active_tenant_rotates(rec):
    _active("tenant-a", "mvm-a", expiresAt=NOW + 600)
    rec.state["vms"][BASIC] = [_vm("mvm-a")]
    rec.reconcile(NOW)
    assert rec.state["events"] == [("TenantRotationRequested", {"tenantId": "tenant-a", "reason": "max-lifetime"})]


def test_near_expiry_idle_basic_tenant_does_not_rotate(rec):
    _active("tenant-a", "mvm-a", expiresAt=NOW + 600, lastActive=NOW - 7200)
    rec.state["vms"][BASIC] = [_vm("mvm-a", state="SUSPENDED")]
    rec.reconcile(NOW)
    assert rec.state["events"] == []


def test_premium_rotates_near_expiry_even_if_idle(rec):
    _active("tenant-p", "mvm-p", tier="premium", expiresAt=NOW + 600, lastActive=0)
    rec.state["vms"][PREMIUM] = [_vm("mvm-p")]
    rec.reconcile(NOW)
    assert rec.state["events"][0][1]["reason"] == "max-lifetime"


def test_image_update_rotates(rec):
    _active("tenant-a", "mvm-a")
    rec.state["vms"][BASIC] = [_vm("mvm-a")]
    rec.state["latest"][BASIC] = "4"
    rec.reconcile(NOW)
    assert rec.state["events"][0][1]["reason"] == "image-update"


def test_tier_mismatch_rotates(rec):
    _active("tenant-a", "mvm-a")
    registry.set_fields("tenant-a", {"tier": "premium"})
    rec.state["vms"][BASIC] = [_vm("mvm-a")]
    rec.reconcile(NOW)
    assert rec.state["events"][0][1]["reason"] == "tier-mismatch"


def test_lease_in_progress_skips_rotation(rec):
    _active("tenant-a", "mvm-a", expiresAt=NOW + 600)
    registry.set_fields("tenant-a", {"leaseOwner": "x", "leaseUntil": NOW + 100})
    rec.state["vms"][BASIC] = [_vm("mvm-a")]
    rec.reconcile(NOW)
    assert rec.state["events"] == []
