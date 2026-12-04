import json

import pytest

from saas_shared import microvms, registry
from tests.conftest import load_handler


@pytest.fixture
def prov(registry_table, monkeypatch):
    mod = load_handler("provisioner")
    state = {"runs": [], "terminated": [], "events": [], "health": 200, "vm_state": "RUNNING", "next": 0}

    def run_microvm(**kw):
        state["next"] += 1
        vm_id = f"mvm-{state['next']}"
        state["runs"].append(kw)
        return {"microvmId": vm_id, "endpoint": f"{vm_id}.on.aws", "state": "PENDING"}

    monkeypatch.setattr(mod.microvms, "run_microvm", run_microvm)
    monkeypatch.setattr(
        mod.microvms,
        "wait_until_running",
        lambda vm_id, *_: {"microvmId": vm_id, "endpoint": f"{vm_id}.on.aws", "state": state["vm_state"], "imageVersion": "3"},
    )
    monkeypatch.setattr(mod.microvms, "latest_active_image_version", lambda arn: "3")
    monkeypatch.setattr(mod.microvms, "terminate", lambda vm_id: state["terminated"].append(vm_id) or True)
    monkeypatch.setattr(mod.microvms, "auth_token", lambda *a, **k: "tok")
    monkeypatch.setattr(mod.microvms, "get_microvm", lambda vm_id: {"state": "RUNNING"})

    def health(endpoint, path, token, **kw):
        tenant = state.get("health_tenant", "tenant-a")
        return microvms.EndpointResponse(state["health"], json.dumps({"status": "ready", "tenantId": tenant}).encode())

    monkeypatch.setattr(mod.microvms, "call_endpoint", health)
    monkeypatch.setattr(mod, "ensure_log_group", lambda tid: f"/saas-microvm/tenants/{tid}")
    monkeypatch.setattr(mod, "build_run_hook_payload", lambda item, gen: json.dumps({"tenantId": item["tenantId"], "generation": gen}))
    monkeypatch.setattr(mod.events, "publish", lambda dt, d, *a: state["events"].append(dt))
    monkeypatch.setattr(mod.metrics, "emit", lambda *a, **k: None)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    mod.state = state
    return mod


def _approved(tenant_id="tenant-a", tier="basic"):
    registry.create(tenant_id, tier)
    registry.set_fields(tenant_id, {"codeStatus": registry.CODE_APPROVED, "approvedVersion": "v1", "approvedSha256": "a" * 64})


def test_skips_without_approved_code(prov):
    registry.create("tenant-a", "basic")
    assert prov.provision("tenant-a", prov.ROTATE, "r1")["status"] == "SKIPPED"
    assert prov.state["runs"] == []


def test_first_provision(prov):
    _approved()
    result = prov.provision("tenant-a", prov.ROTATE, "r1")
    assert result["status"] == "ACTIVE" and result["microvmId"] == "mvm-1"
    run = prov.state["runs"][0]
    assert run["image_arn"].endswith("runtime-basic")
    assert run["idle_policy"] == {"maxIdleDurationSeconds": 300, "suspendedDurationSeconds": 3600, "autoResumeEnabled": True}
    assert run["log_group"] == "/saas-microvm/tenants/tenant-a"
    item = registry.get("tenant-a")
    assert item["state"] == registry.ACTIVE and item["generation"] == 1 and item["runningTier"] == "basic"
    assert "leaseOwner" not in item


def test_premium_uses_premium_image(prov):
    _approved("tenant-p", "premium")
    prov.state["health_tenant"] = "tenant-p"
    prov.provision("tenant-p", prov.ROTATE, "r1")
    assert prov.state["runs"][0]["image_arn"].endswith("runtime-premium")


def test_rotation_marks_old_as_draining(prov):
    _approved()
    prov.provision("tenant-a", prov.ROTATE, "r1")
    prov.provision("tenant-a", prov.ROTATE, "r2")
    item = registry.get("tenant-a")
    assert item["microvmId"] == "mvm-2" and item["drainingMicrovmId"] == "mvm-1" and item["generation"] == 2
    assert prov.state["terminated"] == []


def test_ensure_reuses_live_microvm(prov):
    _approved()
    prov.provision("tenant-a", prov.ROTATE, "r1")
    result = prov.provision("tenant-a", prov.ENSURE, "r2")
    assert result["microvmId"] == "mvm-1" and len(prov.state["runs"]) == 1


def test_failed_health_check_terminates_new_vm(prov):
    _approved()
    prov.state["health"] = 503
    with pytest.raises(RuntimeError):
        prov.provision("tenant-a", prov.ROTATE, "r1")
    assert prov.state["terminated"] == ["mvm-1"]
    item = registry.get("tenant-a")
    assert item["state"] == registry.ONBOARDED and "leaseOwner" not in item and "lastError" in item


def test_health_check_wrong_tenant_is_rejected(prov):
    _approved()
    prov.state["health_tenant"] = "tenant-b"
    with pytest.raises(RuntimeError):
        prov.provision("tenant-a", prov.ROTATE, "r1")
    assert prov.state["terminated"] == ["mvm-1"]


def test_concurrent_rotation_is_busy(prov):
    _approved()
    registry.acquire_lease("tenant-a", "someone-else", 120)
    assert prov.provision("tenant-a", prov.ROTATE, "r1")["status"] == "BUSY"
    assert prov.state["runs"] == []


def test_blocked_tenant_skipped(prov):
    _approved()
    registry.set_fields("tenant-a", {"state": registry.OFFBOARDING})
    assert prov.provision("tenant-a", prov.ROTATE, "r1")["status"] == "SKIPPED"


def test_event_handler_rotates(prov):
    _approved()
    prov.handler({"detail-type": "TenantCodeApproved", "detail": {"tenantId": "tenant-a"}}, None)
    assert registry.get("tenant-a")["state"] == registry.ACTIVE


def test_rejects_bad_tenant_id(prov):
    with pytest.raises(ValueError):
        prov.handler({"action": "ensure", "tenantId": "../x"}, None)


def test_run_hook_payload_shape(registry_table, monkeypatch):
    mod = load_handler("provisioner", "prov_payload")

    class FakeS3:
        def generate_presigned_url(self, op, Params, ExpiresIn):
            return f"https://code-bucket.s3.us-east-1.amazonaws.com/{Params['Key']}?X-Amz-Signature=abc"

    monkeypatch.setattr(mod, "_s3_client", lambda: FakeS3())
    item = {"tenantId": "tenant-a", "tier": "basic", "approvedVersion": "v1", "approvedSha256": "a" * 64}
    payload = json.loads(mod.build_run_hook_payload(item, 3))
    assert payload["codeUrl"].endswith("tenants/tenant-a/code/approved/v1.zip?X-Amz-Signature=abc")
    assert payload["secretPrefix"] == "saas-microvm/tenants/tenant-a/"
    assert payload["dataBucket"] == "data-bucket" and payload["generation"] == 3

    # Payload is validated by the runtime agent with the same rules.
    from agent.validation import parse_run_payload

    parsed = parse_run_payload(payload)
    assert parsed.tenant_id == "tenant-a"
