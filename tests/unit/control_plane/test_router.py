import json

import pytest

from saas_shared import microvms, registry
from tests.conftest import FakeContext, claims_for, http_event, load_handler

ROUTE = "POST /tenants/{tenantId}/run"


@pytest.fixture
def router(registry_table, monkeypatch):
    mod = load_handler("router")
    calls = {"forward": [], "ensure": [], "events": []}

    monkeypatch.setattr(
        mod.tenant_credentials,
        "for_tenant",
        lambda tid, *_: {"AccessKeyId": "AK", "SecretAccessKey": "SK", "Token": "T", "Expiration": "2099-01-01T00:00:00+00:00"},
    )
    monkeypatch.setattr(mod.microvms, "auth_token", lambda vm_id, *_: f"token-for-{vm_id}")
    monkeypatch.setattr(mod.events, "publish", lambda dt, d, *a: calls["events"].append((dt, d)))
    monkeypatch.setattr(mod.metrics, "emit", lambda *a, **k: None)

    def fake_call(endpoint, path, token, *, method="GET", payload=None, timeout=25):
        calls["forward"].append({"endpoint": endpoint, "path": path, "token": token, "payload": payload})
        return microvms.EndpointResponse(200, json.dumps({"result": {"ok": True, "tenant": payload["tenantId"]}}).encode())

    monkeypatch.setattr(mod.microvms, "call_endpoint", fake_call)
    monkeypatch.setattr(mod, "_ensure_microvm", lambda tid: calls["ensure"].append(tid) or None)
    mod.calls = calls
    return mod


def _activate(tenant_id: str, vm_id: str, tier: str = "basic"):
    registry.create(tenant_id, tier)
    registry.set_fields(tenant_id, {"codeStatus": registry.CODE_APPROVED, "approvedVersion": "v1"})
    registry.acquire_lease(tenant_id, "o", 60)
    registry.activate(tenant_id, 0, "o", {"microvmId": vm_id, "endpoint": f"{vm_id}.lambda-microvm.us-east-1.on.aws"}, None)


def test_routes_to_own_microvm_only(router):
    _activate("tenant-a", "mvm-a")
    _activate("tenant-b", "mvm-b")
    resp = router.handler(http_event(ROUTE, "tenant-a", claims_for("tenant-a"), {"x": 1}), FakeContext())
    assert resp["statusCode"] == 200
    fwd = router.calls["forward"]
    assert len(fwd) == 1
    assert fwd[0]["endpoint"].startswith("mvm-a.") and fwd[0]["token"] == "token-for-mvm-a"
    assert fwd[0]["payload"]["tenantId"] == "tenant-a" and fwd[0]["payload"]["input"] == {"x": 1}


def test_cross_tenant_request_never_reaches_a_microvm(router):
    _activate("tenant-a", "mvm-a")
    _activate("tenant-b", "mvm-b")
    resp = router.handler(http_event(ROUTE, "tenant-b", claims_for("tenant-a")), FakeContext())
    assert resp["statusCode"] == 403
    assert router.calls["forward"] == []
    assert "tenant-b" not in resp["body"]


@pytest.mark.parametrize("state", [registry.OFFBOARDING, registry.SUSPENDED_BY_ADMIN, registry.OFFBOARDED])
def test_blocked_states_fail_closed(router, state):
    _activate("tenant-a", "mvm-a")
    registry.set_fields("tenant-a", {"state": state})
    resp = router.handler(http_event(ROUTE, "tenant-a", claims_for("tenant-a")), FakeContext())
    assert resp["statusCode"] == 403 and router.calls["forward"] == []


def test_unknown_tenant_is_forbidden(router):
    resp = router.handler(http_event(ROUTE, "tenant-z", claims_for("tenant-z")), FakeContext())
    assert resp["statusCode"] == 403 and router.calls["forward"] == []


def test_basic_cold_start_calls_provisioner_and_fails_closed(router):
    registry.create("tenant-a", "basic")
    registry.set_fields("tenant-a", {"codeStatus": registry.CODE_APPROVED, "approvedVersion": "v1", "state": registry.DORMANT})
    resp = router.handler(http_event(ROUTE, "tenant-a", claims_for("tenant-a")), FakeContext())
    assert router.calls["ensure"] == ["tenant-a"]
    assert resp["statusCode"] == 503 and router.calls["forward"] == []


def test_basic_cold_start_routes_to_new_microvm(router, monkeypatch):
    registry.create("tenant-a", "basic")
    registry.set_fields("tenant-a", {"codeStatus": registry.CODE_APPROVED, "approvedVersion": "v1", "state": registry.DORMANT})
    monkeypatch.setattr(router, "_ensure_microvm", lambda tid: {"status": "ACTIVE", "microvmId": "mvm-new", "endpoint": "mvm-new.on.aws"})
    resp = router.handler(http_event(ROUTE, "tenant-a", claims_for("tenant-a")), FakeContext())
    assert resp["statusCode"] == 200 and router.calls["forward"][0]["endpoint"] == "mvm-new.on.aws"


def test_premium_cold_requests_rotation(router):
    registry.create("tenant-p", "premium")
    registry.set_fields("tenant-p", {"codeStatus": registry.CODE_APPROVED, "approvedVersion": "v1", "state": registry.DORMANT})
    resp = router.handler(http_event(ROUTE, "tenant-p", claims_for("tenant-p")), FakeContext())
    assert resp["statusCode"] == 503
    assert router.calls["events"][0][0] == "TenantRotationRequested"
    assert router.calls["ensure"] == []


def test_upstream_error_detail_returned(router, monkeypatch):
    _activate("tenant-a", "mvm-a")
    monkeypatch.setattr(router.microvms, "call_endpoint", lambda *a, **k: microvms.EndpointResponse(500, b'{"error": "ValueError: bad sku"}'))
    resp = router.handler(http_event(ROUTE, "tenant-a", claims_for("tenant-a")), FakeContext())
    body = json.loads(resp["body"])
    assert resp["statusCode"] == 502 and body["detail"] == "ValueError: bad sku"


def test_retry_after_rotation(router, monkeypatch):
    _activate("tenant-a", "mvm-old")
    seen = []

    def flaky(endpoint, path, token, **kw):
        seen.append(endpoint)
        if len(seen) == 1:
            # Simulate a rotation between registry read and the call.
            registry.acquire_lease("tenant-a", "o2", 60)
            registry.activate("tenant-a", 1, "o2", {"microvmId": "mvm-new", "endpoint": "mvm-new.on.aws"}, "mvm-old")
            return microvms.EndpointResponse(502, b"")
        return microvms.EndpointResponse(200, b'{"result": 1}')

    monkeypatch.setattr(router.microvms, "call_endpoint", flaky)
    resp = router.handler(http_event(ROUTE, "tenant-a", claims_for("tenant-a")), FakeContext())
    assert resp["statusCode"] == 200 and seen[1] == "mvm-new.on.aws"


def test_bad_json_body(router):
    _activate("tenant-a", "mvm-a")
    event = http_event(ROUTE, "tenant-a", claims_for("tenant-a"))
    event["body"] = "{not json"
    assert router.handler(event, FakeContext())["statusCode"] == 400


def test_timeout_budget_exhausted(router):
    _activate("tenant-a", "mvm-a")
    resp = router.handler(http_event(ROUTE, "tenant-a", claims_for("tenant-a")), FakeContext(remaining_ms=2500))
    assert resp["statusCode"] == 503 and router.calls["forward"] == []


def test_cold_start_timeout_returns_503_not_a_crash(registry_table, monkeypatch):
    # A slow MicroVM start used to outlast the Router's own Lambda timeout,
    # so API Gateway answered a bare 500. Now the Router stops waiting first.
    from botocore.exceptions import ReadTimeoutError

    mod = load_handler("router", name="router_cold_timeout")
    monkeypatch.setenv("PROVISIONER_FUNCTION", "provisioner")
    monkeypatch.setattr(mod.metrics, "emit", lambda *a, **k: None)

    class SlowLambda:
        def invoke(self, **_):
            raise ReadTimeoutError(endpoint_url="https://lambda.us-east-1.amazonaws.com")

    monkeypatch.setattr(mod, "_lambda_client", SlowLambda)
    registry.create("tenant-a", "basic")
    registry.set_fields("tenant-a", {"codeStatus": registry.CODE_APPROVED, "approvedVersion": "v1", "state": registry.DORMANT})
    resp = mod.handler(http_event(ROUTE, "tenant-a", claims_for("tenant-a")), FakeContext())
    assert resp["statusCode"] == 503 and resp["headers"]["retry-after"] == "5"


def test_provisioner_client_waits_less_than_router_timeout_and_never_retries(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    mod = load_handler("router", name="router_client_config")
    cfg = mod._lambda_client().meta.config
    assert cfg.read_timeout == 20 < 29
    assert cfg.retries["total_max_attempts"] == 1
