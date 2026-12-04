import pytest

from saas_shared import registry


def test_create_is_conditional(registry_table):
    registry.create("tenant-a", "basic")
    with pytest.raises(registry.ConditionFailed):
        registry.create("tenant-a", "premium")
    assert registry.get("tenant-a")["tier"] == "basic"


def test_lease_excludes_second_owner(registry_table):
    registry.create("tenant-a", "basic")
    registry.acquire_lease("tenant-a", "owner-1", 60, now=1000)
    with pytest.raises(registry.ConditionFailed):
        registry.acquire_lease("tenant-a", "owner-2", 60, now=1010)
    # Expired lease can be taken over.
    registry.acquire_lease("tenant-a", "owner-2", 60, now=2000)
    assert registry.get("tenant-a")["leaseOwner"] == "owner-2"


def test_lease_refused_for_blocked_tenant(registry_table):
    registry.create("tenant-a", "basic")
    registry.set_fields("tenant-a", {"state": registry.OFFBOARDING})
    with pytest.raises(registry.ConditionFailed):
        registry.acquire_lease("tenant-a", "owner-1", 60)


def test_activate_requires_generation_and_lease(registry_table):
    registry.create("tenant-a", "basic")
    registry.acquire_lease("tenant-a", "owner-1", 60)
    vm = {"microvmId": "mvm-1", "endpoint": "e1.example", "expiresAt": 1}
    with pytest.raises(registry.ConditionFailed):
        registry.activate("tenant-a", expected_generation=5, owner="owner-1", vm=vm, draining_microvm_id=None)
    with pytest.raises(registry.ConditionFailed):
        registry.activate("tenant-a", expected_generation=0, owner="someone-else", vm=vm, draining_microvm_id=None)
    item = registry.activate("tenant-a", expected_generation=0, owner="owner-1", vm=vm, draining_microvm_id=None)
    assert item["state"] == registry.ACTIVE and item["generation"] == 1 and "leaseOwner" not in item


def test_activate_records_draining(registry_table):
    registry.create("tenant-a", "basic")
    registry.acquire_lease("tenant-a", "o", 60)
    registry.activate("tenant-a", 0, "o", {"microvmId": "mvm-1", "endpoint": "e1"}, None)
    registry.acquire_lease("tenant-a", "o2", 60)
    item = registry.activate("tenant-a", 1, "o2", {"microvmId": "mvm-2", "endpoint": "e2"}, "mvm-1")
    assert item["microvmId"] == "mvm-2" and item["drainingMicrovmId"] == "mvm-1"


def test_mark_dormant_only_if_still_current(registry_table):
    registry.create("tenant-a", "basic")
    registry.acquire_lease("tenant-a", "o", 60)
    registry.activate("tenant-a", 0, "o", {"microvmId": "mvm-2", "endpoint": "e2"}, None)
    registry.mark_dormant("tenant-a", "mvm-1")  # stale ID: no change
    assert registry.get("tenant-a")["state"] == registry.ACTIVE
    registry.mark_dormant("tenant-a", "mvm-2")
    item = registry.get("tenant-a")
    assert item["state"] == registry.DORMANT and "microvmId" not in item


def test_touch_last_active_is_rate_limited(registry_table):
    registry.create("tenant-a", "basic")
    registry.touch_last_active("tenant-a", 1000)
    registry.touch_last_active("tenant-a", 1030)
    assert registry.get("tenant-a")["lastActive"] == 1000
    registry.touch_last_active("tenant-a", 1100)
    assert registry.get("tenant-a")["lastActive"] == 1100


def test_tenants_in_states(registry_table):
    registry.create("tenant-a", "basic")
    registry.create("tenant-b", "basic")
    registry.set_fields("tenant-b", {"state": registry.ACTIVE})
    assert registry.tenants_in_states((registry.ACTIVE,)) == ["tenant-b"]
