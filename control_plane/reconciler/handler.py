"""Reconciler: keeps the registry in line with the MicroVMs that actually exist.

Runs on an EventBridge Scheduler schedule. Lambda's idle policy already
suspends and terminates idle MicroVMs, so this function does not need to stop
anything for cost reasons. It handles what the idle policy cannot:

* registry says ACTIVE, but the MicroVM is gone: mark the tenant DORMANT
* MicroVM is running, but no tenant references it: terminate it (orphan)
* a rotation left a draining MicroVM past its grace period: terminate it
* a MicroVM is near the 8-hour maximum lifetime, runs an old image version,
  or runs the wrong tier: request a rotation
* per-tenant running time, for showback
"""

import os
import time

from saas_shared import events, metrics, microvms, registry, tiers


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def reconcile(now: int | None = None) -> dict:
    now = now or int(time.time())
    rotation_lead = _int("ROTATION_LEAD_SECONDS", 1800)
    drain_grace = _int("DRAIN_GRACE_SECONDS", 120)
    orphan_age = _int("ORPHAN_MIN_AGE_SECONDS", 600)
    max_rotations = _int("MAX_ROTATIONS_PER_RUN", 20)
    interval = _int("RECONCILE_INTERVAL_SECONDS", 300)
    active_window = _int("ACTIVE_WINDOW_SECONDS", 3600)

    # Read the registry before listing MicroVMs. A MicroVM activated after this
    # read is not in the snapshot, so it can't be mistaken for a missing one.
    tenants = [t for t in registry.all_tenants() if t.get("state") != registry.OFFBOARDED]

    actual: dict[str, dict] = {}
    latest_versions: dict[str, str | None] = {}
    for arn in tiers.image_arns():
        latest_versions[arn] = microvms.latest_active_image_version(arn)
        for vm in microvms.list_microvms(arn):
            actual[vm["microvmId"]] = vm
    live = {vm_id: vm for vm_id, vm in actual.items() if vm.get("state") in microvms.LIVE_STATES}

    summary = {"dormant": 0, "orphansTerminated": 0, "drainedTerminated": 0, "rotationsRequested": 0}
    referenced: set[str] = set()
    rotations = 0

    for t in tenants:
        tenant_id = t["tenantId"]
        current = t.get("microvmId")
        draining = t.get("drainingMicrovmId")
        if current:
            referenced.add(current)
        if draining:
            referenced.add(draining)

        if draining and now - int(t.get("drainingSince", 0)) >= drain_grace:
            microvms.terminate(draining)
            registry.clear_draining(tenant_id, draining)
            summary["drainedTerminated"] += 1

        if t.get("state") != registry.ACTIVE or not current:
            continue
        if current not in live:
            registry.mark_dormant(tenant_id, current)
            summary["dormant"] += 1
            continue

        vm = live[current]
        tier_name = t.get("tier", "")
        if vm.get("state") == microvms.RUNNING:
            memory_gib = float(tiers.get(tier_name).get("memoryMiB", 0)) / 1024 if tier_name in tiers.names() else 0
            metrics.emit({"RunningBaselineGbSeconds": interval * memory_gib}, {"TenantId": tenant_id, "Tier": tier_name})

        if t.get("leaseOwner") and int(t.get("leaseUntil", 0)) > now:
            continue  # a provisioning or rotation is in progress
        if rotations >= max_rotations:
            continue

        reason = None
        recently_active = now - int(t.get("lastActive", 0)) < active_window
        if int(t.get("expiresAt", now + rotation_lead + 1)) - now < rotation_lead and (tier_name == "premium" or recently_active):
            reason = "max-lifetime"
        elif t.get("runningTier") and t.get("runningTier") != tier_name:
            reason = "tier-mismatch"
        else:
            latest = latest_versions.get(t.get("imageArn", ""))
            if latest and t.get("imageVersion") and t["imageVersion"] != latest:
                reason = "image-update"
        if reason:
            events.publish(events.TENANT_ROTATION_REQUESTED, {"tenantId": tenant_id, "reason": reason})
            rotations += 1
            summary["rotationsRequested"] += 1

    for vm_id, vm in live.items():
        if vm_id in referenced:
            continue
        started = vm.get("startedAt")
        started_ts = started.timestamp() if hasattr(started, "timestamp") else float(started or 0)
        if now - started_ts >= orphan_age:
            microvms.terminate(vm_id)
            summary["orphansTerminated"] += 1

    by_state: dict[str, int] = {}
    for vm in actual.values():
        by_state[vm.get("state", "UNKNOWN")] = by_state.get(vm.get("state", "UNKNOWN"), 0) + 1
    for state, count in by_state.items():
        metrics.emit({"MicroVMs": count}, {"State": state})
    metrics.emit({k[0].upper() + k[1:]: v for k, v in summary.items()}, {"Component": "Reconciler"})
    return summary


def handler(event, context):
    return reconcile()
