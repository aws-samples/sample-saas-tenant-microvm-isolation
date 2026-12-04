"""Tenant registry (DynamoDB) access.

Partition key ``tenantId``. All state transitions that could race use
conditional writes: provisioning takes a lease, and switching a tenant to a new
MicroVM is conditional on the ``generation`` counter.
"""

import os
import time
from decimal import Decimal
from typing import Any

import boto3
from boto3.dynamodb.conditions import Attr
from botocore.exceptions import ClientError

# Tenant states
ONBOARDED = "ONBOARDED"
PROVISIONING = "PROVISIONING"
ACTIVE = "ACTIVE"
DORMANT = "DORMANT"
SUSPENDED_BY_ADMIN = "SUSPENDED_BY_ADMIN"
OFFBOARDING = "OFFBOARDING"
OFFBOARDED = "OFFBOARDED"

# Code states
CODE_NONE = "NONE"
CODE_SCANNING = "SCANNING"
CODE_APPROVED = "APPROVED"
CODE_REJECTED = "REJECTED"

# States in which the Router may never send traffic to the tenant.
BLOCKED_STATES = frozenset({SUSPENDED_BY_ADMIN, OFFBOARDING, OFFBOARDED})

STATE_INDEX = "state-index"

_table = None


class ConditionFailed(Exception):
    """A conditional write lost a race or the item was in an unexpected state."""


def table():
    global _table
    if _table is None:
        _table = boto3.resource("dynamodb").Table(os.environ["REGISTRY_TABLE"])
    return _table


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _update(tenant_id: str, sets: dict[str, Any], removes: tuple[str, ...] = (), condition=None) -> dict:
    # DynamoDB rejects an update that both SETs and REMOVEs the same attribute.
    # Setting wins: callers such as offboarding's finalize remove "everything
    # else" and may list attributes that set_fields also writes (updatedAt).
    removes = tuple(dict.fromkeys(k for k in removes if k not in sets))
    names = {}
    values = {}
    parts = []
    for i, (key, val) in enumerate(sets.items()):
        names[f"#s{i}"] = key
        values[f":s{i}"] = val
        parts.append(f"#s{i} = :s{i}")
    expr = ""
    if parts:
        expr += "SET " + ", ".join(parts)
    if removes:
        for j, key in enumerate(removes):
            names[f"#r{j}"] = key
        expr += " REMOVE " + ", ".join(f"#r{j}" for j in range(len(removes)))
    kwargs = {
        "Key": {"tenantId": tenant_id},
        "UpdateExpression": expr.strip(),
        "ExpressionAttributeNames": names,
        "ReturnValues": "ALL_NEW",
    }
    if values:
        kwargs["ExpressionAttributeValues"] = values
    if condition is not None:
        kwargs["ConditionExpression"] = condition
    try:
        return _plain(table().update_item(**kwargs)["Attributes"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise ConditionFailed(tenant_id) from exc
        raise


def get(tenant_id: str, consistent: bool = True) -> dict | None:
    item = table().get_item(Key={"tenantId": tenant_id}, ConsistentRead=consistent).get("Item")
    return _plain(item) if item else None


def create(tenant_id: str, tier: str, now: int | None = None) -> dict:
    now = now or int(time.time())
    item = {
        "tenantId": tenant_id,
        "tier": tier,
        "state": ONBOARDED,
        "codeStatus": CODE_NONE,
        "generation": 0,
        "createdAt": now,
        "updatedAt": now,
    }
    try:
        table().put_item(Item=item, ConditionExpression=Attr("tenantId").not_exists())
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
            raise ConditionFailed(tenant_id) from exc
        raise
    return item


def set_fields(tenant_id: str, fields: dict[str, Any], removes: tuple[str, ...] = (), require_states: tuple[str, ...] | None = None) -> dict:
    cond = Attr("tenantId").exists()
    if require_states:
        cond = cond & Attr("state").is_in(list(require_states))
    return _update(tenant_id, {**fields, "updatedAt": int(time.time())}, removes, cond)


def set_code_scanning(tenant_id: str, upload_key: str) -> dict:
    cond = Attr("tenantId").exists() & ~Attr("state").is_in(list(BLOCKED_STATES))
    return _update(tenant_id, {"codeStatus": CODE_SCANNING, "pendingUploadKey": upload_key, "updatedAt": int(time.time())}, (), cond)


def acquire_lease(tenant_id: str, owner: str, seconds: int, now: int | None = None) -> dict:
    """Take the provisioning lease. Raises ConditionFailed if someone holds it."""
    now = now or int(time.time())
    cond = Attr("tenantId").exists() & ~Attr("state").is_in(list(BLOCKED_STATES)) & (Attr("leaseUntil").not_exists() | Attr("leaseUntil").lt(now))
    return _update(tenant_id, {"leaseOwner": owner, "leaseUntil": now + seconds}, (), cond)


def release_lease(tenant_id: str, owner: str) -> None:
    try:
        _update(tenant_id, {}, ("leaseOwner", "leaseUntil"), Attr("leaseOwner").eq(owner))
    except ConditionFailed:
        pass


def activate(tenant_id: str, expected_generation: int, owner: str, vm: dict[str, Any], draining_microvm_id: str | None) -> dict:
    """Point the tenant at a new MicroVM. Conditional on generation and lease."""
    sets = {
        **vm,
        "state": ACTIVE,
        "generation": expected_generation + 1,
        "updatedAt": int(time.time()),
    }
    removes: tuple[str, ...] = ("leaseOwner", "leaseUntil", "lastError")
    if draining_microvm_id:
        sets["drainingMicrovmId"] = draining_microvm_id
        sets["drainingSince"] = int(time.time())
    cond = Attr("generation").eq(expected_generation) & Attr("leaseOwner").eq(owner) & ~Attr("state").is_in(list(BLOCKED_STATES))
    return _update(tenant_id, sets, removes, cond)


def mark_dormant(tenant_id: str, microvm_id: str) -> None:
    """Clear the current MicroVM if it is still the one recorded."""
    try:
        _update(
            tenant_id,
            {"state": DORMANT, "updatedAt": int(time.time())},
            ("microvmId", "endpoint", "expiresAt", "startedAt"),
            Attr("microvmId").eq(microvm_id) & Attr("state").eq(ACTIVE),
        )
    except ConditionFailed:
        pass


def clear_draining(tenant_id: str, microvm_id: str) -> None:
    try:
        _update(tenant_id, {}, ("drainingMicrovmId", "drainingSince"), Attr("drainingMicrovmId").eq(microvm_id))
    except ConditionFailed:
        pass


def touch_last_active(tenant_id: str, now: int, min_interval: int = 60) -> None:
    """Record activity at most once per ``min_interval`` seconds per tenant."""
    try:
        _update(
            tenant_id,
            {"lastActive": now},
            (),
            Attr("tenantId").exists() & (Attr("lastActive").not_exists() | Attr("lastActive").lt(now - min_interval)),
        )
    except ConditionFailed:
        pass


def record_error(tenant_id: str, message: str, owner: str | None = None) -> None:
    sets = {"lastError": message[:500], "updatedAt": int(time.time())}
    try:
        if owner:
            _update(tenant_id, sets, ("leaseOwner", "leaseUntil"), Attr("leaseOwner").eq(owner))
        else:
            _update(tenant_id, sets, (), Attr("tenantId").exists())
    except ConditionFailed:
        pass


def tenants_in_states(states: tuple[str, ...]) -> list[str]:
    ids: list[str] = []
    for state in states:
        kwargs = {
            "IndexName": STATE_INDEX,
            "KeyConditionExpression": "#st = :st",
            "ExpressionAttributeNames": {"#st": "state"},
            "ExpressionAttributeValues": {":st": state},
        }
        while True:
            resp = table().query(**kwargs)
            ids.extend(item["tenantId"] for item in resp.get("Items", []))
            if "LastEvaluatedKey" not in resp:
                break
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
    return ids


def all_tenants() -> list[dict]:
    items: list[dict] = []
    kwargs: dict = {}
    while True:
        resp = table().scan(**kwargs)
        items.extend(_plain(i) for i in resp.get("Items", []))
        if "LastEvaluatedKey" not in resp:
            return items
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
