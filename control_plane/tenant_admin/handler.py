"""Platform admin routes (``platform-admin`` group only).

* ``GET    /admin/tenants``                  list tenants
* ``POST   /admin/tenants``                  onboard ``{"tenantId", "tier"}``
* ``PATCH  /admin/tenants/{tenantId}``       ``{"tier"}`` or ``{"state": "SUSPENDED_BY_ADMIN" | "DORMANT"}``
* ``DELETE /admin/tenants/{tenantId}``       offboard, body ``{"confirm": "<tenantId>"}``
"""

import json
import os
import time

import boto3
from botocore.exceptions import ClientError

from saas_shared import claims, events, microvms, naming, registry, responses, tenant_ids, tiers

_secrets = None
_sfn = None


def _secrets_client():
    global _secrets
    if _secrets is None:
        _secrets = boto3.client("secretsmanager")
    return _secrets


def _sfn_client():
    global _sfn
    if _sfn is None:
        _sfn = boto3.client("stepfunctions")
    return _sfn


def _public(item: dict) -> dict:
    keys = (
        "tenantId",
        "tier",
        "state",
        "codeStatus",
        "approvedVersion",
        "codeVersion",
        "microvmId",
        "imageVersion",
        "generation",
        "lastActive",
        "expiresAt",
        "lastError",
    )
    return {k: item.get(k) for k in keys if k in item}


def onboard(body: dict) -> dict:
    tenant_id = body.get("tenantId")
    tier = body.get("tier", "basic")
    if not tenant_ids.is_valid(tenant_id) or tier not in tiers.names():
        return responses.error(400, "bad_request")
    try:
        item = registry.create(tenant_id, tier)
    except registry.ConditionFailed:
        return responses.error(409, "conflict")
    # Create the tenant's config secret so the secret path exists from day one.
    try:
        _secrets_client().create_secret(
            Name=f"{naming.secret_prefix(tenant_id)}config",
            SecretString=json.dumps({}),
            KmsKeyId=os.environ["KMS_KEY_ARN"],
            Tags=[{"Key": "tenantId", "Value": tenant_id}],
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceExistsException":
            raise
    events.publish(events.TENANT_ONBOARDED, {"tenantId": tenant_id, "tier": tier})
    return responses.json_response(201, _public(item))


def update(tenant_id: str, body: dict) -> dict:
    item = registry.get(tenant_id)
    if item is None or item.get("state") in (registry.OFFBOARDING, registry.OFFBOARDED):
        return responses.error(404, "not_found")

    if "tier" in body:
        tier = body["tier"]
        if tier not in tiers.names():
            return responses.error(400, "bad_request")
        if tier == item.get("tier"):
            return responses.json_response(200, _public(item))
        item = registry.set_fields(tenant_id, {"tier": tier})
        if item.get("microvmId") or item.get("codeStatus") == registry.CODE_APPROVED:
            events.publish(events.TENANT_ROTATION_REQUESTED, {"tenantId": tenant_id, "reason": f"tier-change:{tier}"})
        return responses.json_response(200, _public(item))

    state = body.get("state")
    if state == registry.SUSPENDED_BY_ADMIN:
        item = registry.set_fields(tenant_id, {"state": registry.SUSPENDED_BY_ADMIN}, removes=("endpoint",))
        for vm_id in (item.get("microvmId"), item.get("drainingMicrovmId")):
            if vm_id:
                microvms.terminate(vm_id)
        item = registry.set_fields(tenant_id, {}, removes=("microvmId", "drainingMicrovmId", "drainingSince", "expiresAt", "startedAt"))
        return responses.json_response(200, _public(item))
    if state == registry.DORMANT and item.get("state") == registry.SUSPENDED_BY_ADMIN:
        item = registry.set_fields(tenant_id, {"state": registry.DORMANT}, require_states=(registry.SUSPENDED_BY_ADMIN,))
        return responses.json_response(200, _public(item))
    return responses.error(400, "bad_request")


def offboard(tenant_id: str, body: dict) -> dict:
    # Offboarding deletes tenant data. Require the caller to repeat the ID.
    if body.get("confirm") != tenant_id:
        return responses.error(400, "bad_request")
    item = registry.get(tenant_id)
    if item is None or item.get("state") == registry.OFFBOARDED:
        return responses.error(404, "not_found")
    registry.set_fields(tenant_id, {"state": registry.OFFBOARDING, "offboardingStartedAt": int(time.time())})
    execution = _sfn_client().start_execution(
        stateMachineArn=os.environ["OFFBOARDING_STATE_MACHINE_ARN"],
        name=f"{tenant_id}-{int(time.time())}",
        input=json.dumps({"tenantId": tenant_id}),
    )
    return responses.json_response(202, {"tenantId": tenant_id, "state": registry.OFFBOARDING, "executionArn": execution["executionArn"]})


def handler(event, context):
    caller = claims.caller_from_event(event)
    if caller is None or caller.token_use not in (None, "access") or not caller.in_group(claims.PLATFORM_ADMIN):
        return responses.error(403, "forbidden")
    route = event.get("routeKey", "")
    try:
        body = responses.parse_json_body(event, 16_384)
    except ValueError:
        return responses.error(400, "bad_request")
    if not isinstance(body, dict):
        return responses.error(400, "bad_request")

    if route == "GET /admin/tenants":
        return responses.json_response(200, {"tenants": [_public(i) for i in registry.all_tenants()]})
    if route == "POST /admin/tenants":
        return onboard(body)

    tenant_id = (event.get("pathParameters") or {}).get("tenantId")
    if not tenant_ids.is_valid(tenant_id):
        return responses.error(400, "bad_request")
    if route == "PATCH /admin/tenants/{tenantId}":
        return update(tenant_id, body)
    if route == "DELETE /admin/tenants/{tenantId}":
        return offboard(tenant_id, body)
    return responses.error(404, "not_found")
