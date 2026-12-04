"""Cognito pre token generation trigger (event version V2_0).

Copies the immutable ``custom:tenantId`` attribute into the access token as a
``tenantId`` claim. The HTTP API authorizer validates access tokens, and the
Router reads ``tenantId`` from them. Access token customization requires the
Essentials or Plus feature plan on the user pool.

Users without a valid tenant ID get no claim, so every tenant route rejects
them. Platform admins have no tenant ID by design.
"""

import re

TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")


def handler(event, context):
    attrs = event.get("request", {}).get("userAttributes", {})
    tenant_id = attrs.get("custom:tenantId")
    response = event.setdefault("response", {})
    overrides = response.setdefault("claimsAndScopeOverrideDetails", {}) or {}
    response["claimsAndScopeOverrideDetails"] = overrides

    access = overrides.setdefault("accessTokenGeneration", {}) or {}
    overrides["accessTokenGeneration"] = access
    # Never let a client-supplied value through under this claim name.
    access.setdefault("claimsToSuppress", [])
    if tenant_id and TENANT_ID_RE.fullmatch(tenant_id):
        access.setdefault("claimsToAddOrOverride", {})["tenantId"] = tenant_id
    else:
        access["claimsToSuppress"].append("tenantId")
    return event
