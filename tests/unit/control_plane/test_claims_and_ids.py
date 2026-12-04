import pytest

from saas_shared import claims, tenant_ids
from tests.conftest import claims_for, http_event

ROUTE = "POST /tenants/{tenantId}/run"
ALLOWED = (claims.TENANT_USER, claims.TENANT_ADMIN)


@pytest.mark.parametrize("value", ["tenant-a", "abc", "a1-b2-c3", "x" * 32])
def test_valid_tenant_ids(value):
    assert tenant_ids.is_valid(value)


@pytest.mark.parametrize(
    "value",
    ["", "ab", "-abc", "Tenant-A", "a/b", "../b", "a*", "tenant_a", "a b", "x" * 33, None, 123, "tenant-a\n", "ténant"],
)
def test_invalid_tenant_ids(value):
    assert not tenant_ids.is_valid(value)
    with pytest.raises(tenant_ids.InvalidTenantId):
        tenant_ids.require(value)


def test_matching_claim_is_allowed():
    _, tenant, err = claims.authorize_tenant_route(http_event(ROUTE, "tenant-a", claims_for("tenant-a")), ALLOWED)
    assert err is None and tenant == "tenant-a"


@pytest.mark.parametrize(
    "path_tenant,claim_tenant,groups,token_use",
    [
        ("tenant-b", "tenant-a", "[tenant-user]", "access"),  # cross-tenant
        ("tenant-a", None, "[tenant-user]", "access"),  # no claim
        ("tenant-a", "tenant-a", "[]", "access"),  # no group
        ("tenant-a", "tenant-a", "[platform-admin]", "access"),  # wrong group
        ("tenant-a", "tenant-a", "[tenant-user]", "id"),  # ID token
        ("Tenant-A", "Tenant-A", "[tenant-user]", "access"),  # bad format both sides
        ("tenant-a/../b", "tenant-a/../b", "[tenant-user]", "access"),
        ("", "tenant-a", "[tenant-user]", "access"),
    ],
)
def test_denied_cases(path_tenant, claim_tenant, groups, token_use):
    _, tenant, err = claims.authorize_tenant_route(http_event(ROUTE, path_tenant, claims_for(claim_tenant, groups, token_use)), ALLOWED)
    assert err == "forbidden" and tenant is None


def test_missing_authorizer_context_is_denied():
    _, _, err = claims.authorize_tenant_route(http_event(ROUTE, "tenant-a", None), ALLOWED)
    assert err == "forbidden"


@pytest.mark.parametrize("raw,expected", [("[a b]", {"a", "b"}), (["a", "b"], {"a", "b"}), ("[]", set()), (None, set()), ('["a","b"]', {"a", "b"})])
def test_group_parsing(raw, expected):
    assert claims._parse_groups(raw) == frozenset(expected)
