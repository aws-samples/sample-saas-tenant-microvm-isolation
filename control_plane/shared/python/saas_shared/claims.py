"""Read caller identity from an API Gateway HTTP API (payload v2) event.

The HTTP API JWT authorizer has already validated the token signature, issuer,
audience (``client_id``), and expiry before the Lambda function runs. This
module only reads the validated claims.
"""

from dataclasses import dataclass, field

from saas_shared import tenant_ids

PLATFORM_ADMIN = "platform-admin"
TENANT_ADMIN = "tenant-admin"
TENANT_USER = "tenant-user"


@dataclass(frozen=True)
class Caller:
    subject: str
    tenant_id: str | None
    groups: frozenset[str] = field(default_factory=frozenset)
    token_use: str | None = None

    def in_group(self, *names: str) -> bool:
        return any(name in self.groups for name in names)


def _parse_groups(raw: object) -> frozenset[str]:
    # HTTP API passes array claims as a string like "[a b]"; tests and other
    # integrations may pass a real list.
    if raw is None:
        return frozenset()
    if isinstance(raw, list):
        return frozenset(str(g) for g in raw)
    text = str(raw).strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return frozenset(part.strip().strip('"') for part in text.replace(",", " ").split() if part.strip())


def caller_from_event(event: dict) -> Caller | None:
    claims = event.get("requestContext", {}).get("authorizer", {}).get("jwt", {}).get("claims")
    if not isinstance(claims, dict) or not claims.get("sub"):
        return None
    tenant_id = claims.get("tenantId")
    return Caller(
        subject=str(claims["sub"]),
        tenant_id=tenant_id if tenant_ids.is_valid(tenant_id) else None,
        groups=_parse_groups(claims.get("cognito:groups")),
        token_use=claims.get("token_use"),
    )


def authorize_tenant_route(event: dict, allowed_groups: tuple[str, ...]) -> tuple[Caller | None, str | None, str | None]:
    """Check that the caller may act on the tenant in the path.

    Returns ``(caller, tenant_id, error)``. ``error`` is ``None`` on success.
    The checks fail closed: a missing claim, a malformed tenant ID, a mismatch
    between claim and path, or a missing group all deny the request.
    """
    caller = caller_from_event(event)
    if caller is None or caller.token_use not in (None, "access"):
        return None, None, "forbidden"
    path_tenant = (event.get("pathParameters") or {}).get("tenantId")
    if not tenant_ids.is_valid(path_tenant):
        return caller, None, "forbidden"
    if caller.tenant_id is None or caller.tenant_id != path_tenant:
        return caller, None, "forbidden"
    if not caller.in_group(*allowed_groups):
        return caller, None, "forbidden"
    return caller, path_tenant, None
