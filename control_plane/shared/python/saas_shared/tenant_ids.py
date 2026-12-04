"""Tenant ID validation. Single source of truth for the tenant ID format.

Tenant IDs end up in S3 prefixes, Secrets Manager names, log group names, and
IAM session tags that ABAC policies interpolate into resource ARNs. A value such
as ``a/*`` or ``../b`` would widen those ARNs, so every entry point validates
tenant IDs with this module before using them.
"""

import re

TENANT_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{2,31}$"
_TENANT_ID_RE = re.compile(TENANT_ID_PATTERN)


class InvalidTenantId(ValueError):
    """Raised when a value is not a valid tenant ID."""


def is_valid(value: object) -> bool:
    return isinstance(value, str) and _TENANT_ID_RE.fullmatch(value) is not None


def require(value: object) -> str:
    if not is_valid(value):
        raise InvalidTenantId("invalid tenant ID")
    return value  # type: ignore[return-value]
