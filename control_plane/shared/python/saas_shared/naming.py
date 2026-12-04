"""Resource names derived from a tenant ID. Callers must validate the ID first."""

import os


def prefix() -> str:
    return os.environ.get("APP_PREFIX", "saas-microvm")


def log_group(tenant_id: str) -> str:
    return f"/{prefix()}/tenants/{tenant_id}"


def secret_prefix(tenant_id: str) -> str:
    return f"{prefix()}/tenants/{tenant_id}/"


def code_upload_prefix(tenant_id: str) -> str:
    return f"tenants/{tenant_id}/code/uploads/"


def code_approved_key(tenant_id: str, version: str) -> str:
    return f"tenants/{tenant_id}/code/approved/{version}.zip"


def code_report_key(tenant_id: str, upload_id: str) -> str:
    return f"tenants/{tenant_id}/code/reports/{upload_id}.json"


def data_prefix(tenant_id: str) -> str:
    return f"tenants/{tenant_id}/data/"


def tenant_group(tenant_id: str) -> str:
    return f"tenant-{tenant_id}"
