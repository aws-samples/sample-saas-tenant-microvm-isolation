"""Tenant lifecycle events on the custom EventBridge bus."""

import json
import os

import boto3

SOURCE = "saas.microvm.control-plane"

TENANT_ONBOARDED = "TenantOnboarded"
TENANT_CODE_APPROVED = "TenantCodeApproved"
TENANT_CODE_REJECTED = "TenantCodeRejected"
TENANT_ROTATION_REQUESTED = "TenantRotationRequested"
TENANT_PROVISIONED = "TenantProvisioned"
TENANT_PROVISIONING_FAILED = "TenantProvisioningFailed"
TENANT_OFFBOARDED = "TenantOffboarded"

_client = None


def _events():
    global _client
    if _client is None:
        _client = boto3.client("events")
    return _client


def publish(detail_type: str, detail: dict, bus_name: str | None = None) -> None:
    bus = bus_name or os.environ["EVENT_BUS_NAME"]
    resp = _events().put_events(
        Entries=[
            {
                "Source": SOURCE,
                "DetailType": detail_type,
                "Detail": json.dumps(detail, default=str),
                "EventBusName": bus,
            }
        ]
    )
    if resp.get("FailedEntryCount"):
        raise RuntimeError(f"failed to publish {detail_type}")
