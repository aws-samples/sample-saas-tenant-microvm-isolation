#!/usr/bin/env python3
"""Set up the demo after `cdk deploy`.

Creates a platform admin, onboards three tenants, creates one admin and one
user per tenant, stores tenant-b's signing key, uploads each tenant's code,
and waits until every tenant has an ACTIVE MicroVM.

  tenant-a      basic   sample_tenants/tenant-a-pricing-rules
  tenant-b      basic   sample_tenants/tenant-b-webhook-transform
  tenant-probe  basic   sample_tenants/isolation-probe   (used by the isolation tests)

Passwords are random and stored in .demo-users.json (mode 0600, git-ignored).
"""

import argparse
import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import boto3  # noqa: E402
import common  # noqa: E402

PLATFORM_ADMIN = "platform-admin@example.com"
TENANTS = {
    "tenant-a": ("basic", "tenant-a-pricing-rules"),
    "tenant-b": ("basic", "tenant-b-webhook-transform"),
    "tenant-probe": ("basic", "isolation-probe"),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--no-wait", action="store_true")
    args = parser.parse_args()

    print("Creating users...")
    common.ensure_user(PLATFORM_ADMIN, "platform-admin")
    for tenant_id in TENANTS:
        common.ensure_user(f"admin@{tenant_id}.example.com", "tenant-admin", tenant_id)
        common.ensure_user(f"user@{tenant_id}.example.com", "tenant-user", tenant_id)

    print("Onboarding tenants...")
    for tenant_id, (tier, _) in TENANTS.items():
        status, body = common.api("POST", "/admin/tenants", PLATFORM_ADMIN, {"tenantId": tenant_id, "tier": tier})
        if status not in (201, 409):
            sys.exit(f"onboarding {tenant_id} failed: {status} {body}")
        print(f"  {tenant_id}: {'created' if status == 201 else 'already exists'}")

    sm = boto3.client("secretsmanager", region_name=common.region())
    secret_id = f"{common.prefix()}/tenants/tenant-b/config"
    sm.put_secret_value(SecretId=secret_id, SecretString=json.dumps({"signingKey": secrets.token_hex(32)}))
    print(f"Stored signing key in {secret_id}")

    print("Uploading tenant code...")
    for tenant_id, (_, sample) in TENANTS.items():
        upload_id = common.upload_code(tenant_id, f"admin@{tenant_id}.example.com", common.ROOT / "sample_tenants" / sample)
        print(f"  {tenant_id}: upload {upload_id}")

    if args.no_wait:
        return
    print("Waiting for scans and MicroVMs (first image builds and scans can take several minutes)...")
    for tenant_id in TENANTS:
        body = common.wait_for(tenant_id, f"admin@{tenant_id}.example.com", lambda b: b.get("state") == "ACTIVE" and b.get("codeVersion"), label="ACTIVE")
        if body.get("codeStatus") == "REJECTED":
            sys.exit(f"{tenant_id} code was rejected: {body.get('rejection')}")
    print("\nAll tenants ACTIVE. Try:")
    print('  python scripts/invoke.py --tenant tenant-a --data \'{"items": [{"sku": "A-100", "qty": 3}], "coupon": "SAVE10"}\'')


if __name__ == "__main__":
    main()
