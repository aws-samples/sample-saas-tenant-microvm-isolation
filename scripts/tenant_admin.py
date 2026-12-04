#!/usr/bin/env python3
"""Tenant and platform admin actions.

python scripts/tenant_admin.py status   --tenant tenant-a
python scripts/tenant_admin.py upload   --tenant tenant-a --dir sample_tenants/tenant-a-pricing-rules
python scripts/tenant_admin.py list
python scripts/tenant_admin.py tier     --tenant tenant-a --tier premium
python scripts/tenant_admin.py suspend  --tenant tenant-a
python scripts/tenant_admin.py resume   --tenant tenant-a
python scripts/tenant_admin.py offboard --tenant tenant-b --confirm tenant-b   # deletes tenant data
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402
from demo_bootstrap import PLATFORM_ADMIN  # noqa: E402


def show(status, body):
    print(f"HTTP {status}")
    print(json.dumps(body, indent=2, default=str))
    if status >= 400:
        sys.exit(1)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["status", "upload", "list", "tier", "suspend", "resume", "offboard"])
    p.add_argument("--tenant")
    p.add_argument("--dir")
    p.add_argument("--tier", choices=["basic", "premium"])
    p.add_argument("--confirm")
    p.add_argument("--wait", action="store_true", help="after upload, wait for the new version to be ACTIVE")
    a = p.parse_args()
    admin = f"admin@{a.tenant}.example.com" if a.tenant else None

    if a.action == "status":
        show(*common.api("GET", f"/tenants/{a.tenant}/status", admin))
    elif a.action == "upload":
        before = common.api("GET", f"/tenants/{a.tenant}/status", admin)[1].get("approvedVersion")
        upload_id = common.upload_code(a.tenant, admin, Path(a.dir))
        print(f"uploaded {upload_id}; scan workflow started")
        if a.wait:
            body = common.wait_for(
                a.tenant,
                admin,
                lambda b: b.get("approvedVersion") != before and b.get("codeVersion") == b.get("approvedVersion") or b.get("codeStatus") == "REJECTED",
            )
            show(200, body)
    elif a.action == "list":
        show(*common.api("GET", "/admin/tenants", PLATFORM_ADMIN))
    elif a.action == "tier":
        show(*common.api("PATCH", f"/admin/tenants/{a.tenant}", PLATFORM_ADMIN, {"tier": a.tier}))
    elif a.action == "suspend":
        show(*common.api("PATCH", f"/admin/tenants/{a.tenant}", PLATFORM_ADMIN, {"state": "SUSPENDED_BY_ADMIN"}))
    elif a.action == "resume":
        show(*common.api("PATCH", f"/admin/tenants/{a.tenant}", PLATFORM_ADMIN, {"state": "DORMANT"}))
    elif a.action == "offboard":
        if a.confirm != a.tenant:
            sys.exit("Offboarding deletes the tenant's code, data, secrets, and logs. Pass --confirm <tenantId> to proceed.")
        show(*common.api("DELETE", f"/admin/tenants/{a.tenant}", PLATFORM_ADMIN, {"confirm": a.confirm}))


if __name__ == "__main__":
    main()
