#!/usr/bin/env python3
"""Call POST /tenants/{tenantId}/run as a tenant user.

python scripts/invoke.py --tenant tenant-a --data '{"items": [{"sku": "A-100", "qty": 2}]}'
python scripts/invoke.py --tenant tenant-b --as user@tenant-a.example.com   # expect 403
"""

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--as", dest="user", help="Cognito user (default: user@<tenant>.example.com)")
    parser.add_argument("--data", default="{}", help="JSON input for the tenant handler")
    args = parser.parse_args()
    user = args.user or f"user@{args.tenant}.example.com"
    started = time.monotonic()
    status, body = common.api("POST", f"/tenants/{args.tenant}/run", user, json.loads(args.data))
    print(f"HTTP {status} in {(time.monotonic() - started) * 1000:.0f} ms")
    print(json.dumps(body, indent=2))
    sys.exit(0 if status == 200 else 1)


if __name__ == "__main__":
    main()
