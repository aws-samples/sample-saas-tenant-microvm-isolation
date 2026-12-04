"""Sample tenant code: price a cart with the tenant's own price table and rules.

Reads ``pricing/prices.json`` from the tenant's data prefix in S3 (written on
first use if missing). The S3 calls use the tenant-scoped credentials the
platform provides, so they can reach only ``tenants/<this tenant>/data/``.

Input:  {"items": [{"sku": "A-100", "qty": 3}], "coupon": "SAVE10"}
Output: {"lines": [...], "subtotal": ..., "discount": ..., "total": ...}
"""

import json
import os
from decimal import ROUND_HALF_UP, Decimal

import boto3
from botocore.exceptions import ClientError

DEFAULT_PRICES = {"A-100": "19.99", "A-200": "4.50", "A-300": "120.00"}
COUPONS = {"SAVE10": Decimal("0.10"), "SAVE25": Decimal("0.25")}
BULK_THRESHOLD = 10
BULK_DISCOUNT = Decimal("0.05")

BUCKET = os.environ["TENANT_DATA_BUCKET"]
KEY = os.environ["TENANT_DATA_PREFIX"] + "pricing/prices.json"

# Created on first use so importing this module makes no AWS calls. A
# module-level client also works (see docs/tenant-code-contract.md).
_s3_client = None


def _s3():
    global _s3_client
    if _s3_client is None:
        _s3_client = boto3.client("s3")
    return _s3_client


def _prices() -> dict[str, Decimal]:
    s3 = _s3()
    try:
        body = s3.get_object(Bucket=BUCKET, Key=KEY)["Body"].read()
        raw = json.loads(body)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchKey", "404"):
            raise
        raw = DEFAULT_PRICES
        s3.put_object(Bucket=BUCKET, Key=KEY, Body=json.dumps(raw).encode())
    return {sku: Decimal(price) for sku, price in raw.items()}


def _money(value: Decimal) -> str:
    return str(value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def handle(event, context):
    prices = _prices()
    lines = []
    subtotal = Decimal("0")
    for item in (event or {}).get("items", []):
        sku = str(item.get("sku"))
        qty = int(item.get("qty", 1))
        if sku not in prices or qty < 1:
            raise ValueError(f"unknown sku or bad quantity: {sku}")
        line_total = prices[sku] * qty
        if qty >= BULK_THRESHOLD:
            line_total -= line_total * BULK_DISCOUNT
        lines.append({"sku": sku, "qty": qty, "unitPrice": _money(prices[sku]), "lineTotal": _money(line_total)})
        subtotal += line_total
    rate = COUPONS.get(str((event or {}).get("coupon", "")).upper(), Decimal("0"))
    discount = subtotal * rate
    return {
        "tenantId": context["tenantId"],
        "lines": lines,
        "subtotal": _money(subtotal),
        "discount": _money(discount),
        "total": _money(subtotal - discount),
    }
