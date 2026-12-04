"""Sample tenant code: reshape an inbound webhook and sign it.

Reads the signing key from the tenant's own secret
(``<prefix>/tenants/<tenantId>/config``, field ``signingKey``). The secret
path is the only one the tenant-scoped credentials can read.

Input:  {"event": "order.created", "data": {"id": "o-1", "amount_cents": 1250}}
Output: {"payload": {...}, "signature": "<hex hmac-sha256>"}
"""

import hashlib
import hmac
import json
import os
import time

import boto3

# Created on first use so importing this module makes no AWS calls. A
# module-level client also works (see docs/tenant-code-contract.md).
_sm_client = None


def _sm():
    global _sm_client
    if _sm_client is None:
        _sm_client = boto3.client("secretsmanager")
    return _sm_client


SECRET_ID = os.environ["TENANT_SECRET_PREFIX"] + "config"
_key_cache: dict[str, tuple[bytes, float]] = {}


def _signing_key() -> bytes:
    cached = _key_cache.get("k")
    if cached and cached[1] > time.time():
        return cached[0]
    secret = json.loads(_sm().get_secret_value(SecretId=SECRET_ID)["SecretString"] or "{}")
    key = str(secret.get("signingKey") or "unset").encode()
    _key_cache["k"] = (key, time.time() + 300)
    return key


def handle(event, context):
    event = event or {}
    data = event.get("data") or {}
    payload = {
        "type": str(event.get("event", "unknown")),
        "id": str(data.get("id", "")),
        "amount": round(int(data.get("amount_cents", 0)) / 100, 2),
        "receivedAt": int(time.time()),
        "tenantId": context["tenantId"],
    }
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.new(_signing_key(), body, hashlib.sha256).hexdigest()
    return {"payload": payload, "signature": signature}
