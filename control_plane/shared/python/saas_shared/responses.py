"""Uniform HTTP API responses.

Error bodies carry a short code only. They never say whether another tenant
exists, and they never include stack traces or AWS error messages.
"""

import json
from typing import Any

_MESSAGES = {
    "bad_request": "The request is not valid.",
    "forbidden": "You don't have access to this resource.",
    "not_found": "Resource not found.",
    "conflict": "The resource is not in a state that allows this request.",
    "unavailable": "The tenant runtime is not available. Retry later.",
    "upstream_error": "The tenant runtime returned an error.",
    "timeout": "The tenant runtime did not respond in time.",
    "internal_error": "Internal error.",
}


def json_response(status: int, body: Any, headers: dict | None = None) -> dict:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", **(headers or {})},
        "body": json.dumps(body, default=str),
    }


def error(status: int, code: str, request_id: str | None = None, headers: dict | None = None) -> dict:
    body = {"error": code, "message": _MESSAGES.get(code, code)}
    if request_id:
        body["requestId"] = request_id
    return json_response(status, body, headers)


def parse_json_body(event: dict, max_bytes: int = 1_048_576) -> Any:
    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        import base64

        raw = base64.b64decode(raw).decode("utf-8")
    if len(raw.encode("utf-8")) > max_bytes:
        raise ValueError("body too large")
    if not raw:
        return {}
    return json.loads(raw)
