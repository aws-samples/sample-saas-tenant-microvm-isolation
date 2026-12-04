"""Mock tenant handler used by the image ``/validate`` hook.

Exercises the same path a real request takes (worker start, socket RPC, JSON
round trip, an import of the platform-provided boto3), so Lambda can prefetch
the snapshot pages that hot path touches.
"""

import json


def handle(event, context):
    import boto3  # noqa: F401 - warm the platform library import

    return {"status": "ok", "echo": json.loads(json.dumps(event)), "tenantId": context["tenantId"]}
