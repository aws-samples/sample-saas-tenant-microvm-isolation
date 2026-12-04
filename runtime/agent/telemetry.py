"""Structured logs and EMF metrics from inside the MicroVM.

Everything goes to stdout. Lambda delivers MicroVM stdout to the log group
the Provisioner set in ``RunMicrovm``, which is the tenant's own log group.
"""

import json
import sys
import threading
import time

_lock = threading.Lock()
_context: dict[str, str] = {}
NAMESPACE = "SaaSMicroVM/Runtime"


def set_context(**values: str) -> None:
    _context.update({k: v for k, v in values.items() if v})


def _write(record: dict) -> None:
    line = json.dumps(record, default=str)
    with _lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


def log(level: str, message: str, **fields) -> None:
    _write({"ts": time.time(), "level": level, "source": "agent", "message": message, **_context, **fields})


def tenant_log(line: str) -> None:
    _write({"ts": time.time(), "level": "info", "source": "tenant", "message": line, **_context})


def metric(values: dict[str, float], **dims: str) -> None:
    dimensions = {**({"TenantId": _context["tenantId"]} if "tenantId" in _context else {}), **dims}
    _write(
        {
            "_aws": {
                "Timestamp": int(time.time() * 1000),
                "CloudWatchMetrics": [
                    {
                        "Namespace": NAMESPACE,
                        "Dimensions": [list(dimensions)] if dimensions else [[]],
                        "Metrics": [{"Name": k, "Unit": "Milliseconds" if k.endswith("Ms") else "Count"} for k in values],
                    }
                ],
            },
            **dimensions,
            **values,
        }
    )
