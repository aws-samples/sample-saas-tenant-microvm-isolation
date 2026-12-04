"""CloudWatch Embedded Metric Format (EMF) helper.

Writes one JSON line to stdout. CloudWatch Logs extracts the metrics, so no
PutMetricData call or extra permission is needed.
"""

import json
import os
import time

NAMESPACE = os.environ.get("METRICS_NAMESPACE", "SaaSMicroVM")


def emit(metrics: dict[str, float], dimensions: dict[str, str] | None = None, unit: str = "Count", **properties) -> None:
    dims = {k: v for k, v in (dimensions or {}).items() if v}
    record = {
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [
                {
                    "Namespace": NAMESPACE,
                    "Dimensions": [list(dims.keys())] if dims else [[]],
                    "Metrics": [{"Name": name, "Unit": "Milliseconds" if name.endswith("Ms") else unit} for name in metrics],
                }
            ],
        },
        **dims,
        **metrics,
        **properties,
    }
    print(json.dumps(record, default=str))
