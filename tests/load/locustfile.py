"""Noisy-neighbor load test .

Tenant A bursts while tenant B sends steady low traffic. Compare tenant B's
p95 in the Locust report with its baseline run (B alone). Pass criterion: B's p95 changes by less than 10%.

  # Baseline: only the steady neighbor
  locust -f tests/load/locustfile.py --headless -u 2 -r 2 -t 5m NeighborUser
  # Burst: noisy tenant plus the neighbor
  locust -f tests/load/locustfile.py --headless -u 52 -r 10 -t 5m

Tokens come from scripts/common.py, so run demo_bootstrap.py first.
"""

import sys
from pathlib import Path

from locust import HttpUser, between, constant, task

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import common  # noqa: E402

HOST = common.outputs()["ApiUrl"]
CART = {"items": [{"sku": "A-100", "qty": 3}, {"sku": "A-300", "qty": 12}], "coupon": "SAVE10"}


class NoisyTenantUser(HttpUser):
    """Tenant A, as fast as it can."""

    host = HOST
    weight = 50
    wait_time = constant(0)

    def on_start(self):
        self.client.headers["Authorization"] = f"Bearer {common.access_token('user@tenant-a.example.com')}"

    @task
    def price(self):
        self.client.post("/tenants/tenant-a/run", json=CART, name="tenant-a (noisy)")


class NeighborUser(HttpUser):
    """Tenant B, steady."""

    host = HOST
    weight = 2
    wait_time = between(0.5, 1.0)

    def on_start(self):
        self.client.headers["Authorization"] = f"Bearer {common.access_token('user@tenant-b.example.com')}"

    @task
    def transform(self):
        self.client.post("/tenants/tenant-b/run", json={"event": "order.created", "data": {"id": "o-1", "amount_cents": 999}}, name="tenant-b (neighbor)")
