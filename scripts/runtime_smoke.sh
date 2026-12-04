#!/usr/bin/env bash
# Build the tenant runtime image locally (ARM64) and run the in-container smoke test.
# Needs Docker with ARM64 support (native on Apple silicon, or QEMU/binfmt).
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE="saas-microvm-runtime:smoke"
docker build --platform linux/arm64 -t "$IMAGE" runtime
docker run --rm --platform linux/arm64 \
  -v "$PWD/tests/runtime_smoke:/smoke:ro" \
  -v "$PWD/sample_tenants:/samples:ro" \
  "$IMAGE" python3.14 /smoke/smoke_in_container.py
