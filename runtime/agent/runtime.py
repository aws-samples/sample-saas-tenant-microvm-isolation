"""Runtime state of one MicroVM: which tenant it is bound to and its worker.

Lifecycle:

1. Image build: the agent starts, warms up, and ``/ready`` returns 200.
   Lambda snapshots the MicroVM. No tenant data exists yet.
2. ``/run`` (once per MicroVM): bind to one tenant, download and verify that
   tenant's code, generate per-VM secrets, start the worker.
3. ``/invoke``: serve requests for the bound tenant only.
4. ``/resume``: check the worker and drop cached credentials.
"""

import json
import os
import threading
import time
from pathlib import Path

from agent import code_loader, telemetry
from agent.credential_server import PORT as CRED_PORT
from agent.credential_server import CredentialStore
from agent.validation import RunPayload, ValidationError, parse_envelope, parse_run_payload
from agent.worker_supervisor import WorkerError, WorkerSupervisor, WorkerTimeout

CODE_ROOT = Path(os.environ.get("TENANT_CODE_ROOT", "/tenant/code"))
VALIDATE_BUNDLE = Path(__file__).resolve().parent.parent / "validate_bundle"
DEFAULT_TIMEOUT = 20


class HookError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class Runtime:
    def __init__(self) -> None:
        self.creds = CredentialStore()
        self._run_lock = threading.Lock()
        self.warm = False
        self.bound: RunPayload | None = None
        self.microvm_id: str | None = None
        self.worker: WorkerSupervisor | None = None
        self.handler_timeout = DEFAULT_TIMEOUT
        self.failed_reason: str | None = None

    # ----- build time ---------------------------------------------------
    def warm_up(self) -> None:
        # Import what the hot path uses so the snapshot already contains it.
        import hashlib  # noqa: F401
        import ssl  # noqa: F401
        import urllib.request  # noqa: F401
        import zipfile  # noqa: F401

        self.warm = True
        telemetry.log("info", "runtime warmed up, ready for snapshot")

    def validate(self) -> None:
        """Image /validate hook: run the mock bundle end to end."""
        sup = WorkerSupervisor(VALIDATE_BUNDLE, {"TENANT_ID": "validate"}, socket_name="validate.sock")
        sup.start()
        try:
            reply = sup.call({"probe": "validate"}, {"tenantId": "validate", "requestId": "validate", "deadlineMs": int(time.time() * 1000) + 5000}, 10)
            if not reply.get("ok") or reply.get("result", {}).get("status") != "ok":
                raise HookError(500, "validate bundle failed")
        finally:
            sup.stop()

    # ----- run hook -----------------------------------------------------
    def run(self, body: bytes) -> None:
        if not self._run_lock.acquire(blocking=False):
            raise HookError(409, "run already in progress")
        try:
            if self.bound is not None:
                # Only the first /run may bind this MicroVM. Anything later,
                # including a call from code inside the VM, is rejected.
                raise HookError(409, "already initialized")
            try:
                outer = json.loads(body or b"{}")
                payload = parse_run_payload(json.loads(outer.get("runHookPayload") or "{}"))
            except (ValueError, ValidationError) as exc:
                raise HookError(400, f"invalid run payload: {exc}") from exc
            self.microvm_id = str(outer.get("microvmId", ""))[:256]
            telemetry.set_context(tenantId=payload.tenant_id, microvmId=self.microvm_id, codeVersion=payload.code_version)

            started = time.monotonic()
            code_dir = code_loader.install(payload.code_url, payload.code_sha256, CODE_ROOT, payload.code_version)
            manifest = json.loads((code_dir / "manifest.json").read_text())
            self.handler_timeout = int(manifest.get("timeoutSeconds", DEFAULT_TIMEOUT))

            token = self.creds.rotate_token()
            env = {
                "TENANT_ID": payload.tenant_id,
                "TENANT_TIER": payload.tier,
                "TENANT_DATA_BUCKET": payload.data_bucket,
                "TENANT_DATA_PREFIX": f"tenants/{payload.tenant_id}/data/",
                "TENANT_SECRET_PREFIX": payload.secret_prefix,
                "AWS_REGION": payload.region,
                "AWS_DEFAULT_REGION": payload.region,
                "AWS_CONTAINER_CREDENTIALS_FULL_URI": f"http://127.0.0.1:{CRED_PORT}/creds",
                "AWS_CONTAINER_AUTHORIZATION_TOKEN": token,
                "AWS_EC2_METADATA_DISABLED": "true",
            }
            worker = WorkerSupervisor(code_dir, env)
            worker.start()
            self.worker = worker
            self.bound = payload
            telemetry.metric({"RunHookMs": (time.monotonic() - started) * 1000})
            telemetry.log("info", "bound to tenant", privilegeDrop=worker.privilege_drop)
        except code_loader.BundleError as exc:
            self.failed_reason = str(exc)
            raise HookError(500, f"bundle rejected: {exc}") from exc
        except WorkerError as exc:
            self.failed_reason = str(exc)
            raise HookError(500, f"worker failed to start: {exc}") from exc
        finally:
            self._run_lock.release()

    def resume(self) -> None:
        # Credentials cached before suspend may have expired. The next Router
        # request brings fresh ones.
        self.creds.clear()
        if self.worker and not self.worker.alive():
            telemetry.log("warning", "worker not alive after resume, restarting")
            self.worker.restart()

    # ----- app traffic --------------------------------------------------
    def health(self) -> dict:
        if self.bound is None:
            return {"status": "failed" if self.failed_reason else "initializing"}
        return {
            "status": "ready" if self.worker and self.worker.alive() else "degraded",
            "tenantId": self.bound.tenant_id,
            "codeVersion": self.bound.code_version,
            "generation": self.bound.generation,
        }

    def invoke(self, body: bytes) -> tuple[int, dict]:
        if self.bound is None or self.worker is None:
            return 503, {"error": "runtime not initialized"}
        try:
            envelope = parse_envelope(json.loads(body or b"{}"), self.bound.tenant_id)
        except PermissionError:
            telemetry.metric({"EnvelopeTenantMismatch": 1})
            return 403, {"error": "forbidden"}
        except ValueError, ValidationError:
            return 400, {"error": "invalid request"}

        self.creds.set(envelope.credentials)
        started = time.monotonic()
        context = {
            "tenantId": self.bound.tenant_id,
            "requestId": envelope.request_id,
            "deadlineMs": int(time.time() * 1000) + self.handler_timeout * 1000,
        }
        try:
            reply = self.worker.call(envelope.input, context, self.handler_timeout + 1)
        except WorkerTimeout:
            return 504, {"error": f"handler exceeded {self.handler_timeout}s"}
        except WorkerError as exc:
            telemetry.log("error", "worker call failed", error=str(exc))
            return 502, {"error": "tenant worker unavailable"}
        finally:
            telemetry.metric({"InvokeMs": (time.monotonic() - started) * 1000})
        if reply.get("ok"):
            return 200, {"result": reply.get("result")}
        return 500, {"error": reply.get("error", "handler failed")}
