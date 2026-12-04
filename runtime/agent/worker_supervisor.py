"""Starts and supervises the tenant worker process.

The worker runs as the ``tenant`` user with:

* a clean environment built from an allow list (nothing inherited from the
  agent, so no execution role credentials or platform variables leak in)
* its own process group, so the agent can kill everything it started
* ``PR_SET_NO_NEW_PRIVS`` and resource limits (processes, open files, file
  size, core dumps), which the worker applies to itself before it imports
  any tenant code

Memory is not capped with RLIMIT_AS. The MicroVM's baseline-and-peak sizing
lets the tenant grow to 4x its baseline, and the VM is the memory boundary.
"""

import json
import os
import pwd
import signal
import socket
import struct
import subprocess  # nosec B404 - the agent starts the worker; tenant code can't
import sys
import threading
import time
from pathlib import Path

from agent import telemetry

WORKER_SCRIPT = Path(__file__).resolve().parent.parent / "worker" / "tenant_worker.py"
TENANT_USER = os.environ.get("TENANT_USER", "tenant")
TENANT_LIBS = os.environ.get("TENANT_LIBS", "/opt/tenant-libs")
WORK_DIR = os.environ.get("TENANT_WORK_DIR", "/tenant/work")
SOCKET_DIR = os.environ.get("TENANT_SOCKET_DIR", "/run/tenant")


class WorkerError(Exception):
    pass


class WorkerTimeout(WorkerError):
    pass


class WorkerSupervisor:
    def __init__(self, code_dir: Path, env: dict[str, str], socket_name: str = "worker.sock") -> None:
        # python -I ignores PYTHONPATH, so the worker gets --libs instead.
        self.code_dir = code_dir
        self.env = env
        self.socket_path = str(Path(SOCKET_DIR) / socket_name)
        self.proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self.privilege_drop = False

    def _tenant_ids(self) -> tuple[int | None, int | None]:
        if os.geteuid() != 0:
            return None, None
        try:
            pw = pwd.getpwnam(TENANT_USER)
            return pw.pw_uid, pw.pw_gid
        except KeyError:
            return None, None

    def build_env(self) -> dict[str, str]:
        base = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": WORK_DIR,
            "TMPDIR": WORK_DIR,
            "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
        }
        return {**base, **self.env}

    def start(self, ready_timeout: float = 20.0) -> None:
        with self._lock:
            self._start_locked(ready_timeout)

    def _start_locked(self, ready_timeout: float) -> None:
        uid, gid = self._tenant_ids()
        self.privilege_drop = uid is not None
        if not self.privilege_drop:
            telemetry.log("warning", "worker runs without privilege drop (agent is not root or tenant user missing)")
            telemetry.metric({"WorkerPrivilegeDropFailed": 1})
        Path(SOCKET_DIR).mkdir(parents=True, exist_ok=True)
        Path(WORK_DIR).mkdir(parents=True, exist_ok=True)
        if uid is not None:
            os.chown(SOCKET_DIR, uid, gid)
            os.chmod(SOCKET_DIR, 0o700)
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        # user/group/extra_groups/process_group are applied by CPython in the
        # child without running Python code between fork and exec, which is
        # safe in this multi-threaded agent (preexec_fn is not).
        identity = {"user": uid, "group": gid, "extra_groups": []} if uid is not None else {}
        self.proc = subprocess.Popen(  # nosec B603 - fixed argv, no shell
            [sys.executable, "-I", "-B", str(WORKER_SCRIPT), "--code", str(self.code_dir), "--socket", self.socket_path, "--libs", TENANT_LIBS],
            cwd=WORK_DIR,
            env=self.build_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            process_group=0,
            close_fds=True,
            **identity,
        )
        threading.Thread(target=self._pump_output, args=(self.proc,), daemon=True).start()
        deadline = time.monotonic() + ready_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise WorkerError(f"worker exited during start with code {self.proc.returncode}")
            if os.path.exists(self.socket_path):
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                        s.settimeout(1)
                        s.connect(self.socket_path)
                    return
                except OSError:
                    pass
            time.sleep(0.05)
        self._stop_locked()
        raise WorkerError("worker did not become ready in time")

    @staticmethod
    def _pump_output(proc: subprocess.Popen) -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            telemetry.tenant_log(raw.decode("utf-8", "replace").rstrip()[:8192])

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait(timeout=5)
        self.proc = None

    def restart(self) -> None:
        with self._lock:
            self._stop_locked()
            self._start_locked(20.0)

    def call(self, event: object, context: dict, timeout: float) -> dict:
        if not self.alive():
            self.restart()
        data = json.dumps({"event": event, "context": context}, default=str).encode("utf-8")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect(self.socket_path)
                s.sendall(struct.pack(">I", len(data)) + data)
                header = _recv_exact(s, 4)
                (length,) = struct.unpack(">I", header)
                if length > 8 * 1024 * 1024:
                    raise WorkerError("worker response too large")
                return json.loads(_recv_exact(s, length))
        except TimeoutError as exc:
            # The handler is stuck. Restart the worker so the next request
            # gets a clean process. In-flight requests on this MicroVM fail,
            # which only affects this tenant.
            telemetry.metric({"WorkerTimeout": 1})
            threading.Thread(target=self.restart, daemon=True).start()
            raise WorkerTimeout("handler timed out") from exc
        except (ConnectionError, OSError) as exc:
            raise WorkerError(f"worker connection failed: {exc}") from exc


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("worker closed the connection")
        buf.extend(chunk)
    return bytes(buf)
