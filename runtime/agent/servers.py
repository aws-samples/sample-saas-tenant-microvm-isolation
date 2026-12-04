"""HTTP servers: lifecycle hooks on port 9000 and application traffic on 8080.

Auth tokens the control plane issues are scoped to port 8080 only, so callers
outside the MicroVM can't reach the hook server. Code inside the MicroVM can
reach it on localhost, which is why ``/run`` only accepts its first call.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent import telemetry
from agent.runtime import HookError, Runtime

HOOK_PREFIX = "/aws/lambda-microvms/runtime/v1/"
HOOK_PORT = 9000
APP_PORT = 8080
MAX_HOOK_BODY = 64 * 1024
MAX_APP_BODY = 2 * 1024 * 1024


class _Base(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "tenant-runtime"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _read_body(self, limit: int) -> bytes | None:
        length = int(self.headers.get("content-length") or 0)
        if length > limit:
            self._send(413, {"error": "body too large"})
            return None
        return self.rfile.read(length) if length else b""

    def _send(self, status: int, body: dict) -> None:
        data = json.dumps(body, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def make_hook_handler(rt: Runtime):
    class HookHandler(_Base):
        def do_POST(self):
            body = self._read_body(MAX_HOOK_BODY)
            if body is None:
                return
            if not self.path.startswith(HOOK_PREFIX):
                return self._send(404, {"error": "not found"})
            hook = self.path[len(HOOK_PREFIX) :].split("?", 1)[0].strip("/")
            try:
                if hook == "ready":
                    if not rt.warm:
                        return self._send(503, {"status": "warming"})
                elif hook == "validate":
                    rt.validate()
                elif hook == "run":
                    rt.run(body)
                elif hook == "resume":
                    rt.resume()
                elif hook in ("suspend", "terminate"):
                    telemetry.log("info", f"hook {hook}")
                else:
                    return self._send(404, {"error": "unknown hook"})
            except HookError as exc:
                telemetry.log("error", f"hook {hook} failed", error=str(exc), status=exc.status)
                return self._send(exc.status, {"error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                telemetry.log("error", f"hook {hook} crashed", error=f"{type(exc).__name__}: {exc}")
                return self._send(500, {"error": "hook failed"})
            telemetry.log("info", f"hook {hook} ok")
            self._send(200, {"status": "ok"})

    return HookHandler


def make_app_handler(rt: Runtime):
    class AppHandler(_Base):
        def do_GET(self):
            if self.path.split("?", 1)[0] == "/health":
                health = rt.health()
                return self._send(200 if health["status"] == "ready" else 503, health)
            self._send(404, {"error": "not found"})

        def do_POST(self):
            body = self._read_body(MAX_APP_BODY)
            if body is None:
                return
            if self.path.split("?", 1)[0] != "/invoke":
                return self._send(404, {"error": "not found"})
            status, payload = rt.invoke(body)
            self._send(status, payload)

    return AppHandler


def serve(port: int, handler_cls) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("0.0.0.0", port), handler_cls)  # nosec B104 - MicroVM endpoint routes here
    server.daemon_threads = True
    return server
