"""Tenant worker. Runs the tenant's handler as the unprivileged ``tenant`` user.

Started by the runtime agent with a clean environment. Listens on a Unix
socket and handles one JSON request per connection, framed as a 4-byte
big-endian length followed by UTF-8 JSON.

Request:  {"event": ..., "context": {"tenantId", "requestId", "deadlineMs"}}
Response: {"ok": true, "result": ...} or {"ok": false, "error": "Type: message"}
"""

import argparse
import importlib
import json
import os
import socket
import socketserver
import struct
import sys
import time
import traceback

MAX_MESSAGE = 8 * 1024 * 1024


def recv_message(sock: socket.socket) -> dict:
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    if length > MAX_MESSAGE:
        raise ValueError("message too large")
    return json.loads(_recv_exact(sock, length))


def send_message(sock: socket.socket, obj: dict) -> None:
    data = json.dumps(obj, default=str).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def harden_self() -> None:
    """Apply limits to this process before any tenant code is imported.

    Tenant code can lower these limits but can't raise the hard limits, and
    PR_SET_NO_NEW_PRIVS stops setuid binaries from granting more privilege.
    """
    import ctypes
    import resource

    for limit, value in (
        (resource.RLIMIT_NPROC, 256),
        (resource.RLIMIT_NOFILE, 1024),
        (resource.RLIMIT_FSIZE, 512 * 1024 * 1024),
        (resource.RLIMIT_CORE, 0),
    ):
        try:
            resource.setrlimit(limit, (value, value))
        except ValueError, OSError:
            pass
    try:
        ctypes.CDLL(None, use_errno=True).prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
    except OSError, AttributeError:
        pass


def load_handler(code_dir: str):
    with open(os.path.join(code_dir, "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    module_name, func_name = manifest["entrypoint"].rsplit(".", 1)
    sys.path.insert(0, code_dir)
    module = importlib.import_module(module_name)
    return getattr(module, func_name)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--code", required=True)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--libs", default="")
    args = parser.parse_args()
    if args.libs:
        sys.path.append(args.libs)  # platform libraries (boto3); tenant code goes first

    harden_self()
    handler_fn = load_handler(args.code)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                msg = recv_message(self.request)
            except Exception:  # noqa: BLE001
                return
            ctx = msg.get("context") or {}
            ctx["remainingMs"] = lambda: max(0, int(ctx.get("deadlineMs", 0) - time.time() * 1000))
            try:
                result = handler_fn(msg.get("event"), ctx)
                reply = {"ok": True, "result": result}
            except Exception as exc:  # noqa: BLE001 - tenant errors go back to the tenant
                traceback.print_exc()
                reply = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:2000]}
            try:
                send_message(self.request, reply)
            except TypeError, ValueError:
                send_message(self.request, {"ok": False, "error": "handler result is not JSON serializable"})

    if os.path.exists(args.socket):
        os.unlink(args.socket)
    server = socketserver.ThreadingUnixStreamServer(args.socket, Handler)
    server.daemon_threads = True
    os.chmod(args.socket, 0o600)
    print(json.dumps({"worker": "ready", "pid": os.getpid()}), flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
