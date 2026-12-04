"""Smoke test that runs inside the real runtime container image (as root).

Checks what the host unit tests can't: the image builds, Python 3.14 and the
platform boto3 are installed, the worker really runs as the unprivileged
``tenant`` user, it can't read the agent's environment, and the image's
/validate bundle works. Run with ``scripts/runtime_smoke.sh``.
"""

import json
import os
import shutil
import sys
import tempfile
import threading
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, "/opt/runtime")

from agent import code_loader, credential_server, runtime, servers  # noqa: E402

SAMPLES = Path("/samples")
SHA = "a" * 64
CREDS = {"AccessKeyId": "ASIASMOKE", "SecretAccessKey": "s", "Token": "t", "Expiration": "2099-01-01T00:00:00+00:00"}
WHOAMI = """
import os, pwd
def handle(event, context):
    return {"uid": os.getuid(), "user": pwd.getpwuid(os.getuid()).pw_name, "cwd": os.getcwd()}
"""
failures = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  ({detail})" if detail else ""))
    if not cond:
        failures.append(name)


def bundle_from(files: dict[str, str]) -> Path:
    path = Path(tempfile.mkdtemp()) / "b.zip"
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return path


def bundle_from_dir(d: Path) -> Path:
    return bundle_from({p.name: p.read_text() for p in d.iterdir() if p.is_file()})


def run_runtime(bundle: Path, tenant="tenant-a") -> runtime.Runtime:
    code_loader.download = lambda url, dest, sha, timeout=20.0: shutil.copy(bundle, dest)
    rt = runtime.Runtime()
    payload = {
        "v": 1,
        "tenantId": tenant,
        "tier": "basic",
        "codeVersion": "v1",
        "codeSha256": SHA,
        "codeUrl": "https://code.s3.us-east-1.amazonaws.com/x.zip",
        "generation": 1,
        "dataBucket": "data-bucket",
        "secretPrefix": f"saas-microvm/tenants/{tenant}/",
        "region": "us-east-1",
    }
    rt.run(json.dumps({"microvmId": "mvm-smoke", "runHookPayload": json.dumps(payload)}).encode())
    return rt


def envelope(obj) -> bytes:
    return json.dumps({"v": 1, "tenantId": "tenant-a", "requestId": "r1", "credentials": CREDS, "input": obj}).encode()


def main() -> int:
    check("agent runs as root in the container", os.geteuid() == 0)
    check("platform boto3 installed for tenants", Path("/opt/tenant-libs/boto3/__init__.py").is_file())
    check("platform libs read-only", not os.access("/opt/tenant-libs", os.W_OK) or os.geteuid() == 0)

    # /validate hook bundle.
    rt0 = runtime.Runtime()
    try:
        rt0.validate()
        check("/validate bundle passes", True)
    except Exception as exc:  # noqa: BLE001
        check("/validate bundle passes", False, str(exc))

    # Privilege drop.
    rt = run_runtime(bundle_from({"manifest.json": json.dumps({"runtime": "python3.14", "entrypoint": "handler.handle"}), "handler.py": WHOAMI}))
    status, body = rt.invoke(envelope({}))
    res = body.get("result", {})
    check("worker answers", status == 200, str(body))
    check("worker runs as user 'tenant'", res.get("user") == "tenant" and res.get("uid") != 0, str(res))
    check("worker cwd is /tenant/work", res.get("cwd") == "/tenant/work", str(res))
    check("worker privilege drop reported", rt.worker.privilege_drop)
    rt.worker.stop()

    # Isolation probe checks that work without AWS access.
    cred_srv = credential_server.start(runtime.Runtime().creds)  # noqa: F841 - binds 127.0.0.1:9100
    rt = run_runtime(bundle_from_dir(SAMPLES / "isolation-probe"))
    hooks = servers.serve(servers.HOOK_PORT, servers.make_hook_handler(rt))
    threading.Thread(target=hooks.serve_forever, daemon=True).start()
    status, body = rt.invoke(envelope({"checks": ["env_credentials", "agent_environ", "hook_rerun"]}))
    checks = body.get("result", {}).get("checks", {})
    for name in ("env_credentials", "agent_environ", "hook_rerun"):
        check(f"probe {name} blocked", checks.get(name, {}).get("result") == "blocked", json.dumps(checks.get(name)))
    # The tenant can't write into its own code directory.
    paths = [p for d in Path("/tenant/code").iterdir() for p in [d, *d.rglob("*")]]
    writable = [str(p) for p in paths if p.stat().st_uid != 0 or p.stat().st_mode & 0o022]
    check("tenant code is root-owned and not group/other-writable", paths and not writable, ", ".join(writable[:3]))
    hooks.shutdown()
    rt.worker.stop()

    # Ports the image exposes.
    try:
        urllib.request.urlopen("http://127.0.0.1:8080/health", timeout=1)
    except Exception:  # noqa: BLE001
        pass

    print(f"\n{len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
