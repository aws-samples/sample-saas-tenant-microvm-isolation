"""Runtime agent tests. These run the real worker process on the host.

On the host the agent isn't root, so the worker runs without the privilege
drop. The Docker smoke test (tests/runtime_smoke) covers the real image.
"""

import json
import shutil
import site
import stat
import tempfile
import threading
import time
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from agent import code_loader, credential_server, runtime, servers, worker_supervisor
from agent.validation import ValidationError, parse_envelope, parse_run_payload

SHA = "a" * 64
CREDS = {"AccessKeyId": "ASIATEST", "SecretAccessKey": "secret", "Token": "token", "Expiration": "2099-01-01T00:00:00+00:00"}
HANDLER = """
import os
import boto3
# Created at import, before any request has brought credentials (regression:
# the credential server used to answer 404 here and the worker crashed).
MODULE_S3 = boto3.client("s3")
def handle(event, context):
    if event.get("mode") == "module_client":
        return {"accessKey": MODULE_S3._request_signer._credentials.get_frozen_credentials().access_key}
    if event.get("mode") == "boom":
        raise ValueError("bad input")
    if event.get("mode") == "sleep":
        import time; time.sleep(10)
    if event.get("mode") == "creds":
        import boto3
        c = boto3.Session().get_credentials().get_frozen_credentials()
        return {"accessKey": c.access_key}
    if event.get("mode") == "env":
        return {"keys": sorted(os.environ)}
    return {"tenant": context["tenantId"], "echo": event}
"""


def payload(**over):
    base = {
        "v": 1,
        "tenantId": "tenant-a",
        "tier": "basic",
        "codeVersion": "v1",
        "codeSha256": SHA,
        "codeUrl": "https://code.s3.us-east-1.amazonaws.com/tenants/tenant-a/code/approved/v1.zip?sig=1",
        "generation": 1,
        "dataBucket": "data-bucket",
        "secretPrefix": "saas-microvm/tenants/tenant-a/",
        "region": "us-east-1",
    }
    base.update(over)
    return base


# ---------------------------------------------------------------- validation
def test_run_payload_valid():
    assert parse_run_payload(payload()).tenant_id == "tenant-a"


@pytest.mark.parametrize(
    "over",
    [
        {"v": 2},
        {"tenantId": "a/b"},
        {"codeVersion": "../x"},
        {"codeSha256": "zz"},
        {"codeUrl": "http://code.s3.amazonaws.com/x"},
        {"codeUrl": "https://evil.example.com/x"},
        {"generation": 0},
        {"secretPrefix": "saas-microvm/tenants/tenant-b/"},
        {"dataBucket": "Bad_Bucket"},
        {"region": "mars"},
    ],
)
def test_run_payload_invalid(over):
    with pytest.raises(ValidationError):
        parse_run_payload(payload(**over))


def test_envelope_tenant_mismatch_is_permission_error():
    with pytest.raises(PermissionError):
        parse_envelope({"v": 1, "tenantId": "tenant-b", "requestId": "r1", "credentials": CREDS}, "tenant-a")


def test_envelope_requires_credentials():
    with pytest.raises(ValidationError):
        parse_envelope({"v": 1, "tenantId": "tenant-a", "requestId": "r1", "credentials": {"AccessKeyId": "x"}}, "tenant-a")


# ---------------------------------------------------------------- code loader
def _zip(path: Path, files: dict[str, str], symlink: str | None = None) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "/etc/passwd")
    return path


@pytest.mark.parametrize(
    "files,symlink",
    [({"../escape.py": "x"}, None), ({"/abs.py": "x"}, None), ({"ok.py": "x"}, "link"), ({"a\\b.py": "x"}, None)],
)
def test_safe_extract_rejects(tmp_path, files, symlink):
    archive = _zip(tmp_path / "b.zip", files, symlink)
    with pytest.raises(code_loader.BundleError):
        code_loader.safe_extract(archive, tmp_path / "out")


def test_safe_extract_ok(tmp_path):
    archive = _zip(tmp_path / "b.zip", {"manifest.json": "{}", "pkg/mod.py": "x"})
    code_loader.safe_extract(archive, tmp_path / "out")
    assert (tmp_path / "out" / "pkg" / "mod.py").read_text() == "x"
    assert oct((tmp_path / "out" / "pkg" / "mod.py").stat().st_mode & 0o777) == "0o644"


def test_download_checks_sha(tmp_path, monkeypatch):
    class Resp:
        def __init__(self):
            self.chunks = [b"hello", b""]

        def read(self, n):
            return self.chunks.pop(0)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(code_loader.urllib.request, "urlopen", lambda *a, **k: Resp())
    with pytest.raises(code_loader.BundleError):
        code_loader.download("https://x.amazonaws.com/b", tmp_path / "b.zip", "0" * 64)


# ---------------------------------------------------------------- full runtime
@pytest.fixture
def rt(monkeypatch):
    # Unix socket paths must be short on macOS, so use /tmp directly.
    base = Path(tempfile.mkdtemp(prefix="rt-", dir="/tmp"))
    for sub in ("code", "work", "sock"):
        (base / sub).mkdir()
    monkeypatch.setattr(runtime, "CODE_ROOT", base / "code")
    monkeypatch.setattr(worker_supervisor, "WORK_DIR", str(base / "work"))
    monkeypatch.setattr(worker_supervisor, "SOCKET_DIR", str(base / "sock"))
    monkeypatch.setattr(worker_supervisor, "TENANT_LIBS", site.getsitepackages()[0])

    bundle = _zip(
        base / "bundle.zip",
        {"manifest.json": json.dumps({"runtime": "python3.14", "entrypoint": "handler.handle", "timeoutSeconds": 2}), "handler.py": HANDLER},
    )

    def fake_download(url, dest, sha, timeout=20.0):
        if sha != SHA:
            raise code_loader.BundleError("bundle sha256 mismatch")
        shutil.copy(bundle, dest)

    monkeypatch.setattr(code_loader, "download", fake_download)

    r = runtime.Runtime()
    cred_srv = ThreadingHTTPServer(("127.0.0.1", 0), credential_server.make_handler(r.creds))
    threading.Thread(target=cred_srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(runtime, "CRED_PORT", cred_srv.server_address[1])
    yield r
    if r.worker:
        r.worker.stop()
    cred_srv.shutdown()
    shutil.rmtree(base, ignore_errors=True)


def _run_body(p=None) -> bytes:
    return json.dumps({"microvmId": "mvm-1", "runHookPayload": json.dumps(p or payload())}).encode()


def _envelope(input_obj, tenant="tenant-a") -> bytes:
    return json.dumps({"v": 1, "tenantId": tenant, "requestId": "req-1", "credentials": CREDS, "input": input_obj}).encode()


def test_health_before_run(rt):
    assert rt.health()["status"] == "initializing"
    assert rt.invoke(_envelope({}))[0] == 503


def test_run_and_invoke(rt):
    rt.run(_run_body())
    assert rt.health() == {"status": "ready", "tenantId": "tenant-a", "codeVersion": "v1", "generation": 1}
    status, body = rt.invoke(_envelope({"x": 1}))
    assert status == 200 and body["result"] == {"tenant": "tenant-a", "echo": {"x": 1}}


def test_second_run_rejected(rt):
    rt.run(_run_body())
    with pytest.raises(runtime.HookError) as exc:
        rt.run(_run_body(payload(tenantId="tenant-b", secretPrefix="saas-microvm/tenants/tenant-b/")))
    assert exc.value.status == 409
    assert rt.health()["tenantId"] == "tenant-a"


def test_bad_sha_fails_run(rt):
    with pytest.raises(runtime.HookError) as exc:
        rt.run(_run_body(payload(codeSha256="b" * 64)))
    assert exc.value.status == 500 and rt.bound is None


def test_envelope_for_other_tenant_rejected(rt):
    rt.run(_run_body())
    assert rt.invoke(_envelope({}, tenant="tenant-b")) == (403, {"error": "forbidden"})


def test_handler_error_returned(rt):
    rt.run(_run_body())
    status, body = rt.invoke(_envelope({"mode": "boom"}))
    assert status == 500 and body["error"] == "ValueError: bad input"


def test_handler_timeout_restarts_worker(rt):
    rt.run(_run_body())
    status, _ = rt.invoke(_envelope({"mode": "sleep"}))
    assert status == 504
    deadline = time.time() + 10
    while time.time() < deadline:
        status, _ = rt.invoke(_envelope({"x": 2}))
        if status == 200:
            break
        time.sleep(0.2)
    assert status == 200


def test_sdk_gets_tenant_credentials_from_loopback(rt):
    rt.run(_run_body())
    status, body = rt.invoke(_envelope({"mode": "creds"}))
    assert status == 200 and body["result"]["accessKey"] == "ASIATEST"


def test_client_created_at_import_gets_request_credentials(rt):
    rt.run(_run_body())
    assert rt.health()["status"] == "ready"
    status, body = rt.invoke(_envelope({"mode": "module_client"}))
    assert status == 200 and body["result"]["accessKey"] == "ASIATEST"


def test_credential_server_serves_expired_placeholder_before_first_request(rt):
    rt.run(_run_body())
    url = f"http://127.0.0.1:{runtime.CRED_PORT}/creds"
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": rt.creds.token})) as resp:
        body = json.loads(resp.read())
    assert body["AccessKeyId"].startswith("PENDING") and body["Expiration"].startswith("1970-")


def test_worker_environment_is_allow_listed(rt, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AGENT-KEY")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "AGENT-SECRET")
    monkeypatch.setenv("SOME_PLATFORM_SECRET", "x")
    rt.run(_run_body())
    status, body = rt.invoke(_envelope({"mode": "env"}))
    keys = set(body["result"]["keys"])
    assert status == 200
    assert not keys & {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "SOME_PLATFORM_SECRET"}
    assert {"TENANT_ID", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "TENANT_DATA_BUCKET"} <= keys


def test_credential_server_requires_token(rt):
    rt.run(_run_body())
    rt.creds.set(CREDS)
    url = f"http://127.0.0.1:{runtime.CRED_PORT}/creds"
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": "wrong"}))
    assert exc.value.code == 401
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": rt.creds.token})) as resp:
        assert json.loads(resp.read())["AccessKeyId"] == "ASIATEST"


def test_hook_and_app_servers(rt):
    hooks = servers.serve(0, servers.make_hook_handler(rt))
    app = servers.serve(0, servers.make_app_handler(rt))
    for s in (hooks, app):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    hp, ap = hooks.server_address[1], app.server_address[1]

    def post(port, path, body=b""):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    try:
        assert post(hp, "/aws/lambda-microvms/runtime/v1/ready") == 503
        rt.warm_up()
        assert post(hp, "/aws/lambda-microvms/runtime/v1/ready") == 200
        assert post(hp, "/aws/lambda-microvms/runtime/v1/run", _run_body()) == 200
        assert post(hp, "/aws/lambda-microvms/runtime/v1/run", _run_body()) == 409
        assert post(hp, "/aws/lambda-microvms/runtime/v1/unknown") == 404
        assert post(ap, "/invoke", _envelope({"x": 3})) == 200
        assert post(ap, "/other") == 404
        with urllib.request.urlopen(f"http://127.0.0.1:{ap}/health") as r:
            assert json.loads(r.read())["tenantId"] == "tenant-a"
    finally:
        hooks.shutdown()
        app.shutdown()
