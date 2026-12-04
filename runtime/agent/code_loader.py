"""Download, verify, and safely extract a tenant code bundle."""

import hashlib
import os
import shutil
import stat
import tempfile
import urllib.request
import zipfile
from pathlib import Path

MAX_BUNDLE_BYTES = int(os.environ.get("MAX_BUNDLE_BYTES", 50 * 1024 * 1024))
MAX_UNCOMPRESSED_BYTES = int(os.environ.get("MAX_UNCOMPRESSED_BYTES", 200 * 1024 * 1024))
MAX_FILES = int(os.environ.get("MAX_CODE_FILES", 2000))


class BundleError(Exception):
    pass


def download(url: str, dest: Path, expected_sha256: str, timeout: float = 20.0) -> None:
    digest = hashlib.sha256()
    size = 0
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as out:  # nosec B310 - https checked by caller
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_BUNDLE_BYTES:
                raise BundleError("bundle exceeds size limit")
            digest.update(chunk)
            out.write(chunk)
    if digest.hexdigest() != expected_sha256:
        raise BundleError("bundle sha256 mismatch")


def safe_extract(archive: Path, target: Path) -> None:
    """Extract ``archive`` into ``target``, rejecting anything that could escape it."""
    target = target.resolve()
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise BundleError("too many files")
        if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES:
            raise BundleError("uncompressed size exceeds limit")
        for info in infos:
            name = info.filename
            if stat.S_ISLNK(info.external_attr >> 16):
                raise BundleError("symlinks are not allowed")
            if name.startswith("/") or "\\" in name or ".." in name.split("/"):
                raise BundleError("unsafe path in bundle")
            dest = (target / name).resolve()
            if dest != target and target not in dest.parents:
                raise BundleError("path escapes target directory")
            if info.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(dest, "wb") as out:
                shutil.copyfileobj(src, out, 1024 * 1024)
    # Code is read-only for the tenant user: owned by the agent, world-readable.
    for root, dirs, files in os.walk(target):
        for d in dirs:
            os.chmod(os.path.join(root, d), 0o755)  # noqa: S103  # nosec B103 - tenant reads/traverses; root owns; nobody else writes
        for f in files:
            os.chmod(os.path.join(root, f), 0o644)
    os.chmod(target, 0o755)  # noqa: S103  # nosec B103 - same as above


def install(url: str, sha256: str, code_root: Path, version: str) -> Path:
    target = code_root / version
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "bundle.zip"
        download(url, archive, sha256)
        safe_extract(archive, target)
    if not (target / "manifest.json").is_file():
        raise BundleError("manifest.json missing")
    return target
