"""Loopback credential endpoint for the tenant worker.

AWS SDKs read ``AWS_CONTAINER_CREDENTIALS_FULL_URI`` and send
``AWS_CONTAINER_AUTHORIZATION_TOKEN`` in the ``Authorization`` header. This
server returns the tenant-scoped credentials that arrived with the most recent
Router request. The bearer token is generated in the ``/run`` hook, after the
MicroVM starts from the snapshot, so no two MicroVMs share it.

Every credential served here belongs to the single tenant bound to this
MicroVM, so the endpoint can't leak another tenant's access.
"""

import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 9100

# Served until the first request brings real credentials (and again after a
# resume clears them). Tenant code imports before any request arrives, and
# boto3 resolves credentials when a client is created, so a 404 here made
# `s3 = boto3.client("s3")` at module level crash the worker on start.
# These values are not credentials and are already expired, so the SDK
# refreshes from this endpoint before signing: the first AWS call made during
# a request gets that request's tenant credentials. An AWS call outside any
# request fails with "refreshed credentials are still expired".
PENDING_CREDENTIALS = {
    "AccessKeyId": "PENDING-NO-REQUEST-YET",  # nosec B105 - expired placeholder, not a credential
    "SecretAccessKey": "PENDING-NO-REQUEST-YET",  # nosec B105 - expired placeholder, not a credential
    "Token": "PENDING-NO-REQUEST-YET",  # nosec B105 - expired placeholder, not a credential
    "Expiration": "1970-01-01T00:00:00Z",
}


class CredentialStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._creds: dict | None = None
        self.token: str = ""

    def rotate_token(self) -> str:
        self.token = secrets.token_urlsafe(32)
        return self.token

    def set(self, creds: dict) -> None:
        with self._lock:
            if self._creds is None or creds.get("Expiration", "") >= self._creds.get("Expiration", ""):
                self._creds = dict(creds)

    def clear(self) -> None:
        with self._lock:
            self._creds = None

    def get(self) -> dict | None:
        with self._lock:
            return dict(self._creds) if self._creds else None


def make_handler(store: CredentialStore):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # silence default stderr logging
            pass

        def do_GET(self):
            supplied = self.headers.get("Authorization", "")
            if not store.token or not hmac.compare_digest(supplied, store.token):
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps(store.get() or PENDING_CREDENTIALS).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def start(store: CredentialStore) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((HOST, PORT), make_handler(store))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, name="credential-server", daemon=True).start()
    return server
