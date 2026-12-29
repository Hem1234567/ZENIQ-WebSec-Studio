"""Shared pytest fixtures. All tests use an isolated temporary data directory."""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
FIXTURES = PROJECT_ROOT / "resources" / "fixtures"
TMP_DATA = tempfile.mkdtemp(prefix="zeniq-test-data-")
os.environ["ZENIQ_DATA_DIR"] = TMP_DATA
os.environ["ZENIQ_AUTH_TOKEN"] = "test-token"
os.environ.pop("ZENIQ_DEV_NO_AUTH", None)
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TOKEN = "test-token"
HEADERS = {"X-ZENIQ-Token": TOKEN}

from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

VULN_BODY = """<!DOCTYPE html><html><head><title>Fixture vulnerable page</title>
<script src="http://insecure.example.com/legacy.js"></script>
<!-- TODO debug password hint -->
</head><body>
<form action="/login" method="post"><input name="username"><input name="password" type="password"></form>
<a href="https://example.org/docs">Docs</a>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "TestServer/1.2.3"
    sys_version = ""

    def log_message(self, *args):  # noqa: D401
        return

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/redirect-out"):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.other_port}/elsewhere")
            self.end_headers()
            return
        if self.path.startswith("/slow"):
            time.sleep(2.0)
        secure = self.path.startswith("/secure")
        body = VULN_BODY.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "TestServer/1.2.3")
        self.send_header("X-Powered-By", "PHP/7.4")
        if secure:
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Set-Cookie", "sessionid=FIXTURE-SESSION-ABC123; Path=/; Secure; HttpOnly; SameSite=Lax")
        else:
            self.send_header("Set-Cookie", "sessionid=FIXTURE-SESSION-ABC123; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        body = b'{"ok": true, "echo": "fixture"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _OtherHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_GET(self):  # noqa: N802
        body = b"other origin"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FixtureServer:
    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.other = ThreadingHTTPServer(("127.0.0.1", 0), _OtherHandler)
        self.httpd.other_port = self.other.server_address[1]
        self.port = self.httpd.server_address[1]
        self.other_port = self.other.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.other_url = f"http://127.0.0.1:{self.other_port}"
        self.threads = [
            threading.Thread(target=self.httpd.serve_forever, daemon=True),
            threading.Thread(target=self.other.serve_forever, daemon=True),
        ]
        for t in self.threads:
            t.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.other.shutdown()
        self.httpd.server_close()
        self.other.server_close()


@pytest.fixture(scope="session")
def fixture_server():
    srv = FixtureServer()
    try:
        yield srv
    finally:
        srv.close()


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        c.headers.update(HEADERS)
        yield c


@pytest.fixture(scope="session")
def run_analyzer(client):
    def _run(payload: dict, timeout: float = 45.0) -> dict:
        r = client.post("/api/analyzer/jobs", json=payload)
        assert r.status_code == 201, r.text
        job_id = r.json()["job_id"]
        deadline = time.time() + timeout
        while time.time() < deadline:
            detail = client.get(f"/api/analyzer/jobs/{job_id}")
            assert detail.status_code == 200, detail.text
            data = detail.json()
            if data["status"] not in ("queued", "running"):
                return data
            time.sleep(0.1)
        raise AssertionError(f"Analyzer job {job_id} did not finish within {timeout}s")

    return _run


def upload_path(client, path: Path, **extra) -> int:
    r = client.post("/api/evidence/import-path", json={"path": str(path), **extra})
    assert r.status_code == 201, r.text
    return r.json()["id"]
