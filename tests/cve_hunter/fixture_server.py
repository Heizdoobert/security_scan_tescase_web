"""Local fixture server emulating the 5 CVE sources (contract S2).

Serves the recorded live payloads committed under tests/fixtures/ over
127.0.0.1. Tests point each source at it via the CVE_HUNTER_*_URL env
overrides, so the suite never touches the internet.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

FIXTURES = Path(__file__).resolve().parent / "fixtures"

#: (ecosystem, name) exactly as the code sends them -> fixture file.
OSV_FIXTURES = {
    ("PyPI", "requests"): "osv_pypi_requests.json",
    ("PyPI", "flask"): "osv_pypi_flask.json",
    ("PyPI", "django"): "osv_pypi_django.json",
    ("npm", "express"): "osv_npm_express.json",
    ("npm", "lodash"): "osv_npm_lodash.json",
    ("Maven", "org.apache.logging.log4j:log4j-core"): "osv_maven_log4j_core.json",
}


def _load(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def _send(self, payload: bytes, code: int = 200) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802 (http.server API)
        path = urlsplit(self.path).path
        if path.endswith("/rest/json/cves/2.0"):
            return self._send(_load("nvd.json"))
        if path == "/advisories":
            return self._send(_load("github_advisories.json"))
        if path.endswith("/known_exploited_vulnerabilities.json"):
            return self._send(_load("cisa_kev.json"))
        if path == "/repos/projectdiscovery/nuclei-templates/contents/http/cves":
            return self._send(_load("nuclei_cves.json"))
        return self._send(b'{"error": "unknown fixture path"}', 404)

    def do_POST(self):  # noqa: N802 (http.server API)
        path = urlsplit(self.path).path
        if path != "/v1/query":
            return self._send(b'{"error": "unknown fixture path"}', 404)
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._send(b'{"error": "invalid JSON body"}', 400)
        pkg = body.get("package") or {}
        key = (pkg.get("ecosystem") or "", pkg.get("name") or "")
        name = OSV_FIXTURES.get(key)
        if name is None:
            return self._send(b'{"error": "unknown package"}', 400)
        return self._send(_load(name))


def start_fixture_server() -> ThreadingHTTPServer:
    """Start the fixture server on a free 127.0.0.1 port (daemon thread)."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server
