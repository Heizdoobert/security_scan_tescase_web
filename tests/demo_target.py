"""Stdlib demo target for S3 recon tests + the contracts/s3.md acceptance block.

A tiny ``http.server`` (ThreadingHTTPServer) that behaves like a web app and,
critically for the offline tests, RECORDS every request it receives as a JSONL
line ``{"ts", "method", "path", "headers"}`` when ``--log`` is set. Tests then
assert the safe-by-construction rules (GET only, no Cookie, pinned UA) and the
rate limit straight from that log.

Pinned flags (contracts/s3.md, plus the pinned S4 --express addition):
  --port N                  listen on 127.0.0.1:N
  --server <v>              send ``Server: <v>`` (e.g. ``nginx/1.25.3``)
  --php <v>                 send ``X-Powered-By: PHP/<v>`` (e.g. ``--php 8.1``)
  --express <v>             send ``X-Powered-By: Express/<v>`` (S4 addition)
  --wp                      put a ``wp-content`` marker in the ``/`` body
  --storm <n>               the first n probes (by arrival order) return 500
  --fault-pattern s1,s2,... per-probe status by probe order; unlisted positions
                            return 200 for EXISTING_PATHS (/, /robots.txt, /sitemap.xml,
                            /.well-known/security.txt) and 404 for all other paths
  --redirect PATH@TARGET    that one path 302s to TARGET (a full URL)
  --drop-first-n <n>        (S6) the first N accepted connections are closed
                            WITHOUT any response (a transport failure for the
                            client); all later connections serve normally
  --verify-open             (S7) a request to /?cve_hunter_verify=1 gets body
                            'CVE-VERIFIED express-proto' (status 200); without
                            the flag that query returns the normal 200 page
  --log <file>              append one JSONL line per request (method/path/headers)

Run as a script:  ``python3 tests/demo_target.py --port 8471 --server "nginx/1.25.3" --php 8.1 --wp --log /tmp/demo.jsonl``
Import for tests: ``demo_target.start_server(port, server=..., php=..., ...)``
"""
from __future__ import annotations

import argparse
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

#: base paths that "exist" on the demo app (return 200); everything else 404s.
EXISTING_PATHS = ("/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt")


class _Config:
    def __init__(self) -> None:
        self.server: str | None = None
        self.php: str | None = None
        self.express: str | None = None
        self.wp: bool = False
        self.storm: int = 0
        self.fault_pattern: list[int] = []
        self.redirect: tuple[str, str] | None = None
        self.log_file: str | None = None
        self.drop_first_n: int = 0
        self._drop_left: int = 0
        self.verify_open: bool = False
        self._count = 0
        self._lock = threading.Lock()
        self._log_lock = threading.Lock()
        # (deterministic logging) per-connection (index, ts) stamps reserved
        # IN THE ACCEPT THREAD (strict arrival order, immune to handler-thread
        # scheduling jitter — the S6 test_poc_safe_by_construction flake);
        # {client_address: (index, ts)}
        self._stamps: dict = {}
        # pending log lines awaiting an ordered (index-ascending) write:
        # {index: line}; file order is therefore always arrival order
        self._log_pending: dict = {}
        self._log_flush_next = 0


def _home_body(wp: bool) -> bytes:
    if wp:
        return (
            b"<html><head><title>demo</title></head><body>"
            b'<script src="/wp-content/themes/t/site.js"></script>'
            b"demo</body></html>"
        )
    return b"<html><head><title>demo</title></head><body>demo</body></html>"


def make_handler(cfg: _Config):
    """Build a request handler bound to ``cfg`` (one handler class per server)."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep test output clean
            pass

        def handle_one_request(self):  # noqa: N802
            """S6 ``--drop-first-n``: the first N accepted connections are
            closed WITHOUT any response — a transport failure for the client.

            All later connections are served normally. Dropped connections
            record nothing (no response was ever sent).
            """
            with cfg._lock:
                left = cfg._drop_left
                if left > 0:
                    cfg._drop_left = left - 1
            if left > 0:
                self.close_connection = True
                return
            return super().handle_one_request()

        def send_response(self, code, message=None):  # noqa: N802
            """Send status + an optional pinned Server header + Date.

            ``http.server`` otherwise injects its own ``Server: BaseHTTP/...``;
            we only emit one when a ``--server`` value is configured.
            """
            self.send_response_only(code, message)
            if cfg.server:
                self.send_header("Server", cfg.server)
            self.send_header("Date", self.date_time_string())

        # ------------------------------------------------------------- helpers
        def _record(self, method: str, path: str) -> int:
            # (index, ts) are reserved per connection in the accept thread
            # (see _StampedServer) — strict arrival order. The fallback keeps
            # the old behaviour for any request that arrived without a stamp.
            with cfg._lock:
                stamp = cfg._stamps.pop(self.client_address, None)
                if stamp is None:
                    index = cfg._count
                    cfg._count += 1
                    ts = round(time.time(), 6)
                else:
                    index, ts = stamp
            if cfg.log_file:
                line = json.dumps(
                    {
                        "ts": ts,
                        "method": method,
                        "path": path,
                        "headers": {k: v for k, v in self.headers.items()},
                    }
                )
                with cfg._log_lock:
                    cfg._log_pending[index] = line
                    # Write lines in index order so the file order is the
                    # arrival order even if handler threads complete out of
                    # order. A connection that never records (e.g.
                    # --drop-first-n) is skipped after a bounded wait — the
                    # writer can never block indefinitely.
                    deadline = time.monotonic() + 2.0
                    while True:
                        if cfg._log_flush_next in cfg._log_pending:
                            ln = cfg._log_pending.pop(cfg._log_flush_next)
                            with open(cfg.log_file, "a",
                                      encoding="utf-8") as f:
                                f.write(ln + "\n")
                            cfg._log_flush_next += 1
                            continue
                        if index < cfg._log_flush_next:
                            break  # another thread already flushed this line
                        if time.monotonic() > deadline:
                            cfg._log_flush_next = index  # skip the gap
                            continue
                        time.sleep(0.005)
            return index

        def _status_for(self, path: str, index: int) -> int:
            if cfg.redirect and path == cfg.redirect[0]:
                return 302
            if cfg.fault_pattern and index < len(cfg.fault_pattern):
                return cfg.fault_pattern[index]
            if cfg.storm and index < cfg.storm:
                return 500
            return 200 if path in EXISTING_PATHS else 404

        def _send(self, status: int, body: bytes, content_type: str = "text/plain") -> None:
            if status == 302 and cfg.redirect:
                self.send_response(302)
                self.send_header("Location", cfg.redirect[1])
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(status)
            # single X-Powered-By: --express wins (S4), else --php (S3)
            if cfg.express:
                self.send_header("X-Powered-By", "Express/" + cfg.express)
            elif cfg.php:
                self.send_header("X-Powered-By", "PHP/" + cfg.php)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _body_for(self, path: str, status: int) -> tuple[bytes, str]:
            if status == 200:
                if path == "/":
                    return _home_body(cfg.wp), "text/html"
                return b"ok", "text/plain"
            if status == 404:
                return b"not found", "text/plain"
            if status >= 500:
                return b"internal server error", "text/plain"
            return b"", "text/plain"

        # -------------------------------------------------------------- verbs
        def do_GET(self):  # noqa: N802
            parts = urlsplit(self.path)
            # Pinned S7 oracle: with --verify-open, /?cve_hunter_verify=1 gets
            # the pinned token body (status 200); without the flag that query
            # returns the normal 200 page (no token).
            if (cfg.verify_open and parts.path == "/"
                    and parts.query == "cve_hunter_verify=1"):
                self._record("GET", self.path)
                self._send(200, b"CVE-VERIFIED express-proto", "text/plain")
                return
            path = parts.path
            index = self._record("GET", path)
            status = self._status_for(path, index)
            body, ctype = self._body_for(path, status)
            self._send(status, body, ctype)

        def _reject(self, method: str):  # any non-GET is logged, then refused
            path = urlsplit(self.path).path
            self._record(method, path)
            self._send(405, b"method not allowed")

        def do_POST(self):  # noqa: N802
            self._reject("POST")

        def do_PUT(self):  # noqa: N802
            self._reject("PUT")

        def do_DELETE(self):  # noqa: N802
            self._reject("DELETE")

    return Handler


def _build(port: int, *, server=None, php=None, express=None, wp=False, storm=0,
           fault_pattern=None, redirect=None, log_file=None, drop_first_n=0,
           verify_open=False) -> ThreadingHTTPServer:
    cfg = _Config()
    cfg.server = server
    cfg.php = php
    cfg.express = express
    cfg.wp = wp
    cfg.storm = int(storm or 0)
    cfg.fault_pattern = [int(x) for x in (fault_pattern or [])]
    cfg.redirect = redirect
    cfg.log_file = log_file
    cfg.drop_first_n = int(drop_first_n or 0)
    cfg._drop_left = cfg.drop_first_n
    cfg.verify_open = bool(verify_open)

    class _StampedServer(ThreadingHTTPServer):
        """Stamp ``(index, ts)`` for each accepted connection IN THE ACCEPT
        THREAD (``process_request`` runs sequentially in the server thread,
        so stamp order is strictly arrival order).

        Why (S6 ``test_poc_safe_by_construction`` flake): ``ts`` used to be
        computed inside the handler thread AFTER the index lock was
        released, so under full-suite load two handler threads could
        interleave — an earlier request's ``ts`` could be stamped (and
        written) after a later request's, breaking the pinned
        ``intervals >= 0.5 s`` measurement. Stamping in the accept thread
        makes index order == arrival order and ``ts`` strictly
        non-decreasing in that order, regardless of handler-thread
        scheduling."""

        allow_reuse_address = True
        cfg: _Config | None = None

        def process_request(self, request, client_address):  # noqa: N802
            if self.cfg is not None:
                with self.cfg._lock:
                    idx = self.cfg._count
                    self.cfg._count += 1
                    self.cfg._stamps[client_address] = (
                        idx, round(time.time(), 6))
            super().process_request(request, client_address)

    ThreadingHTTPServer.allow_reuse_address = True
    srv = _StampedServer(("127.0.0.1", port), make_handler(cfg))
    srv.cfg = cfg
    return srv


def start_server(port: int, **kw):
    """Start a demo server in a daemon thread; returns the ThreadingHTTPServer."""
    srv = _build(port, **kw)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="demo_target", description=__doc__.splitlines()[0])
    p.add_argument("--port", type=int, default=_free_port())
    p.add_argument("--server", default=None, help="Server header value (e.g. nginx/1.25.3)")
    p.add_argument("--php", default=None, help="X-Powered-By: PHP/<v>")
    p.add_argument("--express", default=None, help="X-Powered-By: Express/<v> (S4)")
    p.add_argument("--wp", action="store_true", help="emit a wp-content marker on /")
    p.add_argument("--storm", type=int, default=0, help="first N probes return 500")
    p.add_argument("--fault-pattern", default=None, help="per-probe status: s1,s2,...")
    p.add_argument("--redirect", default=None, help="PATH@TARGET full-URL 302")
    p.add_argument("--drop-first-n", type=int, default=0,
                   help="(S6) first N accepted connections closed without any response")
    p.add_argument("--verify-open", action="store_true",
                   help="(S7) /?cve_hunter_verify=1 returns body 'CVE-VERIFIED express-proto'")
    p.add_argument("--log", default=None, help="JSONL request log file")
    args = p.parse_args(argv)

    fault_pattern = []
    if args.fault_pattern:
        fault_pattern = [int(x) for x in args.fault_pattern.split(",") if x.strip()]
    redirect = None
    if args.redirect and "@" in args.redirect:
        path, _, target = args.redirect.partition("@")
        redirect = (path, target)

    srv = _build(args.port, server=args.server, php=args.php, express=args.express,
                 wp=args.wp,
                 storm=args.storm, fault_pattern=fault_pattern,
                 redirect=redirect, log_file=args.log,
                 drop_first_n=args.drop_first_n,
                 verify_open=args.verify_open)
    print(f"demo target listening on http://127.0.0.1:{args.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
