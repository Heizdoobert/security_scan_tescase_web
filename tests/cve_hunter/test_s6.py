"""S6 contract tests (contracts/s6.md): safe PoC verification (F7).

Offline by construction — every test runs the real CLI as a subprocess against
a local ``http.server`` fake on 127.0.0.1 (``tests/demo_target.py`` and one
purpose-built evidence fake), zero LAN. The 7 pinned tests:

  1 test_poc_captures_evidence     5 test_poc_cap_and_storm
  2 test_poc_ordering_agent       6 test_poc_no_kept_findings
  3 test_poc_gate_denied          7 test_poc_safe_by_construction
  4 test_poc_failed_capture_logged
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import demo_target  # noqa: E402

BODY = b"poc evidence body"  # 17 bytes, pinned body of the evidence fake
BODY_SHA = hashlib.sha256(BODY).hexdigest()
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
ISO_UTC = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"

# ------------------------------------------------------------------- helpers
def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _start(port: int, **kw):
    """Start a demo server (daemon thread) and let the accept loop spin up."""
    srv = demo_target.start_server(port, **kw)
    time.sleep(0.3)
    return srv


def _evidence_server(port: int):
    """Pinned S6 evidence fake: Server + X-Powered-By + exactly 2 of the 4
    security headers present (X-Frame-Options, Strict-Transport-Security),
    the other 2 absent (Content-Security-Policy, X-Content-Type-Options),
    pinned body for every path."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def send_response(self, code, message=None):  # noqa: N802
            self.send_response_only(code, message)
            self.send_header("Server", "nginx/1.25.3")
            self.send_header("Date", self.date_time_string())

        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("X-Powered-By", "Express/4.18.2")
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(BODY)))
            self.end_headers()
            self.wfile.write(BODY)

    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    return srv


def _db(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(home / "data" / "hunter.db"))


def _add_site(cli, url: str, name: str, permission: str = "safe") -> None:
    r = cli("sites", "add", url, "--name", name, "--permission", permission)
    assert r.returncode == 0, (r.stdout, r.stderr)


def _seed_findings(home: Path, site: str, cve_ids: list[str],
                   status: str = "kept") -> None:
    """Seed findings rows (identical except cve_id -> S4 rank order = cve_id).

    Seeds through ``cve_hunter.db.connect()`` so the schema is initialized
    even when no CLI command has created the DB yet (S5 test pattern).
    """
    from cve_hunter import db

    conn = db.connect()
    try:
        conn.executemany(
            "INSERT INTO findings (site, cve_id, matched_tech, matched_version, "
            "ecosystem, affected_pkg, range_min, range_max, severity, cvss_score, "
            'kev, confidence, status, reason, "references", detected_at) '
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(site, cve, "express", "4.18.2", "npm", "express", "4.16.0", "4.18.2",
              "MEDIUM", 5.0, 0, "version", status, "test", "",
              "2026-01-01T00:00:00Z") for cve in cve_ids],
        )
        conn.commit()
    finally:
        conn.close()


def _seed_next_probe(home: Path, site: str, next_probe: str) -> None:
    from cve_hunter import db

    conn = db.connect()
    try:
        conn.execute(
            "INSERT INTO agent_runs (site, started_at, ended_at, verdict, "
            "confidence, rationale, next_probe, model, prompt_hash) "
            "VALUES (?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:01Z', "
            "'inconclusive', 0.5, 'test', ?, 'qwen3.8:27b-256k', 'ab' || 'ab' || 'ab' || 'ab' || 'ab' || 'ab' || 'ab' || 'ab')",
            (site, next_probe),
        )
        conn.commit()
    finally:
        conn.close()


def _poc_rows(conn, site: str) -> list[tuple]:
    return conn.execute(
        "SELECT site, cve_id, probe_class, method, path, status, response_headers, "
        "body_bytes, body_sha256, request_at, error FROM poc_runs WHERE site = ? "
        "ORDER BY rowid",
        (site,),
    ).fetchall()


def _log_lines(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    return [json.loads(line) for line in open(path, encoding="utf-8")]


# ------------------------------------------------------------------ the tests

def test_poc_captures_evidence(home, cli):
    port = _free_port()
    srv = _evidence_server(port)
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "ev")
        _seed_findings(home, "ev", ["CVE-2026-E1"])
        r = cli("poc", "ev")
        assert r.returncode == 0, (r.stdout, r.stderr)
        # one pinned line per capture (3 attempts), then the summary line
        assert f"POC CVE-2026-E1 version_probe 200 {len(BODY)}B sha256={BODY_SHA[:12]}" in r.stdout, r.stdout
        assert f"POC CVE-2026-E1 path_probe 200 {len(BODY)}B sha256={BODY_SHA[:12]}" in r.stdout, r.stdout
        assert r.stdout.rstrip().splitlines()[-1] == "POC ev: captured=3 failed=0", r.stdout

        conn = _db(home)
        try:
            rows = _poc_rows(conn, "ev")
            assert len(rows) == 3, rows
            # one row per probe class, pinned order (no agent_runs row)
            assert [row[2] for row in rows] == ["version_probe", "header_probe", "path_probe"], rows
            assert [row[4] for row in rows] == ["/", "/", "/robots.txt"], rows
            for row in rows:
                assert row[3] == "GET", row
                assert row[5] == 200, row
                assert row[7] == len(BODY), row
                assert row[8] == BODY_SHA, row
                assert row[10] is None, row
                assert re.match(ISO_UTC, row[9]), row
                hdrs = json.loads(row[6])
                assert isinstance(hdrs, list) and hdrs, row
                assert all("name" in h and "value" in h for h in hdrs), row
                names = [h["name"] for h in hdrs]
                assert names == sorted(names), f"headers not sorted by name: {names}"
                lower = {h["name"].lower() for h in hdrs}
                assert {"server", "x-powered-by", "x-frame-options",
                        "strict-transport-security"} <= lower, lower
                assert "content-security-policy" not in lower, lower
                assert "x-content-type-options" not in lower, lower
                assert any(h["name"].lower() == "server" and h["value"] == "nginx/1.25.3"
                           for h in hdrs), hdrs

            # audit: exactly 3 poc_request rows + exactly 1 summary row
            reqs = conn.execute(
                "SELECT target, result, detail FROM audit_log "
                "WHERE action='poc_request' AND target='ev' ORDER BY id"
            ).fetchall()
            assert reqs == [
                ("ev", "200", "GET /"),
                ("ev", "200", "GET /"),
                ("ev", "200", "GET /robots.txt"),
            ], reqs
            summ = conn.execute(
                "SELECT result, detail FROM audit_log WHERE action='poc' AND target='ev'"
            ).fetchall()
            assert summ == [("completed", "captured=3 failed=0")], summ
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_poc_ordering_agent(home, cli):
    # (a) agent's next_probe='header_probe' -> header_probe runs FIRST
    port_a = _free_port()
    srv_a = _start(port_a, server="nginx/1.25.3")
    try:
        _add_site(cli, f"http://127.0.0.1:{port_a}/", "ord-a")
        _seed_findings(home, "ord-a", ["CVE-2026-O1"])
        _seed_next_probe(home, "ord-a", "header_probe")
        r = cli("poc", "ord-a")
        assert r.returncode == 0, (r.stdout, r.stderr)
        conn = _db(home)
        try:
            assert [row[2] for row in _poc_rows(conn, "ord-a")] == [
                "header_probe", "version_probe", "path_probe"], r.stdout
        finally:
            conn.close()
    finally:
        srv_a.shutdown()
        srv_a.server_close()

    # (b) agent's next_probe='none' -> the pinned order applies
    port_b = _free_port()
    srv_b = _start(port_b, server="nginx/1.25.3")
    try:
        _add_site(cli, f"http://127.0.0.1:{port_b}/", "ord-b")
        _seed_findings(home, "ord-b", ["CVE-2026-O2"])
        _seed_next_probe(home, "ord-b", "none")
        r = cli("poc", "ord-b")
        assert r.returncode == 0, (r.stdout, r.stderr)
        conn = _db(home)
        try:
            assert [row[2] for row in _poc_rows(conn, "ord-b")] == [
                "version_probe", "header_probe", "path_probe"], r.stdout
        finally:
            conn.close()
    finally:
        srv_b.shutdown()
        srv_b.server_close()


def test_poc_gate_denied(home, cli):
    port = _free_port()
    logf = str(home / "yolo.jsonl")
    srv = _start(port, server="nginx/1.25.3", log_file=logf)
    try:
        # sites add validates permission in {safe, full} -> seed the yolo site
        # directly (pinned S6 test: permission 'yolo' -> gate DENY)
        sites_path = home / "sites.json"
        sites = json.loads(sites_path.read_text(encoding="utf-8")) if sites_path.exists() else []
        sites.append({
            "url": f"http://127.0.0.1:{port}/", "name": "yolo6",
            "permission": "yolo", "notes": "", "added_at": "2026-01-01T00:00:00Z",
        })
        sites_path.write_text(json.dumps(sites, indent=2) + "\n", encoding="utf-8")
        _seed_findings(home, "yolo6", ["CVE-2026-G1"])

        r = cli("poc", "yolo6")
        assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
        assert "GATE DENY yolo6" in r.stdout, r.stdout
        assert "Traceback" not in r.stderr, r.stderr

        # zero requests: the server log proves it
        assert _log_lines(logf) == [], "requests reached the server on a DENY"
        conn = _db(home)
        try:
            assert conn.execute("SELECT COUNT(*) FROM poc_runs WHERE site='yolo6'").fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action='poc_request' AND target='yolo6'"
            ).fetchone()[0] == 0
            denied = conn.execute(
                "SELECT action, target, result FROM audit_log "
                "WHERE action='poc' AND target='yolo6'"
            ).fetchall()
            assert denied == [("poc", "yolo6", "denied")], denied
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_poc_failed_capture_logged(home, cli):
    dead = _free_port()  # free + closed -> connection refused (pinned)
    _add_site(cli, f"http://127.0.0.1:{dead}/", "fail6")
    _seed_findings(home, "fail6", ["CVE-2026-F1"])

    r = cli("poc", "fail6")
    assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)  # 0 captures is a success
    assert "Traceback" not in r.stderr, r.stderr
    assert f"POC CVE-2026-F1 version_probe ERROR 0B sha256={EMPTY_SHA[:12]}" in r.stdout, r.stdout
    assert r.stdout.rstrip().splitlines()[-1] == "POC fail6: captured=0 failed=3", r.stdout

    conn = _db(home)
    try:
        rows = _poc_rows(conn, "fail6")
        assert len(rows) == 3, rows
        for row in rows:
            assert row[3] == "GET", row
            assert row[5] is None, row            # status NULL on transport failure
            assert row[10], "error must be non-empty on a failed capture"
            assert json.loads(row[6]) == [], row  # response_headers = '[]'
            assert row[7] == 0, row               # body_bytes = 0
            assert row[8] == EMPTY_SHA, row       # sha256 of the empty string
            assert row[9] and row[9].endswith("Z"), row
        reqs = conn.execute(
            "SELECT result, detail FROM audit_log "
            "WHERE action='poc_request' AND target='fail6' ORDER BY id"
        ).fetchall()
        assert reqs == [("ERROR", "GET /"), ("ERROR", "GET /"), ("ERROR", "GET /robots.txt")], reqs
        summ = conn.execute(
            "SELECT result, detail FROM audit_log WHERE action='poc' AND target='fail6'"
        ).fetchall()
        assert summ == [("completed", "captured=0 failed=3")], summ
    finally:
        conn.close()


def test_poc_cap_and_storm(home, cli):
    # (a) cap: 4 kept findings, all-success fake -> stop AFTER the 10th attempt
    port_a = _free_port()
    srv_a = _start(port_a, server="nginx/1.25.3")
    try:
        _add_site(cli, f"http://127.0.0.1:{port_a}/", "cap6")
        _seed_findings(home, "cap6", [f"CVE-2026-C{i}" for i in range(1, 5)])
        r = cli("poc", "cap6")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert r.stdout.rstrip().splitlines()[-1] == "POC cap6: captured=10 failed=0 (cap)", r.stdout
        conn = _db(home)
        try:
            rows = _poc_rows(conn, "cap6")
            assert len(rows) == 10, f"cap must log exactly 10 attempts, got {len(rows)}"
            per_finding = {}
            for row in rows:
                per_finding[row[1]] = per_finding.get(row[1], 0) + 1
            # finding 4 has ONLY its 1st attempt logged (11+ skipped, NOT logged)
            assert per_finding == {"CVE-2026-C1": 3, "CVE-2026-C2": 3,
                                   "CVE-2026-C3": 3, "CVE-2026-C4": 1}, per_finding
        finally:
            conn.close()
    finally:
        srv_a.shutdown()
        srv_a.server_close()

    # (b) mixed: --drop-first-n 3 -> finding 1's 3 attempts all FAIL,
    # findings 2-3 succeed (6), finding 4's first attempt succeeds -> 10 rows
    port_b = _free_port()
    srv_b = _start(port_b, server="nginx/1.25.3", drop_first_n=3)
    try:
        _add_site(cli, f"http://127.0.0.1:{port_b}/", "mix6")
        _seed_findings(home, "mix6", [f"CVE-2026-M{i}" for i in range(1, 5)])
        r = cli("poc", "mix6")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert r.stdout.rstrip().splitlines()[-1] == "POC mix6: captured=7 failed=3 (cap)", r.stdout
        conn = _db(home)
        try:
            rows = _poc_rows(conn, "mix6")
            assert len(rows) == 10, f"expected exactly 10 rows, got {len(rows)}"
            per = {}
            for row in rows:
                per.setdefault(row[1], []).append(row[5])
            assert per["CVE-2026-M1"] == [None, None, None], per   # all 3 FAIL
            assert per["CVE-2026-M2"] == [200, 200, 200], per
            assert per["CVE-2026-M3"] == [200, 200, 200], per
            assert per["CVE-2026-M4"] == [200], per               # only 1st attempt
        finally:
            conn.close()
    finally:
        srv_b.shutdown()
        srv_b.server_close()

    # (c) storm: 500x6 -> stop at the 5th attempt
    port_c = _free_port()
    srv_c = _start(port_c, server="nginx/1.25.3", fault_pattern=[500] * 6)
    try:
        _add_site(cli, f"http://127.0.0.1:{port_c}/", "storm6")
        _seed_findings(home, "storm6", [f"CVE-2026-S{i}" for i in range(1, 3)])
        r = cli("poc", "storm6")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "POC STOPPED: 5xx storm" in r.stdout, r.stdout
        assert r.stdout.rstrip().splitlines()[-1] == "POC storm6: captured=5 failed=0 (storm)", r.stdout
        conn = _db(home)
        try:
            rows = _poc_rows(conn, "storm6")
            assert len(rows) == 5, f"storm must log exactly 5 attempts, got {len(rows)}"
            assert all(row[5] == 500 for row in rows), rows
        finally:
            conn.close()
    finally:
        srv_c.shutdown()
        srv_c.server_close()

    # (d) storm-reset: 500,500,200,500,500,500 -> run COMPLETES (200 resets)
    port_d = _free_port()
    srv_d = _start(port_d, server="nginx/1.25.3", fault_pattern=[500, 500, 200, 500, 500, 500])
    try:
        _add_site(cli, f"http://127.0.0.1:{port_d}/", "reset6")
        _seed_findings(home, "reset6", [f"CVE-2026-R{i}" for i in range(1, 3)])
        r = cli("poc", "reset6")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "POC STOPPED: 5xx storm" not in r.stdout, r.stdout
        assert r.stdout.rstrip().splitlines()[-1] == "POC reset6: captured=6 failed=0", r.stdout
        conn = _db(home)
        try:
            rows = _poc_rows(conn, "reset6")
            assert len(rows) == 6, f"expected 6 rows, got {len(rows)}"
            assert [row[5] for row in rows] == [500, 500, 200, 500, 500, 500], rows
        finally:
            conn.close()
    finally:
        srv_d.shutdown()
        srv_d.server_close()


def test_poc_no_kept_findings(home, cli):
    port = _free_port()
    logf = str(home / "dropped.jsonl")
    srv = _start(port, server="nginx/1.25.3", log_file=logf)
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "drop6")
        _seed_findings(home, "drop6", ["CVE-2026-D1"], status="dropped")
        r = cli("poc", "drop6")
        assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
        assert "NO KEPT FINDINGS for drop6" in r.stdout, r.stdout
        # zero requests (server log empty)
        assert _log_lines(logf) == [], "requests reached the server with no kept findings"
        conn = _db(home)
        try:
            assert conn.execute("SELECT COUNT(*) FROM poc_runs WHERE site='drop6'").fetchone()[0] == 0
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_poc_safe_by_construction(home, cli):
    port = _free_port()
    logf = str(home / "sbc.jsonl")
    srv = _start(port, server="nginx/1.25.3", express="4.18.2", log_file=logf)
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "sbc6")
        _seed_findings(home, "sbc6", ["CVE-2026-B1"])
        r = cli("poc", "sbc6")
        assert r.returncode == 0, (r.stdout, r.stderr)

        log = _log_lines(logf)
        assert len(log) == 3, f"expected 3 requests, got {len(log)}"
        for entry in log:
            assert entry["method"] == "GET", entry
            headers = {k.lower(): v for k, v in entry["headers"].items()}
            assert headers.get("user-agent") == "cve-hunter/0.3 (poc)", headers
            assert "cookie" not in headers, headers
            assert headers.get("host") == f"127.0.0.1:{port}", headers
        # intervals >= 0.5 s between requests (pinned)
        for a, b in zip(log, log[1:]):
            assert b["ts"] - a["ts"] >= 0.5 - 0.001, (a["ts"], b["ts"])
    finally:
        srv.shutdown()
        srv.server_close()
