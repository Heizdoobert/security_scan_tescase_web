"""S7 contract tests (contracts/s7.md): full-permission verification (F8).

Offline by construction — every test runs the real CLI as a subprocess against
local fakes on 127.0.0.1 (``tests/demo_target.py`` and one purpose-built
raw-socket fake for the pinned S6-nit trigger), zero LAN. The 8 pinned tests:

  1 test_verify_full_ok           5 test_verify_cap
  2 test_verify_not_reproducible  6 test_verify_storm
  3 test_verify_gate_safe_denied  7 test_verify_inconclusive
  4 test_verify_no_kept_findings  8 test_s6_nits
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
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import demo_target  # noqa: E402

TOKEN_BODY = b"CVE-VERIFIED express-proto"  # pinned oracle body (S7)
TOKEN_SHA = hashlib.sha256(TOKEN_BODY).hexdigest()
NOT_FOUND_BODY = b"not found"               # demo_target's pinned 404 body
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


def _db(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(home / "data" / "hunter.db"))


def _add_site(cli, url: str, name: str, permission: str = "safe") -> None:
    r = cli("sites", "add", url, "--name", name, "--permission", permission)
    assert r.returncode == 0, (r.stdout, r.stderr)


def _seed_site_direct(home: Path, url: str, name: str, permission: str) -> None:
    """Write a sites.json entry directly (bypassing the CLI, which rejects
    permissions outside {safe, full}) — the pinned yolo seeding pattern."""
    sites_path = home / "sites.json"
    sites = json.loads(sites_path.read_text(encoding="utf-8")) if sites_path.exists() else []
    sites.append({
        "url": url, "name": name, "permission": permission,
        "notes": "", "added_at": "2026-01-01T00:00:00Z",
    })
    sites_path.write_text(json.dumps(sites, indent=2) + "\n", encoding="utf-8")


def _seed_findings(home: Path, site: str, cve_ids: list[str], status: str = "kept",
                   ecosystem: str = "npm", affected_pkg: str = "express",
                   matched_tech: str = "express") -> None:
    """Seed findings rows (identical except cve_id -> S4 rank order = cve_id).

    Seeds through ``cve_hunter.db.connect()`` so the schema is initialized
    even when no CLI command has created the DB yet (S5/S6 test pattern).
    """
    from cve_hunter import db

    conn = db.connect()
    try:
        conn.executemany(
            "INSERT INTO findings (site, cve_id, matched_tech, matched_version, "
            "ecosystem, affected_pkg, range_min, range_max, severity, cvss_score, "
            'kev, confidence, status, reason, "references", detected_at) '
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [(site, cve, matched_tech, "4.18.2", ecosystem, affected_pkg,
              "4.16.0", "4.18.2", "MEDIUM", 5.0, 0, "version", status, "test", "",
              "2026-01-01T00:00:00Z") for cve in cve_ids],
        )
        conn.commit()
    finally:
        conn.close()


def _verify_rows(conn, site: str) -> list[tuple]:
    return conn.execute(
        "SELECT site, cve_id, procedure, method, path, status, verdict, "
        "body_bytes, body_sha256, request_at, error FROM verify_runs "
        "WHERE site = ? ORDER BY rowid",
        (site,),
    ).fetchall()


def _log_lines(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    return [json.loads(line) for line in open(path, encoding="utf-8")]


def _partial_body_server(port: int):
    """Pinned S7 test-8(b) offline trigger: a raw-socket server that accepts,
    sends the status line + headers, writes a PARTIAL body (7 of the 1024
    declared bytes), then closes the connection. The client's read of the
    declared-length body fails mid-body inside the HTTPError handler
    (IncompleteRead/OSError on some runtimes; a short read on others) — the
    attempt must still be logged as a failed capture, never a capture."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)

    RESPONSE = (
        b"HTTP/1.1 500 Internal Server Error\r\n"
        b"Server: nginx/1.25.3\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 1024\r\n"
        b"Connection: close\r\n\r\n"
        b"partial"  # 7 of the 1024 declared body bytes
    )

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return  # server closed
            try:
                conn.settimeout(2.0)
                try:
                    conn.recv(65536)
                except OSError:
                    pass
                conn.sendall(RESPONSE)
                conn.close()
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    time.sleep(0.3)
    return srv


# ------------------------------------------------------------------ the tests

def test_verify_full_ok(home, cli):
    port = _free_port()
    logf = str(home / "vf.jsonl")
    srv = _start(port, server="nginx/1.25.3", verify_open=True, log_file=logf)
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "vf", permission="full")
        _seed_findings(home, "vf", ["CVE-2026-VF1"])
        r = cli("verify", "vf")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "Traceback" not in r.stderr, r.stderr
        # byte-pinned output lines
        assert "VERIFY CVE-2026-VF1 express-prototype 200 -> verified" in r.stdout, r.stdout
        assert r.stdout.rstrip().splitlines()[-1] == (
            "VERIFY vf: verified=1 not_reproducible=0 inconclusive=0"), r.stdout

        conn = _db(home)
        try:
            rows = _verify_rows(conn, "vf")
            assert len(rows) == 1, rows
            (site, cve, proc, method, path, status, verdict,
             body_bytes, sha, request_at, err) = rows[0]
            assert site == "vf"
            assert (cve, proc, method, path, status, verdict) == (
                "CVE-2026-VF1", "express-prototype", "GET",
                "/?cve_hunter_verify=1", 200, "verified"), rows[0]
            assert body_bytes == len(TOKEN_BODY), rows[0]
            assert sha == TOKEN_SHA, rows[0]
            assert err is None, rows[0]
            assert re.match(ISO_UTC, request_at), rows[0]

            # audit: exactly 1 verify_request row + exactly 1 summary row
            reqs = conn.execute(
                "SELECT target, result, detail FROM audit_log "
                "WHERE action='verify_request' AND target='vf' ORDER BY id"
            ).fetchall()
            assert reqs == [("vf", "200", "GET /?cve_hunter_verify=1")], reqs
            summ = conn.execute(
                "SELECT result, detail FROM audit_log WHERE action='verify' AND target='vf'"
            ).fetchall()
            assert summ == [("completed",
                             "verified=1 not_reproducible=0 inconclusive=0")], summ

            # the oracle request carries the pinned verify UA (server-side log)
            log = _log_lines(logf)
            assert len(log) == 1, log
            assert log[0]["method"] == "GET"
            assert log[0]["headers"].get("User-Agent") == "cve-hunter/0.3 (verify)"
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_verify_not_reproducible(home, cli):
    # no --verify-open: /?cve_hunter_verify=1 serves the normal 200 page (no token)
    port = _free_port()
    srv = _start(port, server="nginx/1.25.3")
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "nr", permission="full")
        _seed_findings(home, "nr", ["CVE-2026-N1"])  # express -> express-prototype
        _seed_findings(home, "nr", ["CVE-2026-N2"],
                       ecosystem="pypi", affected_pkg="django",
                       matched_tech="django")  # non-express -> generic-header
        r = cli("verify", "nr")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "VERIFY CVE-2026-N1 express-prototype 200 -> not_reproducible" in r.stdout, r.stdout
        assert "VERIFY CVE-2026-N2 generic-header 200 -> not_reproducible" in r.stdout, r.stdout
        assert r.stdout.rstrip().splitlines()[-1] == (
            "VERIFY nr: verified=0 not_reproducible=2 inconclusive=0"), r.stdout

        conn = _db(home)
        try:
            rows = _verify_rows(conn, "nr")
            assert len(rows) == 2, rows
            by_cve = {row[1]: row for row in rows}
            assert by_cve["CVE-2026-N1"][2] == "express-prototype", rows
            assert by_cve["CVE-2026-N1"][4] == "/?cve_hunter_verify=1", rows
            assert by_cve["CVE-2026-N2"][2] == "generic-header", rows
            assert by_cve["CVE-2026-N2"][4] == "/", rows
            for row in rows:
                assert row[5] == 200 and row[6] == "not_reproducible", row
                assert row[10] is None, row
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_verify_gate_safe_denied(home, cli):
    # (a) permission 'safe' -> DENY, zero requests
    port_a = _free_port()
    logf_a = str(home / "safe7.jsonl")
    srv_a = _start(port_a, server="nginx/1.25.3", log_file=logf_a)
    try:
        _add_site(cli, f"http://127.0.0.1:{port_a}/", "safe7", permission="safe")
        _seed_findings(home, "safe7", ["CVE-2026-G1"])
        r = cli("verify", "safe7")
        assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
        assert "GATE DENY safe7" in r.stdout, r.stdout
        assert "Traceback" not in r.stderr, r.stderr
        assert _log_lines(logf_a) == [], "requests reached the server on a DENY"
        conn = _db(home)
        try:
            assert conn.execute(
                "SELECT COUNT(*) FROM verify_runs WHERE site='safe7'"
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action='verify_request' AND target='safe7'"
            ).fetchone()[0] == 0
            denied = conn.execute(
                "SELECT action, target, result, detail FROM audit_log "
                "WHERE action='verify' AND target='safe7'"
            ).fetchall()
            assert denied == [("verify", "safe7", "denied",
                               "verified=0 not_reproducible=0 inconclusive=0")], denied
        finally:
            conn.close()
    finally:
        srv_a.shutdown()
        srv_a.server_close()

    # (b) malformed permission 'yolo' (seeded by writing sites.json directly —
    # the CLI rejects it) -> the SAME assertions
    port_b = _free_port()
    logf_b = str(home / "yolo7.jsonl")
    srv_b = _start(port_b, server="nginx/1.25.3", log_file=logf_b)
    try:
        _seed_site_direct(home, f"http://127.0.0.1:{port_b}/", "yolo7", "yolo")
        _seed_findings(home, "yolo7", ["CVE-2026-G2"])
        r = cli("verify", "yolo7")
        assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
        assert "GATE DENY yolo7" in r.stdout, r.stdout
        assert "Traceback" not in r.stderr, r.stderr
        assert _log_lines(logf_b) == [], "requests reached the server on a DENY"
        conn = _db(home)
        try:
            assert conn.execute(
                "SELECT COUNT(*) FROM verify_runs WHERE site='yolo7'"
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action='verify_request' AND target='yolo7'"
            ).fetchone()[0] == 0
            denied = conn.execute(
                "SELECT action, target, result, detail FROM audit_log "
                "WHERE action='verify' AND target='yolo7'"
            ).fetchall()
            assert denied == [("verify", "yolo7", "denied",
                               "verified=0 not_reproducible=0 inconclusive=0")], denied
        finally:
            conn.close()
    finally:
        srv_b.shutdown()
        srv_b.server_close()


def test_verify_no_kept_findings(home, cli):
    port = _free_port()
    logf = str(home / "nokeep.jsonl")
    srv = _start(port, server="nginx/1.25.3", log_file=logf)
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "nokeep", permission="full")
        _seed_findings(home, "nokeep", ["CVE-2026-D1"], status="dropped")
        r = cli("verify", "nokeep")
        assert r.returncode == 1, (r.returncode, r.stdout, r.stderr)
        assert "NO KEPT FINDINGS for nokeep" in r.stdout, r.stdout
        # zero requests (server log empty)
        assert _log_lines(logf) == [], "requests reached the server with no kept findings"
        conn = _db(home)
        try:
            assert conn.execute(
                "SELECT COUNT(*) FROM verify_runs WHERE site='nokeep'"
            ).fetchone()[0] == 0
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_verify_cap(home, cli):
    # 13 kept findings (1 attempt each by the v1 registry) -> the <=12 run
    # cap stops the run: exactly 12 rows, the 13th finding gets NO row.
    port = _free_port()
    srv = _start(port, server="nginx/1.25.3")
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "cap7", permission="full")
        _seed_findings(home, "cap7", [f"CVE-2026-V{i:02d}" for i in range(1, 14)])
        r = cli("verify", "cap7")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert r.stdout.rstrip().splitlines()[-1] == (
            "VERIFY cap7: verified=0 not_reproducible=12 inconclusive=0 (cap)"), r.stdout
        conn = _db(home)
        try:
            rows = _verify_rows(conn, "cap7")
            assert len(rows) == 12, f"cap must log exactly 12 attempts, got {len(rows)}"
            per_finding = {}
            for row in rows:
                per_finding[row[1]] = per_finding.get(row[1], 0) + 1
            assert len(per_finding) == 12, per_finding
            assert all(n == 1 for n in per_finding.values()), per_finding
            assert "CVE-2026-V13" not in per_finding, "the 13th finding got a row"
            summ = conn.execute(
                "SELECT result, detail FROM audit_log WHERE action='verify' AND target='cap7'"
            ).fetchall()
            assert summ == [("stopped_cap",
                             "verified=0 not_reproducible=12 inconclusive=0")], summ
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_verify_storm(home, cli):
    # 5 kept findings (1 attempt each) + fake 500x5 -> stop at the 5th attempt
    port = _free_port()
    srv = _start(port, server="nginx/1.25.3", fault_pattern=[500] * 5)
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "storm7", permission="full")
        _seed_findings(home, "storm7", [f"CVE-2026-S{i:02d}" for i in range(1, 6)])
        r = cli("verify", "storm7")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "VERIFY STOPPED: 5xx storm" in r.stdout, r.stdout
        assert r.stdout.rstrip().splitlines()[-1] == (
            "VERIFY storm7: verified=0 not_reproducible=0 inconclusive=5 (storm)"), r.stdout
        conn = _db(home)
        try:
            rows = _verify_rows(conn, "storm7")
            assert len(rows) == 5, f"storm must log exactly 5 attempts, got {len(rows)}"
            assert all(row[5] == 500 and row[6] == "inconclusive" for row in rows), rows
            summ = conn.execute(
                "SELECT result, detail FROM audit_log WHERE action='verify' AND target='storm7'"
            ).fetchall()
            assert summ == [("stopped_storm",
                             "verified=0 not_reproducible=0 inconclusive=5")], summ
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_verify_inconclusive(home, cli):
    # fake returns 404 on the procedure path -> verdict 'inconclusive', status=404
    port = _free_port()
    srv = _start(port, server="nginx/1.25.3", fault_pattern=[404])
    try:
        _add_site(cli, f"http://127.0.0.1:{port}/", "inc7", permission="full")
        _seed_findings(home, "inc7", ["CVE-2026-I1"])
        r = cli("verify", "inc7")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "VERIFY CVE-2026-I1 express-prototype 404 -> inconclusive" in r.stdout, r.stdout
        assert r.stdout.rstrip().splitlines()[-1] == (
            "VERIFY inc7: verified=0 not_reproducible=0 inconclusive=1"), r.stdout
        conn = _db(home)
        try:
            rows = _verify_rows(conn, "inc7")
            assert len(rows) == 1, rows
            row = rows[0]
            assert row[5] == 404, row          # status=404 persisted
            assert row[6] == "inconclusive", row
            assert row[4] == "/?cve_hunter_verify=1", row
            assert row[7] == len(NOT_FOUND_BODY), row
            assert row[8] == hashlib.sha256(NOT_FOUND_BODY).hexdigest(), row
            assert row[10] is None, row
            summ = conn.execute(
                "SELECT result, detail FROM audit_log WHERE action='verify' AND target='inc7'"
            ).fetchall()
            assert summ == [("completed",
                             "verified=0 not_reproducible=0 inconclusive=1")], summ
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_s6_nits(home, cli):
    # (a) poc.py DENY audit summary row detail is the pinned 'captured=0 failed=0'
    port_a = _free_port()
    srv_a = _start(port_a, server="nginx/1.25.3")
    try:
        _seed_site_direct(home, f"http://127.0.0.1:{port_a}/", "yolo8", "yolo")
        _seed_findings(home, "yolo8", ["CVE-2026-NA1"])
        r = cli("poc", "yolo8")
        assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
        assert "GATE DENY yolo8" in r.stdout, r.stdout
        conn = _db(home)
        try:
            denied = conn.execute(
                "SELECT action, target, result, detail FROM audit_log "
                "WHERE action='poc' AND target='yolo8'"
            ).fetchall()
            assert denied == [("poc", "yolo8", "denied", "captured=0 failed=0")], denied
            assert conn.execute(
                "SELECT COUNT(*) FROM poc_runs WHERE site='yolo8'"
            ).fetchone()[0] == 0
        finally:
            conn.close()
    finally:
        srv_a.shutdown()
        srv_a.server_close()

    # (b) a mid-body disconnect on an error status still logs a failed
    # poc_runs/poc_request row (status NULL, '[]' headers, 0 bytes, empty sha,
    # ERROR audit) and the run continues — no traceback.
    port_b = _free_port()
    srv_b = _partial_body_server(port_b)
    try:
        _add_site(cli, f"http://127.0.0.1:{port_b}/", "nit8", permission="safe")
        _seed_findings(home, "nit8", ["CVE-2026-NA2"])
        r = cli("poc", "nit8")
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)  # 0 captures is a success
        assert "Traceback" not in r.stderr, r.stderr
        assert r.stdout.rstrip().splitlines()[-1] == "POC nit8: captured=0 failed=3", r.stdout

        conn = _db(home)
        try:
            rows = conn.execute(
                "SELECT site, cve_id, probe_class, method, path, status, "
                "response_headers, body_bytes, body_sha256, request_at, error "
                "FROM poc_runs WHERE site = ? ORDER BY rowid",
                ("nit8",),
            ).fetchall()
            assert len(rows) == 3, rows
            for row in rows:
                assert row[3] == "GET", row
                assert row[5] is None, row             # status NULL (transport failure)
                assert row[10], "error must be non-empty on a failed capture"
                assert json.loads(row[6]) == [], row   # response_headers = '[]'
                assert row[7] == 0, row                # body_bytes = 0
                assert row[8] == EMPTY_SHA, row        # sha256 of the empty string
            reqs = conn.execute(
                "SELECT result, detail FROM audit_log "
                "WHERE action='poc_request' AND target='nit8' ORDER BY id"
            ).fetchall()
            assert reqs == [("ERROR", "GET /"), ("ERROR", "GET /"),
                            ("ERROR", "GET /robots.txt")], reqs
            summ = conn.execute(
                "SELECT result, detail FROM audit_log WHERE action='poc' AND target='nit8'"
            ).fetchall()
            assert summ == [("completed", "captured=0 failed=3")], summ
        finally:
            conn.close()
    finally:
        srv_b.close()  # stops the accept loop
