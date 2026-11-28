"""S3 contract tests (contracts/s3.md): safe recon + fingerprinting.

Offline by construction — every test runs the real CLI as a subprocess against a
local ``tests/demo_target.py`` server (stdlib thread) that records each request's
(method, path, request headers), so the safe-by-construction rules and the rate
limit are asserted from that recorded log.

The 10 pinned tests:
  1 test_recon_happy          7 test_recon_gate
  2 test_recon_rate_and_cap   8 test_safe_by_construction
  3 test_recon_5xx_storm      9 test_fingerprint_upsert
  4 test_recon_streak_reset  10 test_recon_unknown_site
  5 test_recon_unreachable
  6 test_recon_redirects_never_followed
"""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import sys
import time
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
import demo_target  # noqa: E402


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
    time.sleep(0.3)  # local daemon thread: serve_forever is ready by now
    return srv


def _db(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(home / "data" / "hunter.db"))


def _latest_status(conn, site: str) -> str | None:
    row = conn.execute(
        "SELECT status FROM recon_runs WHERE site=? ORDER BY id DESC LIMIT 1", (site,)
    ).fetchone()
    return row[0] if row else None


def _req_count(conn, site: str) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action='recon_request' AND target=?", (site,)
    ).fetchone()[0]


def _log(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    return [json.loads(line) for line in open(path, encoding="utf-8")]


# ------------------------------------------------------------------ the tests

def test_recon_happy(home, cli):
    port = _free_port()
    srv = _start(port, server="nginx/1.25.3", php="8.1", wp=True)
    try:
        assert cli("sites", "add", f"http://127.0.0.1:{port}/",
                   "--name", "happy", "--permission", "safe").returncode == 0
        r = cli("recon", "happy")
        assert r.returncode == 0, (r.stdout, r.stderr)
        # per-probe lines, one 200 and one 404 (404s are normal, exit stays 0)
        assert "RECON happy GET / -> 200" in r.stdout, r.stdout
        assert "RECON happy GET /admin -> 404" in r.stdout, r.stdout
        # pinned fingerprints
        assert "FINGERPRINT nginx 1.25.3" in r.stdout, r.stdout
        assert "FINGERPRINT php 8.1" in r.stdout, r.stdout
        assert "FINGERPRINT wordpress -" in r.stdout, r.stdout
        assert "RECON happy: completed requests=11 fingerprints=" in r.stdout, r.stdout
        conn = _db(home)
        try:
            assert _req_count(conn, "happy") == 11
            assert _latest_status(conn, "happy") == "completed"
            fp = {t: v for t, v in conn.execute(
                "SELECT tech, version FROM fingerprints WHERE site='happy'")}
            assert fp.get("nginx") == "1.25.3"
            assert fp.get("php") == "8.1"
            assert "wordpress" in fp
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_recon_rate_and_cap(home, cli):
    port = _free_port()
    logf = str(home / "rate.jsonl")
    srv = _start(port, server="nginx/1.25.3", php="8.1", wp=True, log_file=logf)
    try:
        assert cli("sites", "add", f"http://127.0.0.1:{port}/",
                   "--name", "rate", "--permission", "safe").returncode == 0
        extras = ",".join(f"/e{i}" for i in range(45))  # 45 extra paths
        r = cli("recon", "rate", "--extra-paths", extras)
        assert r.returncode == 0, (r.stdout, r.stderr)
        # cap: only 40 requests sent (11 default + 29 of the 45 extras)
        assert "RECON rate: completed requests=40 fingerprints=" in r.stdout, r.stdout
        # rate: the first 5 probes take >= 4 x 0.5s (RECON_MIN_INTERVAL)
        log = _log(logf)
        assert len(log) == 40, f"expected 40 recorded requests, got {len(log)}"
        delta = log[4]["ts"] - log[0]["ts"]
        assert delta >= 2.0, f"rate too fast: {delta:.4f}s < 2.0s"
        # the 16 unrequested extra paths (/e29..e44) have NO recon_request rows
        conn = _db(home)
        try:
            assert _req_count(conn, "rate") == 40
            audited = {row[0] for row in conn.execute(
                "SELECT detail FROM audit_log WHERE action='recon_request' AND target='rate'")}
            for i in range(29, 45):
                assert f"GET /e{i}" not in audited, f"unrequested /e{i} was audited"
            # sanity: the 29 requested extras WERE audited
            for i in range(0, 29):
                assert f"GET /e{i}" in audited, f"requested /e{i} missing"
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_recon_5xx_storm(home, cli):
    port = _free_port()
    srv = _start(port, storm=6)  # first 6 probes -> 500
    try:
        assert cli("sites", "add", f"http://127.0.0.1:{port}/",
                   "--name", "storm", "--permission", "safe").returncode == 0
        r = cli("recon", "storm")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "RECON STOPPED: 5xx storm" in r.stdout, r.stdout
        assert "RECON storm: aborted_5xx requests=5" in r.stdout, r.stdout
        conn = _db(home)
        try:
            assert _req_count(conn, "storm") == 5, "exactly 5 requests expected"
            assert _latest_status(conn, "storm") == "aborted_5xx"
            summary = conn.execute(
                "SELECT result, detail FROM audit_log WHERE action='recon' AND target='storm' "
                "ORDER BY id DESC LIMIT 1").fetchone()
            assert summary == ("aborted_5xx", "requests=5"), summary
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_recon_streak_reset(home, cli):
    port = _free_port()
    # 4x500, then 200 (resets), then 4x500 -> streak never reaches 5
    srv = _start(port, fault_pattern=[500, 500, 500, 500, 200, 500, 500, 500, 500])
    try:
        assert cli("sites", "add", f"http://127.0.0.1:{port}/",
                   "--name", "reset", "--permission", "safe").returncode == 0
        r = cli("recon", "reset")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert "RECON STOPPED" not in r.stdout, "the 200 must reset the streak"
        assert "RECON reset: completed requests=11 fingerprints=" in r.stdout, r.stdout
        conn = _db(home)
        try:
            assert _latest_status(conn, "reset") == "completed"
            assert _req_count(conn, "reset") == 11
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_recon_unreachable(home, cli):
    dead = _free_port()  # free + closed -> connection refused
    assert cli("sites", "add", f"http://127.0.0.1:{dead}/",
               "--name", "dead", "--permission", "safe").returncode == 0
    r = cli("recon", "dead")
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert "Traceback" not in r.stderr
    conn = _db(home)
    try:
        assert _latest_status(conn, "dead") == "error"
        summary = conn.execute(
            "SELECT result, detail FROM audit_log WHERE action='recon' AND target='dead' "
            "ORDER BY id DESC LIMIT 1").fetchone()
        assert summary and summary[0] == "error", summary
        assert _req_count(conn, "dead") == 0, "no completed HTTP request -> no recon_request"
    finally:
        conn.close()


def test_recon_redirects_never_followed(home, cli):
    primary = _free_port()
    secondary = _free_port()
    prim_log = str(home / "primary.jsonl")
    sec_log = str(home / "secondary.jsonl")
    sec = _start(secondary, server="target/1.0", log_file=sec_log)
    prim = _start(primary, redirect=("/login", f"http://127.0.0.1:{secondary}/x"),
                  log_file=prim_log)
    try:
        assert cli("sites", "add", f"http://127.0.0.1:{primary}/",
                   "--name", "redir", "--permission", "safe").returncode == 0
        r = cli("recon", "redir")
        assert r.returncode == 0, (r.stdout, r.stderr)
        # the redirecting probe is recorded as a 30x, not followed
        assert "RECON redir GET /login -> 302" in r.stdout, r.stdout
        # the redirect target host received ZERO requests
        assert len(_log(sec_log)) == 0, f"redirect was followed: {_log(sec_log)}"
        conn = _db(home)
        try:
            details = {row[0] for row in conn.execute(
                "SELECT detail FROM audit_log WHERE action='recon_request' AND target='redir'")}
            # only the primary host was touched; never the /x follow-up
            assert "GET /x" not in details
            assert "GET /login" in details  # the 302 itself is a completed request
        finally:
            conn.close()
    finally:
        prim.shutdown()
        prim.server_close()
        sec.shutdown()
        sec.server_close()


def test_recon_gate(home, cli):
    # bypass the CLI (which would reject it) and drop a malformed permission in
    sites = [{"url": "https://yolo.test", "name": "yolo", "permission": "yolo",
              "notes": "", "added_at": "2026-01-01T00:00:00Z"}]
    (home / "sites.json").write_text(json.dumps(sites) + "\n", encoding="utf-8")
    r = cli("recon", "yolo")
    assert r.returncode == 2, (r.stdout, r.stderr)
    assert "Traceback" not in r.stderr
    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT result, detail FROM audit_log WHERE action='recon' AND target='yolo'"
        ).fetchall()
        assert len(rows) == 1, rows
        assert rows[0][0] == "denied"
        assert rows[0][1] == "requests=0"
        assert _req_count(conn, "yolo") == 0, "DENY must make ZERO http requests"
    finally:
        conn.close()


def test_safe_by_construction(home, cli):
    port = _free_port()
    logf = str(home / "safe.jsonl")
    srv = _start(port, server="nginx/1.25.3", php="8.1", wp=True, log_file=logf)
    try:
        assert cli("sites", "add", f"http://127.0.0.1:{port}/",
                   "--name", "safe", "--permission", "safe").returncode == 0
        assert cli("recon", "safe").returncode == 0
        log = _log(logf)
        assert len(log) == 11
        assert all(rec["method"] == "GET" for rec in log), "non-GET method sent"
        assert all("Cookie" not in rec["headers"] for rec in log), "Cookie header sent"
        assert all(rec["headers"].get("User-Agent") == "cve-hunter/0.3 (recon)"
                   for rec in log), "UA mismatch"
    finally:
        srv.shutdown()
        srv.server_close()


def test_fingerprint_upsert(home, cli):
    port = _free_port()
    assert cli("sites", "add", f"http://127.0.0.1:{port}/",
               "--name", "up", "--permission", "safe").returncode == 0
    # run 1: Server nginx/1.25.3
    srv1 = _start(port, server="nginx/1.25.3")
    try:
        assert cli("recon", "up").returncode == 0
    finally:
        srv1.shutdown()
        srv1.server_close()
    # run 2: same tech, newer version -> the upsert must replace it
    srv2 = _start(port, server="nginx/1.25.4")
    try:
        assert cli("recon", "up").returncode == 0
    finally:
        srv2.shutdown()
        srv2.server_close()

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT version, evidence FROM fingerprints WHERE site='up' AND tech='nginx'"
        ).fetchall()
        assert len(rows) == 1, f"stale duplicate row for nginx: {rows}"
        assert rows[0][0] == "1.25.4", rows
        assert rows[0][1] == "Server: nginx/1.25.4", rows
    finally:
        conn.close()


def test_recon_unknown_site(home, cli):
    r = cli("recon", "nosuchsite")
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert "no site matches" in r.stderr
    assert "Traceback" not in r.stderr
