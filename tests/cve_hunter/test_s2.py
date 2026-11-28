"""S2 contract tests (contracts/s2.md v3): offline sync against the local
fixture server serving the recorded live payloads in tests/fixtures/.

Covers: success + pinned lines + audit rows, dedupe (incl. package-less),
partial failure + quorum, too-many-failures exit 1, STALE warning, and the
two S1 QA nits being gone.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEAD_PORT = "http://127.0.0.1:9"  # discard port: connect refused instantly


def _db(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(home / "data" / "hunter.db"))


def _cves_count(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]


def _runs(conn) -> list[tuple[str, str, int]]:
    return conn.execute(
        "SELECT source, status, rows FROM sync_runs ORDER BY id"
    ).fetchall()


def test_sync_success(home, sync_cli):
    r = sync_cli("sync")
    assert r.returncode == 0, (r.stdout, r.stderr)
    for name in ("nvd", "osv", "github", "cisa_kev", "nuclei"):
        assert f"SOURCE {name}: OK rows=" in r.stdout, r.stdout
    assert "Traceback" not in r.stderr

    conn = _db(home)
    try:
        cves = _cves_count(conn)
        kev = conn.execute("SELECT COUNT(*) FROM cves WHERE kev=1").fetchone()[0]
        assert cves > 0
        assert kev >= 1, "KEV merge must flag at least one row (log4shell)"
        # one sync_runs row per attempted source, all OK
        runs = _runs(conn)
        assert len(runs) == 5
        assert all(status == "OK" for _, status, _ in runs)
        assert {source for source, _, _ in runs} == {
            "nvd", "osv", "github", "cisa_kev", "nuclei",
        }
        # audit rows: exactly 5, action="sync", one per attempted source
        audit = conn.execute(
            "SELECT target, result, detail FROM audit_log "
            "WHERE action='sync' ORDER BY id"
        ).fetchall()
        assert len(audit) == 5
        assert {target for target, _, _ in audit} == {
            "nvd", "osv", "github", "cisa_kev", "nuclei",
        }
        assert all(result == "OK" and detail.startswith("rows=") for _, result, detail in audit)
        # KEV merge must not insert its own rows: a row whose ONLY source is
        # cisa_kev would prove it (the merge only appends to existing rows)
        kev_only = conn.execute(
            "SELECT COUNT(*) FROM cves WHERE sources = 'cisa_kev'"
        ).fetchone()[0]
        assert kev_only == 0
        # cve_aliases rows exist for GHSA ids (incl. the null-cve one, cve_id='')
        advisories = json.loads((FIXTURES / "github_advisories.json").read_text("utf-8"))
        with_cve = next(a for a in advisories if a.get("cve_id"))
        row = conn.execute(
            "SELECT cve_id FROM cve_aliases WHERE source='github' AND source_id=?",
            (with_cve["ghsa_id"],),
        ).fetchone()
        assert row is not None and row[0] == with_cve["cve_id"]
        null_cve = next(a for a in advisories if a.get("cve_id") is None)
        row = conn.execute(
            "SELECT cve_id FROM cve_aliases WHERE source='github' AND source_id=?",
            (null_cve["ghsa_id"],),
        ).fetchone()
        assert row is not None and row[0] == ""
        # text columns are never NULL
        nulls = conn.execute(
            "SELECT COUNT(*) FROM cves WHERE ecosystem IS NULL OR affected_pkg IS NULL "
            "OR range_min IS NULL OR range_max IS NULL OR summary IS NULL "
            'OR published IS NULL OR "references" IS NULL OR sources IS NULL'
        ).fetchone()[0]
        assert nulls == 0
    finally:
        conn.close()


def test_sync_dedupe(home, sync_cli):
    r1 = sync_cli("sync")
    assert r1.returncode == 0, (r1.stdout, r1.stderr)
    conn = _db(home)
    first = _cves_count(conn)
    runs1 = len(_runs(conn))
    conn.close()

    r2 = sync_cli("sync")
    assert r2.returncode == 0, (r2.stdout, r2.stderr)

    conn = _db(home)
    try:
        assert _cves_count(conn) == first, "dedupe: cves count changed on re-run"
        assert len(_runs(conn)) == runs1 + 5, "second run must add 5 sync_runs rows"
    finally:
        conn.close()


def test_sync_dedupe_packageless(home, sync_cli):
    assert sync_cli("sync").returncode == 0
    conn = _db(home)
    packageless = conn.execute(
        "SELECT COUNT(*) FROM cves "
        "WHERE ecosystem='' AND affected_pkg='' AND range_min='' AND range_max=''"
    ).fetchone()[0]
    total = _cves_count(conn)
    conn.close()
    assert packageless > 0, "NVD rows are package-less and must exist"

    assert sync_cli("sync").returncode == 0
    conn = _db(home)
    try:
        again = conn.execute(
            "SELECT COUNT(*) FROM cves "
            "WHERE ecosystem='' AND affected_pkg='' AND range_min='' AND range_max=''"
        ).fetchone()[0]
        assert again == packageless, "duplicate package-less rows appeared"
        assert _cves_count(conn) == total
    finally:
        conn.close()


def test_sync_partial_failure(home, sync_cli, monkeypatch):
    # NVD (required) is dead; other 3 required + nuclei OK -> quorum met
    monkeypatch.setenv("CVE_HUNTER_NVD_URL", f"{DEAD_PORT}/nvd")
    r = sync_cli("sync")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert "SOURCE nvd: FAILED" in r.stdout, r.stdout
    assert "Traceback" not in r.stderr
    for name in ("osv", "github", "cisa_kev", "nuclei"):
        assert f"SOURCE {name}: OK rows=" in r.stdout, r.stdout

    conn = _db(home)
    try:
        runs = _runs(conn)
        assert len(runs) == 5, "one sync_runs row per attempted source"
        by_source = {source: status for source, status, _ in runs}
        assert by_source["nvd"] == "FAILED"
        assert by_source["osv"] == "OK"
        assert by_source["github"] == "OK"
        assert by_source["cisa_kev"] == "OK"
        assert by_source["nuclei"] == "OK"
        audit = conn.execute(
            "SELECT target, result FROM audit_log WHERE action='sync' ORDER BY id"
        ).fetchall()
        assert len(audit) == 5
        assert ("nvd", "FAILED") in audit
    finally:
        conn.close()


def test_sync_too_many_failures(home, sync_cli, monkeypatch):
    # two REQUIRED sources dead -> only 2/4 OK -> below quorum -> exit 1
    monkeypatch.setenv("CVE_HUNTER_NVD_URL", f"{DEAD_PORT}/nvd")
    monkeypatch.setenv("CVE_HUNTER_OSV_URL", f"{DEAD_PORT}/v1/query")
    r = sync_cli("sync")
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert "SOURCE nvd: FAILED" in r.stdout
    assert "SOURCE osv: FAILED" in r.stdout
    assert "Traceback" not in r.stderr

    conn = _db(home)
    try:
        runs = {source: status for source, status, _ in _runs(conn)}
        assert len(runs) == 5
        assert runs["nvd"] == "FAILED" and runs["osv"] == "FAILED"
        assert runs["github"] == "OK" and runs["cisa_kev"] == "OK"
        assert runs["nuclei"] == "OK"  # best-effort, never sinks the sync
    finally:
        conn.close()


def test_status_stale_warning(home, sync_cli):
    # fresh sync -> no STALE line
    assert sync_cli("sync").returncode == 0
    r = sync_cli("sync", "--status")
    assert r.returncode == 0, r.stderr
    assert "STALE" not in r.stdout, r.stdout

    # age ALL status='OK' sync_runs rows by 37h (UTC) -> STALE line
    aged = (datetime.now(timezone.utc) - timedelta(hours=37)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    conn = _db(home)
    conn.execute("UPDATE sync_runs SET finished=? WHERE status='OK'", (aged,))
    conn.commit()
    conn.close()

    r = sync_cli("sync", "--status")
    assert r.returncode == 0, r.stderr
    assert "STALE" in r.stdout, r.stdout


def test_s1_nits_removed():
    cli_src = (REPO_ROOT / "cve_hunter" / "cli.py").read_text("utf-8")
    assert "_add_checked" not in cli_src, "pointless _add_checked wrapper still in cli.py"
    gate_src = (REPO_ROOT / "cve_hunter" / "gate.py").read_text("utf-8")
    # removed, or (if kept) actually used by the CLI — never just declared
    assert "PROBE_CLASSES" not in gate_src or "PROBE_CLASSES" in cli_src
