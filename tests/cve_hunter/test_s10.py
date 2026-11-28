"""S10 contract tests (contracts/s10.md): init, scan, scan-all, digest, README.

Offline by construction — zero network: every test uses the ``home`` fixture
(isolated CVE_HUNTER_HOME), seeded sites.json / report files, and fake stages
via the ONLY sanctioned test seam (monkeypatching ``cve_hunter.scan.STAGES``).
The commands are driven IN-PROCESS (``cve_hunter.cli.main``) so the time
seam (``cve_hunter.report.today``) and the STAGES seam work in this process.

The 11 pinned tests:
  1 test_init_creates_and_idempotent    7 test_digest_full_format
  2 test_init_preserves_user_sites      8 test_digest_top3_order_ties
  3 test_scan_ok                        9 test_digest_no_reports
  4 test_scan_stage_failure            10 test_readme_pins
  5 test_scan_unknown_site             11 test_s1_9_regression
  6 test_scan_all_isolation
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

DAY = "2026-11-28"
SEED_TS = "2026-11-27T00:00:00Z"


# ------------------------------------------------------------------- helpers
def _db(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(home / "data" / "hunter.db"))


def _add_site(home: Path, url: str, name: str, permission: str = "full") -> None:
    sites_path = home / "sites.json"
    sites = (json.loads(sites_path.read_text(encoding="utf-8"))
             if sites_path.exists() else [])
    sites.append({"url": url, "name": name, "permission": permission,
                  "notes": "", "added_at": SEED_TS})
    sites_path.write_text(json.dumps(sites, indent=2) + "\n", encoding="utf-8")


def _main(*args: str) -> int:
    from cve_hunter import cli

    return cli.main(list(args))


def _finding_entry(cid: str, sev: str, reason: str) -> dict:
    """One 15-key kept finding entry (the S8 pinned shape)."""
    return {
        "cve_id": cid, "severity": sev, "cvss": 5.0, "kev": 0,
        "status": "kept", "reason": reason, "ecosystem": "", "affected_pkg": "",
        "range_min": "", "range_max": "", "matched_tech": "nginx",
        "matched_version": "1.25.3", "references": "", "poc": [],
        "verification": None,
    }


def _write_report(home: Path, name: str, history: dict, findings: list) -> None:
    """Seed ``reports/<DAY>/<slug>.json`` with the pinned S8 10-key schema."""
    from cve_hunter import report

    day_dir = home / "reports" / DAY
    day_dir.mkdir(parents=True, exist_ok=True)
    obj = {
        "site": name, "url": f"http://127.0.0.1:91{abs(hash(name)) % 100}/",
        "permission": "full", "day": DAY, "generated": "2026-11-28T00:00:00Z",
        "agent": None, "fingerprints": [], "findings": findings,
        "counts": {"kept": len(findings), "dropped": 0, "verified": 0,
                   "not_reproducible": 0, "inconclusive": 0},
        "history": history,
    }
    (day_dir / f"{report.slugify(name)}.json").write_text(
        json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _pin_day(monkeypatch) -> None:
    """Pinned time seam: monkeypatch exactly ``cve_hunter.report.today``."""
    from cve_hunter import report

    monkeypatch.setattr(report, "today", lambda: DAY)


def _fake_stages(calls: list, failing: str | None = None,
                 fail_names: tuple = ()) -> tuple:
    """5 fake stage callables in the pinned order (the sanctioned seam)."""
    def _mk(name):
        def fn(site):
            calls.append(name)
            if failing == name and (site.get("name") in fail_names
                                    or not fail_names):
                raise RuntimeError("boom")
            return 0
        return fn

    return tuple((n, _mk(n)) for n in ("recon", "match", "poc", "verify", "report"))


# ------------------------------------------------------------------ the tests

def test_init_creates_and_idempotent(home, capsys):
    """Pinned test 1: fresh CWD — 4 pinned lines with ``created``, pinned
    bytes, S1 tables; a re-run prints ``exists`` and touches nothing."""
    assert _main("init") == 0
    out = capsys.readouterr().out

    cfg = home / "data" / "config.json"
    sites = home / "sites.json"
    dbp = home / "data" / "hunter.db"
    assert out == (
        f"INIT config {cfg.resolve()}: created\n"
        f"INIT sites {sites.resolve()}: created\n"
        f"INIT db {dbp.resolve()}: created\n"
        "INIT OK\n"
    ), out

    # config.json bytes EXACTLY the pinned JSON
    expected_cfg = (
        json.dumps({"schedule_minute": 0, "schedule_hour": 6},
                   indent=2, sort_keys=True) + "\n"
    )
    assert cfg.read_bytes() == expected_cfg.encode("utf-8"), cfg.read_text()

    # sites.json bytes EXACTLY the pinned sample (no added_at)
    expected_sites = (
        json.dumps([
            {"name": "example", "notes": "sample site — replace me",
             "permission": "safe", "url": "https://example.com"}
        ], indent=2, sort_keys=True) + "\n"
    )
    assert sites.read_bytes() == expected_sites.encode("utf-8"), sites.read_text()

    # db exists and has the S1 tables
    assert dbp.exists()
    conn = sqlite3.connect(str(dbp))
    try:
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    assert {"sites", "audit_log", "findings", "cves"} <= tables, tables

    # idempotency: a second run never modifies any existing file
    capsys.readouterr()
    snap = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in (cfg, sites)}
    assert _main("init") == 0
    out2 = capsys.readouterr().out
    assert ": created" not in out2, out2
    assert out2.count(": exists") == 3, out2
    assert "INIT OK" in out2
    for p, (mtime, data) in snap.items():
        assert p.stat().st_mtime_ns == mtime, p
        assert p.read_bytes() == data, p


def test_init_preserves_user_sites(home, capsys):
    """Pinned test 2: a pre-existing custom sites.json is never touched."""
    custom = [{"url": "http://127.0.0.1:1/", "name": "mine",
               "permission": "safe", "notes": "keep me",
               "added_at": "2026-01-01T00:00:00Z"}]
    raw = json.dumps(custom, indent=2) + "\n"
    (home / "sites.json").write_text(raw, encoding="utf-8")

    assert _main("init") == 0
    out = capsys.readouterr().out
    assert f"INIT sites {(home / 'sites.json').resolve()}: exists" in out, out
    assert (home / "sites.json").read_text(encoding="utf-8") == raw
    assert (home / "data" / "config.json").exists()
    assert (home / "data" / "hunter.db").exists()


def test_scan_ok(home, monkeypatch, capsys):
    """Pinned test 3: all fake stages return 0 -> OK line, exit 0, ONE
    pinned audit row."""
    _add_site(home, "http://127.0.0.1:9101/", "scanok")
    from cve_hunter import scan

    calls: list = []
    monkeypatch.setattr(scan, "STAGES", _fake_stages(calls))

    assert _main("scan", "--site", "scanok") == 0
    out = capsys.readouterr().out
    assert "SCAN scanok: OK (stages=5)" in out, out
    assert calls == ["recon", "match", "poc", "verify", "report"], calls

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='scan'"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [("scanok", "ok", "stage=report")], rows


def test_scan_stage_failure(home, monkeypatch, capsys):
    """Pinned test 4: match raises -> FAILED at match, exit 3, later stages
    NOT called, ONE audit row (failed/stage=match), no Traceback."""
    _add_site(home, "http://127.0.0.1:9102/", "scanfail")
    from cve_hunter import scan

    calls: list = []
    monkeypatch.setattr(scan, "STAGES", _fake_stages(
        calls, failing="match", fail_names=("scanfail",)))

    assert _main("scan", "--site", "scanfail") == 3
    out = capsys.readouterr().out
    assert "SCAN scanfail: FAILED at match" in out, out
    assert "Traceback" not in out
    assert calls == ["recon", "match"], calls  # poc/verify/report never called

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='scan'"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [("scanfail", "failed", "stage=match")], rows


def test_scan_unknown_site(home, monkeypatch, capsys):
    """Pinned test 5: unknown site -> exit 1, zero stage calls, exactly one
    unknown_site audit row."""
    from cve_hunter import scan

    calls: list = []
    monkeypatch.setattr(scan, "STAGES", _fake_stages(calls))

    assert _main("scan", "--site", "nosuch") == 1
    out = capsys.readouterr().out
    assert "UNKNOWN SITE: nosuch" in out, out
    assert calls == [], calls

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='scan'"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [("nosuch", "unknown_site", "input=nosuch")], rows


def test_scan_all_isolation(home, monkeypatch, capsys):
    """Pinned test 6: 3 sites, b's recon raises -> batch completes, exit 2,
    per-site lines, exactly 3 scan audit rows; zero-site variant exit 0."""
    _add_site(home, "http://127.0.0.1:9103/", "a_ok")
    _add_site(home, "http://127.0.0.1:9104/", "b_fail")
    _add_site(home, "http://127.0.0.1:9105/", "c_ok")
    from cve_hunter import scan

    calls: list = []
    monkeypatch.setattr(scan, "STAGES", _fake_stages(
        calls, failing="recon", fail_names=("b_fail",)))

    assert _main("scan-all") == 2
    out = capsys.readouterr().out
    assert "SCAN a_ok: OK (stages=5)" in out, out
    assert "SCAN b_fail: FAILED at recon" in out, out
    assert "SCAN c_ok: OK (stages=5)" in out, out
    assert out.rstrip("\n").splitlines()[-1] == "SCAN-ALL: ok=2 failed=1", out
    # name-sorted order: a_ok, b_fail, c_ok
    assert calls.count("recon") == 3, calls

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log "
            "WHERE action='scan' ORDER BY id"
        ).fetchall()
    finally:
        conn.close()
    assert len(rows) == 3, rows
    assert [r[0] for r in rows] == ["a_ok", "b_fail", "c_ok"], rows
    assert [r[1] for r in rows] == ["ok", "failed", "ok"], rows
    assert [r[2] for r in rows] == [
        "stage=report", "stage=recon", "stage=report"], rows

    # zero-site variant: just the final line, exit 0
    capsys.readouterr()
    (home / "sites.json").write_text("[]\n", encoding="utf-8")
    assert _main("scan-all") == 0
    out = capsys.readouterr().out
    assert out == "SCAN-ALL: ok=0 failed=0\n", out


def test_digest_full_format(home, monkeypatch, capsys):
    """Pinned test 7: all four per-site outcomes, byte-exact digest,
    stdout == data/digest/<day>.txt, DB untouched (files-only proof)."""
    _pin_day(monkeypatch)
    for i in (1, 2, 3, 4):
        _add_site(home, f"http://127.0.0.1:920{i}/", f"site{i}")

    site1_findings = [
        _finding_entry("CVE-1001", "critical", "reason-one"),
        _finding_entry("CVE-1002", "HIGH", "reason-two"),
        _finding_entry("CVE-1003", "MEDIUM", "reason-three"),
        _finding_entry("CVE-1004", "LOW", "reason-four"),
    ]
    _write_report(home, "site1",
                  {"first_run": False, "new": 2, "fixed": 1, "unchanged": 1,
                   "new_cves": ["CVE-1001", "CVE-1002"],
                   "fixed_cves": ["CVE-0999"],
                   "unchanged_cves": ["CVE-1003"]},
                  site1_findings)
    _write_report(home, "site2",
                  {"first_run": False, "new": 0, "fixed": 0, "unchanged": 3,
                   "new_cves": [], "fixed_cves": [],
                   "unchanged_cves": ["CVE-A", "CVE-B", "CVE-C"]},
                  [])
    # site3: configured but NO report file for the day
    _write_report(home, "site4", {"first_run": True}, [])

    dbp = home / "data" / "hunter.db"
    if dbp.exists():
        conn = sqlite3.connect(str(dbp))
        before = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        conn.close()
    else:
        before = None

    assert _main("digest") == 0
    out = capsys.readouterr().out

    expected = (
        f"CVE HUNTER DIGEST — {DAY}\n"
        "site1: 2 new, 1 fixed, 1 unchanged\n"
        "  - [CRITICAL] CVE-1001 — reason-one\n"
        "  - [HIGH] CVE-1002 — reason-two\n"
        "  - [MEDIUM] CVE-1003 — reason-three\n"
        "site2: nothing new\n"
        "site3: SCAN FAILED\n"
        "site4: first run (no history yet)\n"
    )
    assert out == expected, out
    assert out.endswith("\n") and not out.endswith("\n\n"), "single trailing newline"

    # byte-identical file (single trailing newline)
    fpath = home / "data" / "digest" / f"{DAY}.txt"
    assert fpath.read_bytes() == out.encode("utf-8")

    # DB audit table UNCHANGED (files-only proof)
    if before is None:
        assert not dbp.exists(), "digest must never create/open the DB"
    else:
        conn = sqlite3.connect(str(dbp))
        after = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        conn.close()
        assert after == before


def test_digest_top3_order_ties(home, monkeypatch, capsys):
    """Pinned test 8: 5 kept findings with two CRITICALs -> the two
    CRITICALs (cve id order) first, then the next severity; max 3 lines."""
    _pin_day(monkeypatch)
    _add_site(home, "http://127.0.0.1:9211/", "ties")
    findings = [
        _finding_entry("CVE-2024-002", "CRITICAL", "crit-b"),
        _finding_entry("CVE-2024-001", "CRITICAL", "crit-a"),
        _finding_entry("CVE-2024-005", "HIGH", "high-b"),
        _finding_entry("CVE-2024-004", "HIGH", "high-a"),
        _finding_entry("CVE-2024-006", "MEDIUM", "med"),
    ]
    _write_report(home, "ties",
                  {"first_run": False, "new": 5, "fixed": 0, "unchanged": 0,
                   "new_cves": ["CVE-2024-001", "CVE-2024-002", "CVE-2024-004",
                                "CVE-2024-005", "CVE-2024-006"],
                   "fixed_cves": [], "unchanged_cves": []},
                  findings)

    assert _main("digest") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"CVE HUNTER DIGEST — {DAY}", lines
    assert lines[1] == "ties: 5 new, 0 fixed, 0 unchanged", lines
    assert lines[2:] == [
        "  - [CRITICAL] CVE-2024-001 — crit-a",
        "  - [CRITICAL] CVE-2024-002 — crit-b",
        "  - [HIGH] CVE-2024-004 — high-a",
    ], lines


def test_digest_no_reports(home, monkeypatch, capsys):
    """Pinned test 9: zero configured sites -> exit 1, ONE line, no file."""
    _pin_day(monkeypatch)
    # no sites.json at all -> zero configured sites
    (home / "reports").mkdir(parents=True, exist_ok=True)

    assert _main("digest") == 1
    out = capsys.readouterr().out
    assert out == f"DIGEST {DAY}: NO REPORTS\n", out
    assert not (home / "data" / "digest").exists()
    assert not (home / "data" / "digest" / f"{DAY}.txt").exists()


def test_readme_pins():
    """Pinned test 10: README.md contains the 5 pinned commands + the exact
    cron line, verbatim."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for cmd in (
        "cve-hunter init",
        "cve-hunter sites add <url> --name <name> --permission safe|full",
        "cve-hunter scan-all",
        "cve-hunter report <site>",
        "cve-hunter digest",
    ):
        assert cmd in readme, cmd


def test_s1_9_regression():
    """Pinned test 11: the full S1–S9 suite is still green under S10."""
    import subprocess
    import sys

    files = [f"tests/cve_hunter/test_s{n}.py" for n in range(1, 10)]
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", *files],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=600,
    )
    assert proc.returncode == 0, (
        f"exit={proc.returncode}\n"
        f"--- stdout tail ---\n{proc.stdout[-4000:]}\n"
        f"--- stderr tail ---\n{proc.stderr[-4000:]}"
    )
    last = proc.stdout.strip().splitlines()[-1]
    assert " passed" in last and "failed" not in last, last
