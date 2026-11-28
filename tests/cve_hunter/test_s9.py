"""S9 contract tests (contracts/s9.md): run history + diff (F12).

Offline by construction — zero network, zero LLM: every test seeds the local
SQLite DB + sites.json directly (including seeded ``run_snapshots`` batches)
and drives the pinned ``report``/``diff`` commands IN-PROCESS
(``cve_hunter.cli.main``), because the pinned testability seam requires
monkeypatching ``cve_hunter.report.today`` (pinned day) and
``cve_hunter.report.utc_now_iso`` (pinned times) in this process.

The 8 pinned tests:
  1 test_diff_first_run            5 test_report_first_run_slot
  2 test_diff_new_fixed_unchanged  6 test_diff_second_reuse
  3 test_diff_all_groups           7 test_snapshot_not_written_by_diff
  4 test_report_history_filled    8 test_s8_regression
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

DAY = "2026-11-28"
T1 = "2026-11-28T00:00:00Z"
T2 = "2026-11-28T01:00:00Z"  # T2 > T1, SAME day string (pinned test 6)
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


def _finding(cid: str, status: str = "kept") -> tuple:
    """One findings row (S4-pinned column order; the S8 seed-tuple shape)."""
    reason = "kept: test reason" if status == "kept" else "dropped: test reason"
    return (cid, "nginx", "1.25.3", "", "", "", "", "MEDIUM", 5.0, 0,
            "version", status, reason, "")


def _seed(home: Path, site: str, findings=()) -> None:
    """Seed fingerprints + findings rows directly (the seeded-DB pattern)."""
    from cve_hunter import db

    conn = db.connect()
    try:
        conn.execute(
            "INSERT INTO fingerprints (site, started, tech, version, evidence) "
            "VALUES (?, ?, ?, ?, ?)",
            (site, SEED_TS, "nginx", "1.25.3", "Server: nginx/1.25.3"),
        )
        for row in findings:
            conn.execute(
                'INSERT INTO findings (site, cve_id, matched_tech, matched_version, '
                'ecosystem, affected_pkg, range_min, range_max, severity, cvss_score, '
                'kev, confidence, status, reason, "references", detected_at) '
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (site, *row, SEED_TS),
            )
        conn.commit()
    finally:
        conn.close()


def _seed_snapshot(home: Path, site: str, cve_ids, snapshot_id: int = 1,
                   taken_at: str = SEED_TS) -> None:
    """Seed one previous ``run_snapshots`` batch directly (S9 offline seed)."""
    conn = _db(home)
    try:
        for cid in cve_ids:
            conn.execute(
                "INSERT INTO run_snapshots (site, cve_id, status, severity, "
                "snapshot_id, taken_at) VALUES (?, ?, 'kept', 'MEDIUM', ?, ?)",
                (site, cid, snapshot_id, taken_at),
            )
        conn.commit()
    finally:
        conn.close()


def _pin_time(monkeypatch) -> None:
    """Pinned seam: monkeypatch exactly the two time sources (S8/S9)."""
    from cve_hunter import report

    monkeypatch.setattr(report, "today", lambda: DAY)
    monkeypatch.setattr(report, "utc_now_iso", lambda: T1)


def _run_report(name: str) -> int:
    from cve_hunter import cli

    return cli.main(["report", name])


def _run_diff(ref: str) -> int:
    from cve_hunter import cli

    return cli.main(["diff", ref])


def _md_lines(home: Path, slug: str) -> list[str]:
    text = (home / "reports" / DAY / f"{slug}.md").read_text(encoding="utf-8")
    assert text.endswith("\n") and not text.endswith("\n\n"), "single trailing newline"
    return text[:-1].split("\n")


def _json_obj(home: Path, slug: str) -> tuple[dict, str]:
    raw = (home / "reports" / DAY / f"{slug}.json").read_text(encoding="utf-8")
    return json.loads(raw), raw


# ------------------------------------------------------------------ the tests

def test_diff_first_run(home, monkeypatch, capsys):
    """Pinned test 1: site with a current kept finding but NO snapshots."""
    _add_site(home, "http://127.0.0.1:9991/", "dif1")
    _seed(home, "dif1", findings=(_finding("CVE-A"),))  # kept, no snapshots

    assert _run_diff("dif1") == 1
    out = capsys.readouterr().out
    assert "NO PREVIOUS RUN for dif1" in out, out

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='diff'"
        ).fetchall()
        assert rows == [("dif1", "no_previous", "site=dif1")], rows
        assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 1, \
            "exactly ONE audit row per diff invocation"
    finally:
        conn.close()

    # unknown-site variant
    assert _run_diff("nosuch") == 1
    out = capsys.readouterr().out
    assert "UNKNOWN SITE: nosuch" in out, out

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log "
            "WHERE action='diff' AND result='unknown_site'"
        ).fetchall()
        assert rows == [("nosuch", "unknown_site", "input=nosuch")], rows
    finally:
        conn.close()


def test_diff_new_fixed_unchanged(home, monkeypatch, capsys):
    """Pinned test 2: previous {A,B,C} all kept; current kept {B,C,D}."""
    _add_site(home, "http://127.0.0.1:9992/", "dif2")
    _seed(home, "dif2", findings=(_finding("CVE-B"), _finding("CVE-C"),
                                  _finding("CVE-D")))
    _seed_snapshot(home, "dif2", ["CVE-A", "CVE-B", "CVE-C"])

    assert _run_diff("dif2") == 0
    out = capsys.readouterr().out
    # pinned output: summary line, then only non-empty groups in +, -, = order
    assert out == (
        "DIFF dif2: new=1 fixed=1 unchanged=2\n"
        "+ CVE-D\n"
        "- CVE-A\n"
        "= CVE-B\n"
        "= CVE-C\n"
    ), out

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='diff'"
        ).fetchall()
        assert rows == [("dif2", "computed", "new=1 fixed=1 unchanged=2")], rows
    finally:
        conn.close()


def test_diff_all_groups(home, monkeypatch, capsys):
    """Pinned test 3: empty groups print no lines at all."""
    # (a) current ⊂ previous: 2 fixed, 0 new -> NO '+' lines at all
    _add_site(home, "http://127.0.0.1:9993/", "sub")
    _seed(home, "sub", findings=(_finding("CVE-C"),))
    _seed_snapshot(home, "sub", ["CVE-A", "CVE-B", "CVE-C"])

    assert _run_diff("sub") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "DIFF sub: new=0 fixed=2 unchanged=1", lines
    assert not any(l.startswith("+ ") for l in lines), lines
    assert lines[1:] == ["- CVE-A", "- CVE-B", "= CVE-C"], lines

    # (b) current ⊃ previous: 2 new, 0 fixed -> NO '-' lines
    capsys.readouterr()
    _add_site(home, "http://127.0.0.1:9994/", "sup")
    _seed(home, "sup", findings=(_finding("CVE-A"), _finding("CVE-B"),
                                 _finding("CVE-C")))
    _seed_snapshot(home, "sup", ["CVE-A"])

    assert _run_diff("sup") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "DIFF sup: new=2 fixed=0 unchanged=1", lines
    assert not any(l.startswith("- ") for l in lines), lines
    assert lines[1:] == ["+ CVE-B", "+ CVE-C", "= CVE-A"], lines

    # (c) both zero (new=0, fixed=0) -> NO '+' and NO '-' lines; the pinned
    # "only non-empty groups" rule leaves the unchanged group as the only
    # detail output
    capsys.readouterr()
    _add_site(home, "http://127.0.0.1:9995/", "same")
    _seed(home, "same", findings=(_finding("CVE-A"), _finding("CVE-B")))
    _seed_snapshot(home, "same", ["CVE-A", "CVE-B"])

    assert _run_diff("same") == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "DIFF same: new=0 fixed=0 unchanged=2", lines
    assert not any(l.startswith(("+ ", "- ")) for l in lines), lines
    assert lines[1:] == ["= CVE-A", "= CVE-B"], lines


def test_report_history_filled(home, monkeypatch, capsys):
    """Pinned test 4: seeded previous snapshot -> the filled History slot."""
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9996/", "hfill")
    _seed(home, "hfill", findings=(_finding("CVE-B"), _finding("CVE-C"),
                                   _finding("CVE-D")))
    _seed_snapshot(home, "hfill", ["CVE-A", "CVE-B", "CVE-C"],
                   snapshot_id=1, taken_at=SEED_TS)

    assert _run_report("hfill") == 0

    # MD History section = exactly the pinned 3 lines, in order, last in file
    lines = _md_lines(home, "hfill")
    i = lines.index("## History")
    assert lines[i + 1:] == [
        "- new: 1 — CVE-D",
        "- fixed: 1 — CVE-A",
        "- unchanged: 2 — CVE-B, CVE-C",
    ], lines

    # JSON history: EXACTLY the pinned 7 keys
    obj, _raw = _json_obj(home, "hfill")
    h = obj["history"]
    assert set(h) == {
        "first_run", "new", "fixed", "unchanged",
        "new_cves", "fixed_cves", "unchanged_cves",
    }
    assert h == {
        "first_run": False,
        "new": 1, "fixed": 1, "unchanged": 2,
        "new_cves": ["CVE-D"], "fixed_cves": ["CVE-A"],
        "unchanged_cves": ["CVE-B", "CVE-C"],
    }

    # snapshot IS taken: a row set with THIS run's taken_at exists for each
    # current kept finding (batch id 2 = 1+1, severity verbatim)
    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT cve_id, status, severity, snapshot_id, taken_at "
            "FROM run_snapshots WHERE site = 'hfill' AND snapshot_id = 2 "
            "ORDER BY cve_id"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [
        ("CVE-B", "kept", "MEDIUM", 2, T1),
        ("CVE-C", "kept", "MEDIUM", 2, T1),
        ("CVE-D", "kept", "MEDIUM", 2, T1),
    ], rows


def test_report_first_run_slot(home, monkeypatch, capsys):
    """Pinned test 5: no previous snapshot -> the S8 first-run slot (unchanged)."""
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9997/", "first")
    _seed(home, "first", findings=(_finding("CVE-F1"), _finding("CVE-F2")))

    assert _run_report("first") == 0

    lines = _md_lines(home, "first")
    i = lines.index("## History")
    # S8 pin preserved: EXACTLY the single pinned line, last in file
    assert lines[i + 1] == "- (first run — no history yet)"
    assert len(lines) == i + 2

    obj, _raw = _json_obj(home, "first")
    assert obj["history"] == {"first_run": True}

    # but the snapshot IS taken: rows for the current kept findings (batch 1)
    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT cve_id, status, snapshot_id, taken_at "
            "FROM run_snapshots WHERE site = 'first' ORDER BY cve_id"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [
        ("CVE-F1", "kept", 1, T1),
        ("CVE-F2", "kept", 1, T1),
    ], rows


def test_diff_second_reuse(home, monkeypatch, capsys):
    """Pinned test 6: two consecutive report runs with DIFFERENT snapshot times.

    Run report with ``cve_hunter.report.utc_now_iso`` mocked to T1, then
    RE-ASSIGN the same module attribute to T2 > T1 (same day string — the
    re-mock works because S9 pins time calls through the cve_hunter.report
    module globals): the 2nd report diffs against the T1 snapshot, not
    against itself; both snapshot batches (id 1 and 2) are present.
    """
    from cve_hunter import report as report_mod

    monkeypatch.setattr(report_mod, "today", lambda: DAY)
    monkeypatch.setattr(report_mod, "utc_now_iso", lambda: T1)
    _add_site(home, "http://127.0.0.1:9998/", "reuse")
    _seed(home, "reuse", findings=(_finding("CVE-X1"), _finding("CVE-X2")))

    assert _run_report("reuse") == 0
    capsys.readouterr()
    assert _json_obj(home, "reuse")[0]["history"] == {"first_run": True}

    # re-mock the SAME module global to T2 > T1 (same pinned day string)
    monkeypatch.setattr(report_mod, "utc_now_iso", lambda: T2)
    assert _run_report("reuse") == 0
    capsys.readouterr()

    # the 2nd report diffs against the T1 snapshot: same kept set ->
    # new=0 fixed=0 unchanged=2 (NOT new=2/fixed=0, which self-diff would give
    # only if the T1 batch were invisible)
    h2 = _json_obj(home, "reuse")[0]["history"]
    assert h2 == {
        "first_run": False,
        "new": 0, "fixed": 0, "unchanged": 2,
        "new_cves": [], "fixed_cves": [],
        "unchanged_cves": ["CVE-X1", "CVE-X2"],
    }, h2

    # both snapshot batches present: id 1 with taken_at T1, id 2 with T2
    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT snapshot_id, cve_id, taken_at FROM run_snapshots "
            "WHERE site = 'reuse' ORDER BY snapshot_id, cve_id"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [
        (1, "CVE-X1", T1), (1, "CVE-X2", T1),
        (2, "CVE-X1", T2), (2, "CVE-X2", T2),
    ], rows


def test_snapshot_not_written_by_diff(home, monkeypatch, capsys):
    """Pinned test 7: ``diff`` (exit 0) is read-only w.r.t. run_snapshots."""
    _add_site(home, "http://127.0.0.1:9999/", "rd")
    _seed(home, "rd", findings=(_finding("CVE-A"), _finding("CVE-B")))
    _seed_snapshot(home, "rd", ["CVE-A"])

    conn = _db(home)
    before = conn.execute(
        "SELECT COUNT(*) FROM run_snapshots WHERE site = 'rd'"
    ).fetchone()[0]
    conn.close()

    assert _run_diff("rd") == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "DIFF rd: new=1 fixed=0 unchanged=1", out

    conn = _db(home)
    after = conn.execute(
        "SELECT COUNT(*) FROM run_snapshots WHERE site = 'rd'"
    ).fetchone()[0]
    batches = [
        r[0] for r in conn.execute(
            "SELECT DISTINCT snapshot_id FROM run_snapshots "
            "WHERE site = 'rd' ORDER BY snapshot_id"
        ).fetchall()
    ]
    conn.close()
    assert before == after == 1, (before, after)
    assert batches == [1], batches


def test_s8_regression(home, monkeypatch, capsys):
    """Pinned test 8: S8's first-run report tests stay green under S9."""
    # (a) the pinned S9 amendment of S8 test 4 (test_report_determinism) is
    # in place: it DELETES the site's run_snapshots rows BETWEEN the two
    # report runs, restoring first-run state for the byte-identity assertion
    s8 = (REPO_ROOT / "tests" / "cve_hunter" / "test_s8.py").read_text(encoding="utf-8")
    m = re.search(r"def test_report_determinism\(.*?(?=\ndef |\Z)", s8, re.S)
    assert m is not None, "test_report_determinism not found"
    assert "DELETE FROM run_snapshots" in m.group(0), \
        "S9 amendment (DELETE run_snapshots between the two runs) missing"

    # (b) S8's first-run report behavior: History slot + stdout line unchanged
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9990/", "s8reg")
    _seed(home, "s8reg", findings=(_finding("CVE-8"),))

    assert _run_report("s8reg") == 0
    # the pinned S8 stdout line, byte-exact
    assert capsys.readouterr().out == (
        f"REPORT s8reg: day={DAY} md=s8reg.md json=s8reg.json\n"
    )

    lines = _md_lines(home, "s8reg")
    i = lines.index("## History")
    assert lines[i + 1] == "- (first run — no history yet)"
    assert len(lines) == i + 2

    obj, _raw = _json_obj(home, "s8reg")
    assert obj["history"] == {"first_run": True}

    # the single pinned report audit row, unchanged
    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='report'"
        ).fetchall()
    finally:
        conn.close()
    assert rows == [("s8reg", "written", f"day={DAY} slug=s8reg")], rows
