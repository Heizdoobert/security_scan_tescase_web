"""S8 contract tests (contracts/s8.md): report writer + JSON export (F10/F11).

Offline by construction — zero network, zero LLM: every test seeds the local
SQLite DB + sites.json directly and drives the pinned ``report`` command
IN-PROCESS (``cve_hunter.cli.main``), because the pinned testability seam
requires monkeypatching ``cve_hunter.report.today`` (pinned day
``2026-11-28``) and ``cve_hunter.report.utc_now_iso`` (pinned
``2026-11-28T00:00:00Z``) in this process.

The 11 pinned tests:
  1 test_report_md_sections           7 test_report_no_fingerprints_exit1
  2 test_report_json_schema           8 test_report_unknown_site
  3 test_report_slug_and_paths        9 test_history_slot_pinned
  4 test_report_determinism         10 test_poc_error_token_and_order
  5 test_report_no_agent_slot       11 test_s7_nits
  6 test_report_zero_findings_allowed
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

DAY = "2026-11-28"
GENERATED = "2026-11-28T00:00:00Z"
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
SEED_TS = "2026-11-27T00:00:00Z"

# ------------------------------------------------------------------- seed data
FPS = (
    ("express", "4.18.2", "X-Powered-By: Express/4.18.2"),
    ("nginx", "1.25.3", "Server: nginx/1.25.3"),
)
#: findings rows: (cve_id, matched_tech, matched_version, ecosystem,
#: affected_pkg, range_min, range_max, severity, cvss, kev, confidence,
#: status, reason, references)
KEPT = ("CVE-2026-K1", "express", "4.18.2", "npm", "express", "4.16.0",
        "4.18.2", "MEDIUM", 5.3, 0, "version", "kept", "kept: test reason",
        "https://example.test/k1")
DROPPED = ("CVE-2026-K2", "express", "4.18.2", "", "", "", "", "LOW", 2.5, 0,
           "keyword", "dropped", "dropped: test reason", "")
CVES = (("CVE-2026-K1", "npm", "express", "4.16.0", "4.18.2",
         "express prototype pollution (summary)", "MEDIUM", 5.3, 0, ""),)
#: poc rows: (cve_id, probe_class, method, path, status, body)
POC = (("CVE-2026-K1", "express-poc", "GET", "/", 200, b"hello"),)
#: verify rows: (cve_id, procedure, verdict, status, body)
VERIFY = (("CVE-2026-K1", "express-prototype", "verified", 200, b"hello"),)
#: agent row: (verdict, confidence, rationale, next_probe, model, prompt_hash)
AGENT = ("exploitable", 0.85, "because", "none", "qwen3.8:27b-256k", "hash123")


# ------------------------------------------------------------------- helpers
def _sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _db(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(home / "data" / "hunter.db"))


def _add_site(home: Path, url: str, name: str, permission: str = "full") -> None:
    sites_path = home / "sites.json"
    sites = (json.loads(sites_path.read_text(encoding="utf-8"))
             if sites_path.exists() else [])
    sites.append({"url": url, "name": name, "permission": permission,
                  "notes": "", "added_at": SEED_TS})
    sites_path.write_text(json.dumps(sites, indent=2) + "\n", encoding="utf-8")


def _seed(home: Path, site: str, fps=(), cves=(), findings=(), pocs=(),
          verifies=(), agent=None) -> None:
    """Seed state-table rows directly (the S5/S6/S7 seeded-DB pattern)."""
    from cve_hunter import db

    conn = db.connect()
    try:
        for tech, version, evidence in fps:
            conn.execute(
                "INSERT INTO fingerprints (site, started, tech, version, evidence) "
                "VALUES (?, ?, ?, ?, ?)",
                (site, SEED_TS, tech, version, evidence),
            )
        for (cid, eco, pkg, rmin, rmax, summary, severity, cvss, kev, refs) in cves:
            conn.execute(
                'INSERT OR IGNORE INTO cves (id, ecosystem, affected_pkg, '
                'range_min, range_max, summary, severity, cvss_score, kev, '
                '"references", sources) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (cid, eco, pkg, rmin, rmax, summary, severity, cvss, kev, refs, "test"),
            )
        for row in findings:
            conn.execute(
                'INSERT INTO findings (site, cve_id, matched_tech, matched_version, '
                'ecosystem, affected_pkg, range_min, range_max, severity, cvss_score, '
                'kev, confidence, status, reason, "references", detected_at) '
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (site, *row, SEED_TS),
            )
        for (cid, probe, method, path, status, body) in pocs:
            conn.execute(
                "INSERT INTO poc_runs (site, cve_id, probe_class, method, path, "
                "status, response_headers, body_bytes, body_sha256, request_at, "
                "error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (site, cid, probe, method, path, status, "[]", len(body),
                 _sha(body), SEED_TS, None if status is not None else "timeout"),
            )
        for (cid, proc, verdict, status, body) in verifies:
            conn.execute(
                "INSERT INTO verify_runs (site, cve_id, procedure, method, path, "
                "status, verdict, body_bytes, body_sha256, request_at, error) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (site, cid, proc, "GET", "/?cve_hunter_verify=1", status,
                 verdict, len(body), _sha(body), SEED_TS, None),
            )
        if agent is not None:
            conn.execute(
                "INSERT INTO agent_runs (site, started_at, ended_at, verdict, "
                "confidence, rationale, next_probe, model, prompt_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (site, SEED_TS, SEED_TS, *agent),
            )
        conn.commit()
    finally:
        conn.close()


def _pin_time(monkeypatch) -> None:
    """Pinned seam: monkeypatch exactly the two time sources (contracts/s8.md)."""
    from cve_hunter import report

    monkeypatch.setattr(report, "today", lambda: DAY)
    monkeypatch.setattr(report, "utc_now_iso", lambda: GENERATED)


def _run_report(name: str) -> int:
    from cve_hunter import cli

    return cli.main(["report", name])


def _md_lines(home: Path, slug: str) -> list[str]:
    text = (home / "reports" / DAY / f"{slug}.md").read_text(encoding="utf-8")
    assert text.endswith("\n") and not text.endswith("\n\n"), "single trailing newline"
    return text[:-1].split("\n")


def _json_obj(home: Path, slug: str) -> tuple[dict, str]:
    raw = (home / "reports" / DAY / f"{slug}.json").read_text(encoding="utf-8")
    return json.loads(raw), raw


# ------------------------------------------------------------------ the tests

def test_report_md_sections(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9999/", "demo7r")
    _seed(home, "demo7r", fps=FPS, cves=CVES, findings=(KEPT, DROPPED),
          pocs=POC, verifies=VERIFY, agent=AGENT)

    rc = _run_report("demo7r")
    assert rc == 0
    assert capsys.readouterr().out == (
        f"REPORT demo7r: day={DAY} md=demo7r.md json=demo7r.json\n"
    )

    md_path = home / "reports" / DAY / "demo7r.md"
    assert md_path.is_file()
    md = md_path.read_text(encoding="utf-8")
    lines = _md_lines(home, "demo7r")

    # the 5 pinned headers in order, title first
    headers = [
        "# CVE Hunter report — demo7r (http://127.0.0.1:9999/)",
        "## Summary", "## Agent", "## Findings", "## History",
    ]
    assert lines[0] == headers[0]
    pos = [lines.index(h) for h in headers]
    assert pos == sorted(pos), f"headers out of order: {pos}"

    # pinned layout: EXACTLY one blank line before every section header and
    # every finding block; no other blank lines anywhere
    for h in headers[1:]:
        i = lines.index(h)
        assert lines[i - 1] == "" and lines[i - 2] != "", f"{h} spacing"
    for i, ln in enumerate(lines):
        if ln == "":
            assert lines[i - 1] != "", "double blank line"
            assert lines[i + 1].startswith(("## ", "### ")), (
                f"blank line not before a header (line {i})"
            )

    # Summary bullets — byte-exact (generated = the monkeypatched string)
    assert "- permission: full" in lines
    assert f"- generated: {GENERATED}" in lines
    assert "- fingerprints: 2 (express=4.18.2, nginx=1.25.3)" in lines
    assert "- findings: kept=1 dropped=1" in lines
    assert "- verification: verified=1 not_reproducible=0 inconclusive=0" in lines

    # Agent slot (latest agent_runs row)
    assert "- verdict: exploitable (confidence 0.85)" in lines
    assert "- next_probe: none" in lines
    assert "- rationale: because" in lines
    assert "- model: qwen3.8:27b-256k" in lines

    # kept version finding (first block — kept before dropped, S4 order)
    kept_i, dropped_i = lines.index("### CVE-2026-K1 — MEDIUM (kept)"), \
        lines.index("### CVE-2026-K2 — LOW (dropped)")
    assert kept_i < dropped_i
    assert "- summary: express prototype pollution (summary)" in lines
    assert "- affected: npm/express 4.16.0..4.18.2 (detected: express 4.18.2)" in lines
    assert "- severity: MEDIUM (cvss 5.30, kev 0)" in lines
    assert "- reason: kept: test reason" in lines
    assert "- references: https://example.test/k1" in lines
    assert "- poc: 1 capture(s)" in lines
    assert f"  - express-poc GET / 200 5B sha256={_sha(b'hello')[:12]}" in lines
    assert "- verification: verified" in lines
    # pinned what-to-do — KEPT + verified
    assert "- what-to-do: Patch/upgrade express and re-run the scan to " \
           "confirm the signature is gone." in lines

    # dropped keyword finding — pinned keyword affected line
    assert "- affected: express (keyword)" in lines
    assert "- severity: LOW (cvss 2.50, kev 0)" in lines
    assert "- reason: dropped: test reason" in lines
    assert "- references: none" in lines
    assert "- poc: none" in lines
    assert "- verification: not run" in lines
    # pinned what-to-do — DROPPED
    assert "- what-to-do: No action; dropped by triage (dropped: test reason)." in lines

    # ERROR-free poc bullets (both findings carry no transport failures)
    assert " ERROR " not in md

    # audit: exactly ONE row, pinned result/detail
    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='report'"
        ).fetchall()
        assert rows == [("demo7r", "written", f"day={DAY} slug=demo7r")], rows
    finally:
        conn.close()


def test_report_json_schema(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9999/", "demo7r")
    _seed(home, "demo7r", fps=FPS, cves=CVES, findings=(KEPT, DROPPED),
          pocs=POC, verifies=VERIFY, agent=AGENT)

    assert _run_report("demo7r") == 0
    obj, raw = _json_obj(home, "demo7r")

    # top-level key set EXACTLY the 10 pinned keys
    assert set(obj) == {
        "site", "url", "permission", "day", "generated", "agent",
        "fingerprints", "findings", "counts", "history",
    }
    assert obj["site"] == "demo7r"
    assert obj["url"] == "http://127.0.0.1:9999/"
    assert obj["permission"] == "full"
    assert obj["day"] == DAY
    assert obj["generated"] == GENERATED
    assert obj["agent"] == {
        "verdict": "exploitable", "confidence": 0.85, "next_probe": "none",
        "rationale": "because", "model": "qwen3.8:27b-256k",
    }
    assert obj["fingerprints"] == [
        {"tech": "express", "version": "4.18.2",
         "marker": "X-Powered-By: Express/4.18.2"},
        {"tech": "nginx", "version": "1.25.3", "marker": "Server: nginx/1.25.3"},
    ]

    # findings: kept first in S4 order, then dropped; 15 pinned keys each
    assert len(obj["findings"]) == 2
    P15 = {
        "cve_id", "severity", "cvss", "kev", "status", "reason",
        "ecosystem", "affected_pkg", "range_min", "range_max",
        "matched_tech", "matched_version", "references", "poc", "verification",
    }
    for e in obj["findings"]:
        assert set(e) == P15, set(e)
    assert [e["cve_id"] for e in obj["findings"]] == ["CVE-2026-K1", "CVE-2026-K2"]
    k, d = obj["findings"]
    assert k["status"] == "kept" and d["status"] == "dropped"
    assert k["severity"] == "MEDIUM" and d["severity"] == "LOW"
    assert k["cvss"] == 5.3 and d["cvss"] == 2.5
    assert (k["ecosystem"], k["affected_pkg"]) == ("npm", "express")
    assert (d["ecosystem"], d["affected_pkg"]) == ("", "")
    assert (k["range_min"], k["range_max"]) == ("4.16.0", "4.18.2")
    assert (d["range_min"], d["range_max"]) == ("", "")
    assert k["matched_version"] == "4.18.2"
    assert k["references"] == "https://example.test/k1" and d["references"] == ""
    assert k["poc"] == [{
        "probe_class": "express-poc", "method": "GET", "path": "/",
        "status": 200, "body_bytes": 5, "body_sha256": _sha(b"hello"),
    }]
    assert d["poc"] == []
    assert k["verification"] == {
        "procedure": "express-prototype", "status": 200,
        "verdict": "verified", "body_bytes": 5,
    }
    assert d["verification"] is None

    # counts per the pinned definitions
    assert obj["counts"] == {
        "kept": 1, "dropped": 1,
        "verified": 1, "not_reproducible": 0, "inconclusive": 0,
    }
    assert obj["history"] == {"first_run": True}

    # serialization byte-equal to the pinned canonical form
    assert raw == json.dumps(obj, indent=2, sort_keys=True) + "\n"


def test_report_slug_and_paths(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9998/", "My Site!!")
    _seed(home, "My Site!!", fps=(FPS[0],))

    rc = _run_report("My Site!!")
    assert rc == 0
    assert capsys.readouterr().out == (
        f"REPORT My Site!!: day={DAY} md=my-site.md json=my-site.json\n"
    )
    assert (home / "reports" / DAY / "my-site.md").is_file()
    assert (home / "reports" / DAY / "my-site.json").is_file()
    assert not (home / "reports" / DAY / "My Site!!.md").exists()


def test_report_determinism(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9999/", "demo7r")
    _seed(home, "demo7r", fps=FPS, cves=CVES, findings=(KEPT, DROPPED),
          pocs=POC, verifies=VERIFY, agent=AGENT)

    assert _run_report("demo7r") == 0
    capsys.readouterr()
    md1 = (home / "reports" / DAY / "demo7r.md").read_bytes()
    js1 = (home / "reports" / DAY / "demo7r.json").read_bytes()

    # S9 amendment (pinned by contracts/s9.md): under S9 every successful
    # report inserts a snapshot batch, so the 2nd report run would otherwise
    # diff against batch 1 and render the 3-line History slot, breaking the
    # byte-identity assertion. DELETE the site's run_snapshots rows BETWEEN
    # the two runs (restoring first-run state) so both runs render the
    # pinned first-run slot.
    conn = _db(home)
    conn.execute("DELETE FROM run_snapshots WHERE site = 'demo7r'")
    conn.commit()
    conn.close()

    # second run, identical seed, same pinned time sources
    assert _run_report("demo7r") == 0
    capsys.readouterr()
    assert (home / "reports" / DAY / "demo7r.md").read_bytes() == md1
    assert (home / "reports" / DAY / "demo7r.json").read_bytes() == js1


def test_report_no_agent_slot(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9997/", "noag")
    _seed(home, "noag", fps=FPS, findings=(KEPT,))

    assert _run_report("noag") == 0
    lines = _md_lines(home, "noag")
    i = lines.index("## Agent")
    assert lines[i + 1] == "- (no agent run)"
    assert lines[i + 2] == ""  # exactly one blank line before ## Findings

    obj, _raw = _json_obj(home, "noag")
    assert obj["agent"] is None


def test_report_zero_findings_allowed(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9996/", "zero7")
    _seed(home, "zero7", fps=FPS)  # fingerprints but ZERO findings

    rc = _run_report("zero7")
    assert rc == 0, "zero findings is a reachable, ALLOWED case (exit 0)"

    lines = _md_lines(home, "zero7")
    i = lines.index("## Findings")
    assert lines[i + 1] == "- (no findings)"
    assert lines[i + 2] == ""  # exactly one blank line before ## History

    obj, _raw = _json_obj(home, "zero7")
    assert obj["findings"] == []
    assert obj["counts"]["kept"] == 0 and obj["counts"]["dropped"] == 0
    assert (home / "reports" / DAY / "zero7.md").is_file()
    assert (home / "reports" / DAY / "zero7.json").is_file()


def test_report_no_fingerprints_exit1(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9995/", "nfp")
    # site exists but has NO fingerprints rows

    rc = _run_report("nfp")
    assert rc == 1
    out = capsys.readouterr().out
    assert "NO FINGERPRINTS for nfp" in out, out

    assert not (home / "reports" / DAY / "nfp.md").exists()
    assert not (home / "reports" / DAY / "nfp.json").exists()

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='report'"
        ).fetchall()
        assert rows == [("nfp", "no_fingerprints", "fingerprints=0")], rows
    finally:
        conn.close()


def test_report_unknown_site(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    # no site added at all

    rc = _run_report("nosuchsite")
    assert rc == 1
    out = capsys.readouterr().out
    assert "UNKNOWN SITE: nosuchsite" in out, out

    conn = _db(home)
    try:
        rows = conn.execute(
            "SELECT target, result, detail FROM audit_log WHERE action='report'"
        ).fetchall()
        assert rows == [("nosuchsite", "unknown_site", "input=nosuchsite")], rows
    finally:
        conn.close()


def test_history_slot_pinned(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9994/", "hist")
    _seed(home, "hist", fps=FPS, findings=(KEPT,))

    assert _run_report("hist") == 0
    lines = _md_lines(home, "hist")
    i = lines.index("## History")
    # the S8 History section is EXACTLY the single pinned line (last line)
    assert lines[i + 1] == "- (first run — no history yet)"
    assert len(lines) == i + 2  # nothing after the pinned line
    assert lines[-1] == "- (first run — no history yet)"

    obj, _raw = _json_obj(home, "hist")
    assert obj["history"] == {"first_run": True}


def test_poc_error_token_and_order(home, monkeypatch, capsys):
    _pin_time(monkeypatch)
    _add_site(home, "http://127.0.0.1:9993/", "pocerr")
    _seed(home, "pocerr", fps=FPS, findings=(KEPT,))
    # 2 poc rows for the one finding: a 200 capture, then (higher rowid) a
    # transport failure with status NULL -> the ERROR token
    conn = _db(home)
    try:
        conn.execute(
            "INSERT INTO poc_runs (site, cve_id, probe_class, method, path, "
            "status, response_headers, body_bytes, body_sha256, request_at, "
            "error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("pocerr", "CVE-2026-K1", "express-poc", "GET", "/", 200, "[]",
             10, _sha(b"0123456789"), SEED_TS, None),
        )
        conn.execute(
            "INSERT INTO poc_runs (site, cve_id, probe_class, method, path, "
            "status, response_headers, body_bytes, body_sha256, request_at, "
            "error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("pocerr", "CVE-2026-K1", "express-poc", "GET", "/robots.txt",
             None, "[]", 0, EMPTY_SHA, SEED_TS, "timeout"),
        )
        conn.commit()
    finally:
        conn.close()

    assert _run_report("pocerr") == 0
    lines = _md_lines(home, "pocerr")
    i = lines.index("- poc: 2 capture(s)")
    assert lines[i + 1] == (
        f"  - express-poc GET / 200 10B sha256={_sha(b'0123456789')[:12]}"
    )
    assert lines[i + 2] == (
        f"  - express-poc GET /robots.txt ERROR 0B sha256={EMPTY_SHA[:12]}"
    )

    obj, _raw = _json_obj(home, "pocerr")
    poc = obj["findings"][0]["poc"]
    assert poc[0]["status"] == 200
    assert poc[1]["status"] is None
    assert poc[1]["body_bytes"] == 0 and poc[1]["body_sha256"] == EMPTY_SHA


def test_s7_nits():
    # (a) verify.py procedure_for docstates the contract-pinned routing rule
    src = (REPO_ROOT / "cve_hunter" / "verify.py").read_text(encoding="utf-8")
    m = re.search(r"def procedure_for\(.*?\"\"\"(.*?)\"\"\"", src, re.S)
    assert m is not None, "procedure_for docstring not found"
    doc = m.group(1)
    assert "matched_tech" in doc and "express-prototype" in doc, doc
    assert "'express'" in doc, "pinned rule must name matched_tech='express'"

    # (b) ATTEMPTS_PER_FINDING constant REMOVED (S7 QA nit); the <=12/run cap
    # remains enforced
    assert "ATTEMPTS_PER_FINDING" not in src
    assert "VERIFY_CAP = 12" in src
    assert "attempts >= VERIFY_CAP" in src
