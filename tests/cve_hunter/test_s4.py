"""S4 contract tests (contracts/s4.md): CVE matching + triage (F5, F6).

Offline by construction: cves rows + fingerprints are seeded via direct SQL
into an isolated CVE_HUNTER_HOME (conftest ``home`` fixture); the real CLI is
driven as a subprocess (``match`` command) and the pure functions are
imported directly. No network.

The 9 pinned tests:
  1 test_version_in_range         6 test_match_command_no_fingerprints
  2 test_matching_version_rule    7 test_upsert_stability
  3 test_matching_keyword_rule    8 test_s1_migration
  4 test_suppression              9 test_s3_nits
  5 test_triage_order_and_floor
"""
from __future__ import annotations

import ast
import json
import sqlite3
from pathlib import Path

from cve_hunter.match import version_in_range

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# S1-era findings DDL (pre-S4, no matched_tech) — verbatim from S1 db.py.
_S1_FINDINGS_DDL = """
CREATE TABLE IF NOT EXISTS findings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    site_url   TEXT NOT NULL,
    cve_id     TEXT NOT NULL DEFAULT '',
    severity   TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'candidate',
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '{}'
);
"""

# cves/fingerprints DDLs (same pinned schemas db.py creates; the migration
# test needs them BEFORE any CLI connect, so they are inlined here).
_CVES_DDL = """
CREATE TABLE IF NOT EXISTS cves (
    id           TEXT NOT NULL,
    ecosystem    TEXT NOT NULL DEFAULT '',
    affected_pkg TEXT NOT NULL DEFAULT '',
    range_min    TEXT NOT NULL DEFAULT '',
    range_max    TEXT NOT NULL DEFAULT '',
    summary      TEXT NOT NULL DEFAULT '',
    severity     TEXT NOT NULL DEFAULT '',
    cvss_score   REAL,
    published    TEXT NOT NULL DEFAULT '',
    kev          INTEGER NOT NULL DEFAULT 0,
    "references" TEXT NOT NULL DEFAULT '',
    sources      TEXT NOT NULL DEFAULT '',
    UNIQUE(id, ecosystem, affected_pkg, range_min, range_max)
);
"""

_FINGERPRINTS_DDL = """
CREATE TABLE IF NOT EXISTS fingerprints (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    site     TEXT NOT NULL,
    started  TEXT NOT NULL,
    tech     TEXT NOT NULL,
    version  TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    UNIQUE(site, tech)
);
"""


# ------------------------------------------------------------------- helpers
def _db(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(home / "data" / "hunter.db"))


def _add_site(cli, name: str) -> None:
    r = cli("sites", "add", f"http://{name}.test/", "--name", name, "--permission", "safe")
    assert r.returncode == 0, (r.stdout, r.stderr)


def _seed(cli, home: Path, site: str, fingerprints: list[tuple], cves: list[tuple]) -> None:
    """Seed fingerprints + cves rows via direct SQL (pinned test setup).

    ``fingerprints``: (tech, version); ``cves``: (id, ecosystem, affected_pkg,
    range_min, range_max, summary, severity, cvss_score, kev).
    """
    _add_site(cli, site)
    conn = _db(home)
    try:
        conn.executemany(
            "INSERT INTO fingerprints (site, started, tech, version, evidence) "
            "VALUES (?, '2026-01-01T00:00:00Z', ?, ?, 'test')",
            [(site, tech, ver) for tech, ver in fingerprints],
        )
        conn.executemany(
            "INSERT INTO cves (id, ecosystem, affected_pkg, range_min, range_max, "
            "summary, severity, cvss_score, kev, sources) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'test')",
            cves,
        )
        conn.commit()
    finally:
        conn.close()


def _findings(conn, site: str) -> list[tuple]:
    """(cve_id, matched_tech, matched_version, ecosystem, affected_pkg,
    range_min, range_max, severity, cvss_score, kev, confidence, status, reason)"""
    return conn.execute(
        "SELECT cve_id, matched_tech, matched_version, ecosystem, affected_pkg, "
        "range_min, range_max, severity, cvss_score, kev, confidence, status, reason "
        "FROM findings WHERE site = ? ORDER BY cve_id, matched_tech",
        (site,),
    ).fetchall()


def _finding_lines(stdout: str) -> list[str]:
    return [line for line in stdout.splitlines() if line.startswith("FINDING ")]


# ------------------------------------------------------------------ the tests
def test_version_in_range():
    # bounds inclusive
    assert version_in_range("1.0", "1.0", "2.0") is True
    assert version_in_range("2.0", "1.0", "2.0") is True
    assert version_in_range("0.9", "1.0", "2.0") is False
    assert version_in_range("2.1", "1.0", "2.0") is False
    # empty bounds = no bound
    assert version_in_range("1.0", "", "") is True
    assert version_in_range("1.0", "1.0", "") is True
    assert version_in_range("1.0", "", "1.0") is True
    # alpha segments: string order where not both numeric
    assert version_in_range("1.0a", "1.0", "1.0b") is True
    assert version_in_range("1.0a", "1.0b", "1.0c") is False
    # garbage version -> False, never an exception
    assert version_in_range("not a version", "1.0", "2.0") is False
    assert version_in_range("", "1.0", "2.0") is False
    assert version_in_range("1..2", "1.0", "2.0") is False
    assert version_in_range(" 1.2", "1.0", "2.0") is False
    # numeric ordering across segment lengths (1.2.3 < 1.10.0)
    assert version_in_range("1.2.3", "1.10.0", "1.10.0") is False
    assert version_in_range("1.10.0", "1.2.3", "1.2.3") is False
    assert version_in_range("1.10.0", "1.2.3", "1.20.0") is True
    # padding: 1.2 == 1.2.0 in BOTH directions
    assert version_in_range("1.2.0", "1.0", "1.2") is True
    assert version_in_range("1.2", "1.0", "1.2.0") is True
    # bounds that are not a plain dot-separated version -> no bound
    assert version_in_range("9.9.9", "*", "") is True
    assert version_in_range("4.20", "", "<4.18") is True
    assert version_in_range("0.1", ">= 2", "") is True


def test_matching_version_rule(home, cli):
    _seed(cli, home, "vr",
          fingerprints=[("express", "4.16.0"), ("requests", "2.25.1")],
          cves=[
              # in range for express 4.16.0 -> version finding
              ("CVE-2026-V1", "npm", "express", "4.0.0", "5.0.0",
               "express open redirect", "MEDIUM", 6.1, 0),
              # out of range -> no finding
              ("CVE-2026-V2", "npm", "express", "5.0.0", "6.0.0",
               "express session fixation", "MEDIUM", 5.0, 0),
              # uppercase ecosystem: the case-insensitive match must still hit it
              ("CVE-2026-V3", "PyPI", "requests", "2.0.0", "3.0.0",
               "requests cert bypass", "HIGH", 7.5, 0),
          ])
    r = cli("match", "vr")
    assert r.returncode == 0, (r.stdout, r.stderr)
    conn = _db(home)
    try:
        rows = {(row[0], row[1]): row for row in _findings(conn, "vr")}
    finally:
        conn.close()
    assert set(rows) == {("CVE-2026-V1", "express"), ("CVE-2026-V3", "requests")}, rows
    assert all(row[10] == "version" for row in rows.values()), rows
    assert all(row[11] in ("kept", "dropped") for row in rows.values()), rows


def test_matching_keyword_rule(home, cli):
    _seed(cli, home, "kw",
          fingerprints=[("wordpress", "")],
          cves=[
              # package-less KEV row whose summary contains the tech name
              ("CVE-2026-K1", "", "", "", "",
               "WordPress REST API privilege escalation", "CRITICAL", 9.8, 1),
              # KEV row it does not -> no finding
              ("CVE-2026-K2", "", "", "", "",
               "Some other CMS remote issue", "HIGH", 7.0, 1),
              # kev=0: keyword rule requires kev=1 even when the summary hits
              ("CVE-2026-K3", "", "", "", "",
               "wordpress plugin info leak", "LOW", 3.0, 0),
          ])
    r = cli("match", "kw")
    assert r.returncode == 0, (r.stdout, r.stderr)
    conn = _db(home)
    try:
        rows = _findings(conn, "kw")
    finally:
        conn.close()
    assert len(rows) == 1, rows
    assert rows[0][0] == "CVE-2026-K1"
    assert rows[0][1] == "wordpress"
    assert rows[0][10] == "keyword"


def test_suppression(home, cli):
    _seed(cli, home, "sup",
          fingerprints=[("express", "4.16.0")],
          cves=[
              # same CVE id, two rows: one version-matching (packaged) row and
              # one package-less KEV summary hit
              ("CVE-2026-S1", "npm", "express", "4.16.0", "4.18.2",
               "express open redirect", "MEDIUM", 6.1, 1),
              ("CVE-2026-S1", "", "", "", "",
               "express open redirect via Location header", "MEDIUM", 6.1, 1),
          ])
    r = cli("match", "sup")
    assert r.returncode == 0, (r.stdout, r.stderr)
    conn = _db(home)
    try:
        rows = _findings(conn, "sup")
        both = conn.execute(
            "SELECT COUNT(*) FROM findings "
            "WHERE site='sup' AND cve_id='CVE-2026-S1' AND matched_tech='express'"
        ).fetchone()[0]
        keywords = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE site='sup' AND confidence='keyword'"
        ).fetchone()[0]
    finally:
        conn.close()
    # exactly ONE findings row, the version one; ZERO keyword rows
    assert both == 1, rows
    assert keywords == 0, rows
    assert len(rows) == 1, rows
    assert rows[0][10] == "version", rows
    assert rows[0][11] in ("kept", "dropped"), rows


def test_triage_order_and_floor(home, cli):
    # mixed sev/kev/cvss incl. a NULL cvss and lowercase severities
    _seed(cli, home, "tri",
          fingerprints=[("express", "4.16.0"), ("lodash", "4.17.20"),
                        ("react", "18.2.0"), ("vue", "3.4.0"), ("angular", "17.0.0")],
          cves=[
              # LOW kev=0 -> dropped (floor); lowercase severity; NULL cvss
              ("CVE-2026-T1", "npm", "express", "4.0.0", "5.0.0", "", "low", None, 0),
              # CRITICAL, NULL cvss -> kept, ranks first
              ("CVE-2026-T2", "npm", "lodash", "4.17.0", "4.17.21", "", "CRITICAL", None, 0),
              # HIGH kev=0 cvss 7.5 -> kept
              ("CVE-2026-T3", "npm", "react", "17.0.0", "18.3.0", "", "HIGH", 7.5, 0),
              # high kev=1 cvss 7.0 -> kept; kev ranks above cvss (beats T3)
              ("CVE-2026-T4", "npm", "vue", "3.0.0", "4.0.0", "", "high", 7.0, 1),
              # keyword, LOW kev=1 -> kept with the keyword template
              ("CVE-2026-T5", "", "", "", "", "lodash prototype pollution", "low", 0.0, 1),
          ])
    r = cli("match", "tri")
    assert r.returncode == 0, (r.stdout, r.stderr)
    lines = _finding_lines(r.stdout)
    ids = [line.split()[2] for line in lines]
    # pinned total order: sev desc, kev desc, confidence desc, cvss desc,
    # then (cve_id, matched_tech, matched_version)
    assert ids == ["CVE-2026-T2", "CVE-2026-T4", "CVE-2026-T3",
                   "CVE-2026-T5", "CVE-2026-T1"], r.stdout
    # kept findings first (in rank order), then dropped (same rank order)
    assert lines[0].startswith("FINDING kept "), r.stdout
    assert lines[1].startswith("FINDING kept "), r.stdout
    assert lines[2].startswith("FINDING kept "), r.stdout
    assert lines[3].startswith("FINDING kept "), r.stdout
    assert lines[4].startswith("FINDING dropped "), r.stdout
    by_cve = {line.split()[2]: line for line in lines}
    # pinned reason templates (exact)
    assert by_cve["CVE-2026-T5"].endswith(
        "kept: keyword match for lodash (KEV summary hit); sev=LOW, kev=1"
    ), by_cve["CVE-2026-T5"]
    assert by_cve["CVE-2026-T1"].endswith(
        "dropped: below triage floor (sev < MEDIUM, kev=0)"
    ), by_cve["CVE-2026-T1"]
    assert by_cve["CVE-2026-T2"].endswith(
        "kept: version match for lodash 4.17.20 in 4.17.0..4.17.21; sev=CRITICAL, kev=0"
    ), by_cve["CVE-2026-T2"]
    assert r.stdout.rstrip().endswith("MATCH tri: candidates=5 kept=4 dropped=1"), r.stdout
    # NULL cvss + lowercase severity stored as-is; floor applied per row
    conn = _db(home)
    try:
        row = conn.execute(
            "SELECT cvss_score, severity, status FROM findings WHERE cve_id='CVE-2026-T2'"
        ).fetchone()
        assert row[0] is None and row[1] == "CRITICAL" and row[2] == "kept", row
        low0 = conn.execute(
            "SELECT status, reason FROM findings WHERE cve_id='CVE-2026-T1'"
        ).fetchone()
        assert low0[0] == "dropped", low0
    finally:
        conn.close()


def test_match_command_no_fingerprints(home, cli):
    _add_site(cli, "nf")
    r = cli("match", "nf")
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert "NO FINGERPRINTS for nf" in r.stdout, (r.stdout, r.stderr)
    assert "Traceback" not in r.stderr


def test_upsert_stability(home, cli):
    _seed(cli, home, "ups",
          fingerprints=[("express", "4.16.0")],
          cves=[
              ("CVE-2026-U1", "npm", "express", "4.0.0", "5.0.0",
               "express open redirect", "MEDIUM", 6.1, 0),
          ])
    r1 = cli("match", "ups")
    assert r1.returncode == 0, (r1.stdout, r1.stderr)
    conn = _db(home)
    try:
        first = conn.execute("SELECT COUNT(*) FROM findings WHERE site='ups'").fetchone()[0]
    finally:
        conn.close()
    assert first == 1, first

    r2 = cli("match", "ups")
    assert r2.returncode == 0, (r2.stdout, r2.stderr)
    conn = _db(home)
    try:
        second = conn.execute("SELECT COUNT(*) FROM findings WHERE site='ups'").fetchone()[0]
        dupes = conn.execute(
            "SELECT COUNT(*) FROM (SELECT site, cve_id, matched_tech FROM findings "
            "GROUP BY site, cve_id, matched_tech HAVING COUNT(*) > 1)"
        ).fetchone()[0]
    finally:
        conn.close()
    assert second == first, (first, second)
    assert dupes == 0


def test_s1_migration(home, cli):
    # S1-era DB: findings exists WITHOUT matched_tech (schema-only, no user
    # data). cves + fingerprints are created raw so the migration happens
    # inside the match CLI run.
    (home / "data").mkdir(parents=True, exist_ok=True)
    conn = _db(home)
    try:
        conn.executescript(_S1_FINDINGS_DDL)
        conn.execute(
            "INSERT INTO findings (site_url, cve_id, status, first_seen, last_seen) "
            "VALUES ('https://old.test/', 'CVE-0000-1', 'candidate', "
            "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        conn.executescript(_CVES_DDL + _FINGERPRINTS_DDL)
        conn.execute(
            "INSERT INTO cves (id, ecosystem, affected_pkg, range_min, range_max, "
            "summary, severity, kev, sources) "
            "VALUES ('CVE-2026-M1', 'npm', 'express', '4.0.0', '5.0.0', "
            "'express open redirect', 'MEDIUM', 0, 'test')"
        )
        conn.execute(
            "INSERT INTO fingerprints (site, started, tech, version, evidence) "
            "VALUES ('mig', '2026-01-01T00:00:00Z', 'express', '4.16.0', 'test')"
        )
        conn.commit()
    finally:
        conn.close()
    (home / "sites.json").write_text(
        json.dumps([
            {"url": "http://mig.test/", "name": "mig", "permission": "safe",
             "notes": "", "added_at": "2026-01-01T00:00:00Z"}
        ]) + "\n",
        encoding="utf-8",
    )

    r = cli("match", "mig")
    assert r.returncode == 0, (r.stdout, r.stderr)
    conn = _db(home)
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
        total = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        rows = _findings(conn, "mig")
    finally:
        conn.close()
    # the S1-era table was dropped and recreated with the pinned S4 schema
    assert "matched_tech" in cols, cols
    assert "site_url" not in cols, cols
    # the old S1-era row is gone; only the new finding remains
    assert total == 1, (total, rows)
    assert rows[0][0] == "CVE-2026-M1", rows
    assert rows[0][1] == "express", rows
    assert rows[0][10] == "version", rows
    assert rows[0][11] in ("kept", "dropped"), rows
    assert rows[0][12], "pinned reason missing"


def test_s3_nits():
    # (a) recon.py: the dead `except AttributeError` re-call branch is gone
    recon_src = (REPO_ROOT / "cve_hunter" / "recon.py").read_text("utf-8")
    assert "except AttributeError" not in recon_src, (
        "dead except AttributeError branch still in recon.py"
    )
    # (b) demo_target.py docstring states the Pinned behavior for unlisted
    # --fault-pattern positions
    src = (REPO_ROOT / "tests" / "cve_hunter" / "demo_target.py").read_text("utf-8")
    doc = ast.get_docstring(ast.parse(src), clean=True) or ""
    for token in (
        "200 for EXISTING_PATHS",
        "/robots.txt",
        "/sitemap.xml",
        "/.well-known/security.txt",
        "404 for all other paths",
    ):
        assert token in doc, f"demo_target docstring missing pinned phrase: {token!r}"
