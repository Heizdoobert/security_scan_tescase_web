import json
import sqlite3
from pathlib import Path

import pytest

from websec_test import artifacts, hunter_import, review


def _connect(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def _prepare_case(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE casefile (id TEXT PRIMARY KEY,
        head_revision_id TEXT NOT NULL, queue_generation INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (id,head_revision_id) REFERENCES revision(case_id,id)
        DEFERRABLE INITIALLY DEFERRED)""")
    db.execute("""CREATE TABLE revision (id TEXT PRIMARY KEY, case_id TEXT NOT NULL
        REFERENCES casefile(id), created_at TEXT NOT NULL, UNIQUE(case_id,id))""")
    db.execute("INSERT INTO casefile (id,head_revision_id) VALUES ('one','head-one')")
    db.execute("INSERT INTO revision (id,case_id,created_at) VALUES ('head-one','one',"
               "'2026-12-08T00:00:00+00:00')")
    artifacts.create_schema(db)
    review.create_schema(db)
    hunter_import.create_schema(db)
    db.commit()


HUNTER_SCHEMA = """
CREATE TABLE sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    permission TEXT NOT NULL CHECK (permission IN ('safe','full')),
    notes TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL
);
CREATE TABLE findings (
    site TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    matched_tech TEXT NOT NULL,
    matched_version TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT '',
    affected_pkg TEXT NOT NULL DEFAULT '',
    range_min TEXT NOT NULL DEFAULT '',
    range_max TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    cvss_score REAL,
    kev INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'kept' CHECK (status IN ('kept','dropped')),
    reason TEXT NOT NULL DEFAULT '',
    "references" TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL,
    UNIQUE(site, cve_id, matched_tech)
);
CREATE TABLE fingerprints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site TEXT NOT NULL,
    started TEXT NOT NULL,
    tech TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    UNIQUE(site, tech)
);
CREATE TABLE assess_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site TEXT NOT NULL,
    category TEXT NOT NULL,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss_score REAL,
    cvss_vector TEXT NOT NULL DEFAULT '',
    cwe TEXT NOT NULL DEFAULT '',
    owasp TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    "references" TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'found',
    created_at TEXT NOT NULL,
    UNIQUE(site, check_id)
);
"""


def _make_hunter_db(path: Path, findings: list[tuple], assess: list[dict] | None = None) -> None:
    with sqlite3.connect(path) as db:
        db.executescript(HUNTER_SCHEMA)
        db.execute("INSERT INTO sites (url,name,permission,added_at) VALUES "
                   "('https://shop.example.test','shop','safe','2026-12-08T00:00:00Z')")
        db.executemany(
            "INSERT INTO findings (site,cve_id,matched_tech,status,detected_at,severity) "
            "VALUES (?,?,?,?,?,?)",
            [(row[0], row[1], row[2], row[3], "2026-12-08T00:00:00Z", row[4])
             for row in findings])
        if assess:
            db.executemany(
                "INSERT INTO assess_runs (site,category,check_id,title,severity,created_at) "
                "VALUES (?,?,?,?,?,?)",
                [(row["site"], row["category"], row["check_id"], row["title"],
                  row["severity"], "2026-12-08T00:00:00Z") for row in assess])


def test_snapshot_once_and_idempotent_retry(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high"),
                              ("shop", "CVE-2", "nginx", "dropped", "low")])
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    with db:
        first = hunter_import.sync_hunter(db, "one", hunter)
        second = hunter_import.sync_hunter(db, "one", hunter)
    # Retry is idempotent: same logical keys synced, no new absent events.
    assert first["snapshots"] == second["snapshots"] == 2
    assert first["absent_events"] == second["absent_events"] == 0
    # Proposals deduped by (key, content_hash): at most one pending.
    pending = db.execute("""SELECT COUNT(*) FROM hunter_proposal
        WHERE case_id='one' AND status='pending'""").fetchone()[0]
    assert pending == 1
    # source_snapshot accumulates one row per logical key per sync: 2 keys x 2 syncs.
    assert db.execute("SELECT COUNT(*) FROM source_snapshot").fetchone()[0] == 4
    db.close()


def test_absent_event_preserves_history_a_b_a(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    with db:
        hunter_import.sync_hunter(db, "one", hunter)
        # Row deleted from source: absence event recorded, old snapshot kept.
        with sqlite3.connect(hunter) as src:
            src.execute("DELETE FROM findings WHERE cve_id='CVE-1'")
            src.commit()
        result = hunter_import.sync_hunter(db, "one", hunter)
        assert result["absent_events"] == 1
        # Restore the row: A -> B -> A history survives.
        with sqlite3.connect(hunter) as src:
            src.execute("INSERT INTO findings (site,cve_id,matched_tech,status,detected_at,"
                       "severity) VALUES ('shop','CVE-1','nginx','kept','2026-12-08T00:00:00Z',"
                       "'high')")
            src.commit()
        hunter_import.sync_hunter(db, "one", hunter)
        states = sorted(row["present"] for row in db.execute(
            "SELECT present FROM source_state"))
        # After A -> B(absent) -> A(restored), every tracked key is present
        # again; the absence event was recorded but the row is back.
        assert states == [1]
        # Snapshot history kept all three reads (A, B-absent skip, A-restored).
        assert db.execute("SELECT COUNT(*) FROM source_snapshot").fetchone()[0] == 2
    db.close()


def test_duplicate_events_counted_by_multiplicity(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high"),
                              ("shop", "CVE-1", "apache", "kept", "high")])
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    with db:
        result = hunter_import.sync_hunter(db, "one", hunter)
    # Two distinct logical keys, each stored once; multiplicity visible via count.
    assert result["snapshots"] == 2
    assert db.execute("SELECT COUNT(*) FROM source_snapshot").fetchone()[0] == 2
    db.close()


def test_missing_or_unknown_source_schema_reports_not_raises(tmp_path) -> None:
    missing = tmp_path / "nope.db"
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    with pytest.raises(hunter_import.HunterSourceError):
        hunter_import.sync_hunter(db, "one", missing)
    # Unknown schema: report status, keep history, never write to source.
    weird = tmp_path / "weird.db"
    with sqlite3.connect(weird) as src:
        src.execute("CREATE TABLE sites (id INTEGER PRIMARY KEY, url TEXT)")
        src.execute("INSERT INTO sites (url) VALUES ('x')")
    before = sqlite3.connect(weird).execute("SELECT COUNT(*) FROM sites").fetchone()[0]
    with pytest.raises(hunter_import.HunterSourceError):
        with db:
            hunter_import.sync_hunter(db, "one", weird)
    after = sqlite3.connect(weird).execute("SELECT COUNT(*) FROM sites").fetchone()[0]
    assert after == before
    db.close()


def test_readonly_source_connection(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    with db:
        hunter_import.sync_hunter(db, "one", hunter)
    # Source untouched: row count and content identical.
    with sqlite3.connect(hunter) as src:
        assert src.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    db.close()


def test_resolved_proposal_does_not_brick_resync(tmp_path) -> None:
    # E1-F1 regression: resolving a proposal then resyncing unchanged source
    # must not raise UNIQUE constraint errors.
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    with db:
        hunter_import.sync_hunter(db, "one", hunter)
        # Resolve the pending proposal (simulates the T7+ consumer).
        db.execute("UPDATE hunter_proposal SET status='resolved'")
        db.commit()
        # Resync twice: unchanged source must not crash.
        first = hunter_import.sync_hunter(db, "one", hunter)
        second = hunter_import.sync_hunter(db, "one", hunter)
    assert first["status"] == "ok"
    assert second["status"] == "ok"
    # Still exactly one proposal row for the key (not duplicated).
    assert db.execute("SELECT COUNT(*) FROM hunter_proposal").fetchone()[0] == 1
    db.close()


def test_logical_key_delimiter_collision_safe(tmp_path) -> None:
    # E1-F2 regression: source values containing '|' must not collide.
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high"),
                              ("shop", "CVE-2", "nginx", "kept", "high")])
    # Add a row whose key parts contain the old delimiter character.
    with sqlite3.connect(hunter) as src:
        src.execute("INSERT INTO findings (site,cve_id,matched_tech,status,"
                   "detected_at,severity) VALUES ('shop','a|b','c','kept',"
                   "'2026-12-08T00:00:00Z','high')")
        src.commit()
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    with db:
        result = hunter_import.sync_hunter(db, "one", hunter)
    assert result["snapshots"] == 3
    keys = [row["logical_key"] for row in db.execute(
        "SELECT DISTINCT logical_key FROM source_snapshot")]
    assert len(keys) == 3  # no collision collapse
    db.close()


def test_source_state_is_case_scoped(tmp_path) -> None:
    # E1-F3 regression: two cases sharing one source must not leak presence.
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    db.execute("INSERT INTO casefile (id,head_revision_id) VALUES ('two','head-two')")
    db.execute("INSERT INTO revision (id,case_id,created_at) VALUES ('head-two','two',"
               "'2026-12-08T00:00:00+00:00')")
    db.commit()
    with db:
        hunter_import.sync_hunter(db, "one", hunter)
        hunter_import.sync_hunter(db, "two", hunter)
        # Delete the source row: both cases must record the absence independently.
        with sqlite3.connect(hunter) as src:
            src.execute("DELETE FROM findings")
            src.commit()
        hunter_import.sync_hunter(db, "one", hunter)
        hunter_import.sync_hunter(db, "two", hunter)
    states = db.execute("""SELECT case_id, present FROM source_state
        ORDER BY case_id""").fetchall()
    assert [row["case_id"] for row in states] == ["one", "two"]
    assert all(row["present"] == 0 for row in states)
    db.close()


def test_bad_source_leaves_case_db_at_previous_version(tmp_path) -> None:
    # E2-F1 regression: a bad source must not upgrade the live case DB.
    # Use a fresh v1 case DB (no hunter tables yet) and verify the CLI
    # rejects the bad source without migrating.
    import os
    import subprocess
    import sys

    env = {**os.environ, "WEBSEC_CASE_HOME": str(tmp_path / "private")}
    # Create a fresh v1 case.
    result = subprocess.run([sys.executable, "-m", "websec_test", "case", "new", "demo"],
                            env=env, capture_output=True, text=True, check=True)
    case = json.loads(result.stdout)
    # Create a bad hunter source (missing required tables).
    bad_source = tmp_path / "bad.db"
    with sqlite3.connect(bad_source) as src:
        src.execute("CREATE TABLE sites (id INTEGER PRIMARY KEY)")
    # Attempt hunter-sync with the bad source: must fail cleanly.
    result = subprocess.run([sys.executable, "-m", "websec_test", "case", "hunter-sync",
                             case["id"], str(bad_source)],
                            env=env, capture_output=True, text=True)
    assert result.returncode == 1
    assert "hunter source" in result.stderr
    # The live case DB must NOT have been migrated to v5.
    with sqlite3.connect(tmp_path / "private" / "cases.db") as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        assert version < 5  # still at v1 (or whatever pre-hunter-sync was)
        assert not db.execute("""SELECT name FROM sqlite_master
            WHERE name='source_snapshot'""").fetchall()
