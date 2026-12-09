import io
import json
import sqlite3

import pytest

from websec_test import artifacts, review, websec_import


def _connect(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def _prepare(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE casefile (id TEXT PRIMARY KEY,
        head_revision_id TEXT NOT NULL, queue_generation INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (id,head_revision_id) REFERENCES revision(case_id,id)
        DEFERRABLE INITIALLY DEFERRED)""")
    db.execute("""CREATE TABLE revision (id TEXT PRIMARY KEY, case_id TEXT NOT NULL
        REFERENCES casefile(id), created_at TEXT NOT NULL, UNIQUE(case_id,id))""")
    for case_id in ("one", "two"):
        db.execute("INSERT INTO casefile (id,head_revision_id) VALUES (?,?)",
                   (case_id, f"head-{case_id}"))
        db.execute("INSERT INTO revision (id,case_id,created_at) VALUES (?,?,?)",
                   (f"head-{case_id}", case_id, "2026-12-08T00:00:00+00:00"))
    artifacts.create_schema(db)
    review.create_schema(db)
    websec_import.create_schema(db)
    db.commit()


def _current_report() -> dict:
    return {
        "target": "https://shop.example.test",
        "timestamp": "2026-12-08T07:30:00+00:00",
        "duration_seconds": 12.5,
        "start_time": "2026-12-08T07:29:00+00:00",
        "end_time": "2026-12-08T07:30:00+00:00",
        "summary": {"total": 2, "pass": 1, "fail": 1, "warn": 0, "error": 0},
        "results": [
            {"module": "configuration", "test_name": "headers", "status": "pass",
             "severity": "info", "endpoint": "/headers", "expected": "secure",
             "actual": "HSTS present", "recommendation": ""},
            {"module": "injection", "test_name": "sqli_login", "status": "fail",
             "severity": "critical", "endpoint": "/login", "expected": "reject",
             "actual": "error-based SQLi response", "recommendation": "use parameters"},
        ],
    }


def _legacy_report() -> dict:
    return {
        "target": "http://legacy.example.test",
        "results": [
            {"test_name": "old_check", "status": "warn", "evidence": "plain string only"},
        ],
    }


def _finding_payload(db: sqlite3.Connection, finding_id: str) -> dict:
    raw = db.execute("SELECT raw_json FROM finding_raw WHERE id=?",
                     (finding_id,)).fetchone()[0]
    return json.loads(raw)


def test_current_import_queues_fail_finding_with_provenance(tmp_path) -> None:
    db = _connect(str(tmp_path / "import.db"))
    _prepare(db)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_current_report()), encoding="utf-8")
    with db:
        result = websec_import.import_report(db, "one", report_path, "analyst")
    assert result["report_sha256"]
    assert len(result["finding_ids"]) == 2
    # Only the fail finding needs review at the finding level; the report
    # artifact is queued once because at least one finding needs review.
    queued = review.list_proposals(db, "one")
    assert len(queued) == 1
    payload = _finding_payload(db, result["finding_ids"][1])
    assert payload["module"] == "injection"
    assert payload["test_name"] == "sqli_login"
    assert payload["status"] == "fail"
    assert payload["source"] == "websec-json"
    assert payload["needs_review"] is True
    # Complete reporter fields count as present; observed_at is backfilled, not missing
    assert payload["missing_fields"] == []
    # observed_at falls back to the report timestamp
    assert payload["observed_at"] == "2026-12-08T07:30:00+00:00"
    # The original report bytes are stored and verifiable.
    stored = db.execute("SELECT COUNT(*) FROM artifact").fetchone()[0]
    assert stored == 1
    db.close()


def test_legacy_report_imports_and_flags_missing_fields(tmp_path) -> None:
    db = _connect(str(tmp_path / "import.db"))
    _prepare(db)
    report_path = tmp_path / "legacy.json"
    report_path.write_text(json.dumps(_legacy_report()), encoding="utf-8")
    with db:
        result = websec_import.import_report(db, "one", report_path, "analyst")
    assert len(result["finding_ids"]) == 1
    payload = _finding_payload(db, result["finding_ids"][0])
    assert payload["missing_fields"] == sorted(["module", "endpoint", "severity",
                                                "expected", "actual", "recommendation"])
    assert payload["needs_review"] is True
    db.close()


def test_reimport_same_report_is_idempotent(tmp_path) -> None:
    db = _connect(str(tmp_path / "import.db"))
    _prepare(db)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_current_report()), encoding="utf-8")
    with db:
        first = websec_import.import_report(db, "one", report_path, "analyst")
        second = websec_import.import_report(db, "one", report_path, "analyst")
    assert first["finding_ids"] == second["finding_ids"]
    assert first["proposal_ids"] == second["proposal_ids"]
    # Re-import does not duplicate raw rows or the original artifact.
    assert db.execute("SELECT COUNT(*) FROM finding_raw WHERE case_id='one'").fetchone()[0] == 2
    assert db.execute("SELECT COUNT(*) FROM artifact WHERE case_id='one'").fetchone()[0] == 1
    db.close()


def test_invalid_report_rejected_without_side_effects(tmp_path) -> None:
    db = _connect(str(tmp_path / "import.db"))
    _prepare(db)
    bad_path = tmp_path / "bad.json"
    bad_path.write_text('{"results": "not-a-list"}', encoding="utf-8")
    with pytest.raises(ValueError):
        with db:
            websec_import.import_report(db, "one", bad_path, "analyst")
    assert db.execute("SELECT COUNT(*) FROM finding_raw").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM artifact").fetchone()[0] == 0
    assert review.list_proposals(db, "one") == []
    db.close()
