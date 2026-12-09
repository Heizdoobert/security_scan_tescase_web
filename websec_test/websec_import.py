"""Import websec-test JSON reports into the case evidence store.

Keeps the original report bytes as one artifact, stores every finding row
verbatim in finding_raw, and queues the report artifact once when any finding
needs review. Legacy reports missing fields import without loss and are flagged.
"""

from datetime import datetime, timezone
import hashlib
import io
import json
import sqlite3
from pathlib import Path
from uuid import uuid4

FINDING_KEYS = ("module", "test_name", "status", "severity", "endpoint",
                "expected", "actual", "recommendation")


def create_schema(db: sqlite3.Connection) -> None:
    """Extend a v3 case database within the caller's migration transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS finding_raw (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        source TEXT NOT NULL,
        raw_json TEXT NOT NULL,
        imported_at TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS report_import (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        report_sha256 TEXT NOT NULL,
        raw_artifact_id TEXT NOT NULL REFERENCES artifact(id),
        imported_at TEXT NOT NULL,
        UNIQUE(case_id, report_sha256)
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS finding_raw_case ON finding_raw(case_id, source)")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_report(raw: bytes) -> dict:
    try:
        report = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"report is not valid JSON: {error}") from error
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    if "target" not in report:
        raise ValueError("report missing required key: target")
    results = report.get("results")
    if not isinstance(results, list):
        raise ValueError("report results must be a list")
    for index, finding in enumerate(results):
        if not isinstance(finding, dict):
            raise ValueError(f"report result #{index} must be an object")
    return report


def _missing_fields(finding: dict) -> list[str]:
    # observed_at is backfilled from the report timestamp, so its absence is
    # not a defect; only genuine reporter fields count as missing.
    return sorted(key for key in FINDING_KEYS if key not in finding)


def _needs_review(finding: dict, missing: list[str]) -> bool:
    """Fail findings and anything with missing fields always need review."""
    return finding.get("status") == "fail" or bool(missing)


def import_report(db: sqlite3.Connection, case_id: str, path: Path,
                  author: str) -> dict:
    """Import one report file. Caller holds a write transaction and rolls back errors."""
    if db.execute("SELECT 1 FROM casefile WHERE id=?", (case_id,)).fetchone() is None:
        raise KeyError(case_id)
    if not author.strip():
        raise ValueError("author is required")
    raw = path.read_bytes()
    report = _load_report(raw)
    report_sha256 = hashlib.sha256(raw).hexdigest()

    existing = db.execute("SELECT id FROM report_import WHERE case_id=? AND report_sha256=?",
                          (case_id, report_sha256)).fetchone()
    if existing is not None:
        finding_ids = [row[0] for row in db.execute(
            "SELECT id FROM finding_raw WHERE case_id=? AND source=? ORDER BY imported_at, id",
            (case_id, f"websec-json:{existing[0]}"))]
        proposal_ids = [row["id"] for row in db.execute(
            "SELECT id FROM proposal WHERE case_id=? ORDER BY created_at, id",
            (case_id,))]
        return {"report_sha256": report_sha256, "finding_ids": finding_ids,
                "proposal_ids": proposal_ids, "skipped": "duplicate"}

    from websec_test.artifacts import add_artifact
    from websec_test.review import propose_artifact

    artifact = add_artifact(db, case_id, io.BytesIO(raw), "http",
                            str(path), author, report.get("timestamp"))
    import_id = str(uuid4())
    db.execute("INSERT INTO report_import (id, case_id, report_sha256, raw_artifact_id,"
               " imported_at) VALUES (?, ?, ?, ?, ?)",
               (import_id, case_id, report_sha256, artifact["id"], _utc_now()))

    finding_ids: list[str] = []
    proposal_ids: list[str] = []
    any_needs_review = False
    for finding in report["results"]:
        missing = _missing_fields(finding)
        payload = {
            **finding,
            "source": "websec-json",
            "import_id": import_id,
            "report_sha256": report_sha256,
            "author": author,
            "observed_at": finding.get("observed_at") or report.get("timestamp"),
            "missing_fields": missing,
            "needs_review": _needs_review(finding, missing),
        }
        finding_id = str(uuid4())
        db.execute("INSERT INTO finding_raw (id, case_id, source, raw_json, imported_at)"
                   " VALUES (?, ?, ?, ?, ?)",
                   (finding_id, case_id, f"websec-json:{import_id}",
                    json.dumps(payload, ensure_ascii=False, sort_keys=True), _utc_now()))
        finding_ids.append(finding_id)
        if payload["needs_review"]:
            any_needs_review = True

    # The queue is keyed per artifact, so one pending proposal covers the report.
    if any_needs_review:
        proposal_ids.append(propose_artifact(db, case_id, artifact["id"])["id"])

    return {"report_sha256": report_sha256, "finding_ids": finding_ids,
            "proposal_ids": proposal_ids, "skipped": None}
