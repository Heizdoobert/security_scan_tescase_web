"""Whole-draft report review: blockers, item decisions, approval (T9).

F06: an item stays in the needs-review state while it conflicts with the
case's own evidence, lacks original evidence, or carries only reference
information (a bare hash, CVE id or note). The draft report therefore lists
every item with its blocking reasons instead of silently dropping them.

F07: the CLI shows the whole draft report and the blocking-reason list; a
single evidence-insufficient item keeps the entire report in draft. An item
the owner determines to be wrong needs a decision with a reason and grounding
evidence, recorded in history (append-only).

F08: the whole-report approval binds the head revision and the queue
generation it was reviewed against. Any accepted change afterwards (a proposal
or decision anywhere in the case bumps queue_generation) stales the approval
and the report is draft again. Item decisions bump the queue generation for
the same reason: they are accepted changes to the report's content state.

The review surface reuses the established contract: a preview (diff) issues a
one-shot token bound to the head revision and queue generation; exactly one
decision consumes it. A stale token is refused, never retried into effect.

All state-changing functions assume the caller holds a write transaction
(``BEGIN IMMEDIATE``), the same contract as websec_test.review.
"""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any
from uuid import uuid4


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_schema(db: sqlite3.Connection) -> None:
    """Extend a v8 case database within the caller's migration transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS report_item_decision (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        finding_id TEXT NOT NULL REFERENCES finding_raw(id),
        action TEXT NOT NULL CHECK (action IN ('confirmed','wrong')),
        reason TEXT NOT NULL,
        evidence_json TEXT NOT NULL,
        reviewed_head_id TEXT NOT NULL REFERENCES revision(id),
        reviewed_generation INTEGER NOT NULL,
        decided_at TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS report_token (
        token TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        head_revision_id TEXT NOT NULL REFERENCES revision(id),
        queue_generation INTEGER NOT NULL,
        created_at TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS report_approval (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        head_revision_id TEXT NOT NULL REFERENCES revision(id),
        queue_generation INTEGER NOT NULL,
        reason TEXT NOT NULL,
        decided_at TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS report_item_decision_case "
               "ON report_item_decision(case_id, finding_id, decided_at)")
    db.execute("CREATE INDEX IF NOT EXISTS report_approval_case "
               "ON report_approval(case_id, decided_at)")


def _head(db: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    row = db.execute("""SELECT c.head_revision_id, c.queue_generation
        FROM casefile AS c WHERE c.id = ?""", (case_id,)).fetchone()
    if row is None:
        raise KeyError(case_id)
    return row


def _item(db: sqlite3.Connection, case_id: str, finding_id: str) -> sqlite3.Row:
    row = db.execute("""SELECT id, source, raw_json, imported_at
        FROM finding_raw WHERE id=? AND case_id=?""", (finding_id, case_id)).fetchone()
    if row is None:
        raise KeyError(finding_id)
    return row


def _payload(row: sqlite3.Row) -> dict[str, Any]:
    payload = json.loads(row["raw_json"])
    if not isinstance(payload, dict):
        raise ValueError("finding payload is not an object")
    return payload


def _missing_fields(payload: dict[str, Any]) -> list[str]:
    """The item's own missing-field list, fail-closed on malformed shapes."""
    missing = payload.get("missing_fields")
    if isinstance(missing, list):
        return [str(field) for field in missing if str(field).strip()]
    if missing in (None, "", [], {}, ()):  # empty shapes: nothing recorded
        return []
    # A truthy non-list (string, number): untrustworthy shape -> treat as a
    # blocker rather than let it pass as "complete".
    return ["<malformed missing_fields>"]


def _blockers(payload: dict[str, Any]) -> list[str]:
    """Derived blocking reasons for one item (F06: fail closed).

    An item blocks the draft report while it lacks original evidence (missing
    reporter fields — the shape a bare hash/CVE/note-only item takes) or while
    it is a fail result that T4 flagged as needing review.
    """
    reasons: list[str] = []
    missing = _missing_fields(payload)
    if missing:
        reasons.append("thiếu bằng chứng gốc: thiếu trường "
                       + ", ".join(sorted(missing)))
    elif payload.get("needs_review") or payload.get("status") == "fail":
        # A fail result always needs review (T4 contract); without missing
        # fields that is the only remaining reason it stays in draft.
        reasons.append("cần kiểm tra lại: kết quả fail chưa có quyết định")
    return reasons


def _summary(payload: dict[str, Any]) -> dict[str, Any]:
    """The human-readable slice of an item for the CLI report surface (F07).

    'CLI hiển thị toàn bộ báo cáo nháp' means the owner sees what each item
    is about, not only its identifier: the established reporter fields,
    passed through untouched (missing field -> None).
    """
    return {field: payload.get(field)
            for field in ("module", "test_name", "severity", "status",
                          "endpoint")}


def _decisions(db: sqlite3.Connection, case_id: str,
               finding_id: str) -> list[dict[str, Any]]:
    """Decision history rows with their evidence resolved to sha256 digests.

    Acceptance T9: a contradictory determination shows BOTH sources — the
    item's original source record (in show()) and the grounding evidence here.
    """
    decisions: list[dict[str, Any]] = []
    for row in db.execute("""SELECT * FROM report_item_decision
        WHERE case_id=? AND finding_id=? ORDER BY decided_at, id""",
        (case_id, finding_id)):
        evidence: list[dict[str, Any]] = []
        for artifact_id in json.loads(row["evidence_json"]):
            digest = db.execute("""SELECT c.sha256 FROM artifact AS a
                JOIN artifact_content AS c ON c.id = a.content_id
                WHERE a.id=? AND a.case_id=?""", (artifact_id, case_id)).fetchone()
            evidence.append({"id": artifact_id,
                             "sha256": digest["sha256"] if digest else None})
        decisions.append(dict(row) | {"evidence": evidence})
    return decisions


def _latest_approval(db: sqlite3.Connection, case_id: str) -> sqlite3.Row | None:
    # rowid is monotonic per insert — a sound "latest" that never depends on
    # clock resolution or random ids (the ORDER BY a, b DESC pitfall).
    return db.execute("""SELECT * FROM report_approval WHERE case_id=?
        ORDER BY rowid DESC LIMIT 1""", (case_id,)).fetchone()


def _take_token(db: sqlite3.Connection, case_id: str, token: str) -> None:
    head = _head(db, case_id)
    stored = db.execute("""SELECT head_revision_id, queue_generation
        FROM report_token WHERE token=? AND case_id=?""", (token, case_id)).fetchone()
    if stored is None or stored["head_revision_id"] != head["head_revision_id"] or \
            stored["queue_generation"] != head["queue_generation"]:
        raise ValueError("stale or invalid review token")
    # Atomic consumption: the DELETE itself is the claim. A racing writer that
    # read the token before this transaction committed finds 0 rows here and
    # is refused — exactly one winner, no fail-open window (F-DI-01 lesson).
    cur = db.execute("DELETE FROM report_token WHERE token=? AND case_id=?",
                     (token, case_id))
    if cur.rowcount != 1:
        raise ValueError("stale or invalid review token")


def _check_evidence(db: sqlite3.Connection, case_id: str,
                    evidence: list[str]) -> list[str]:
    """Every evidence reference must be an artifact of the same case.

    Fail closed: an empty/missing/whitespace-only entry is refused rather than
    silently dropped (the same-item guarantee for 'wrong' decisions)."""
    checked: list[str] = []
    for artifact_id in evidence:
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            raise ValueError("evidence artifact id must be a non-empty string")
        artifact_id = artifact_id.strip()
        if not artifact_id:
            continue
        row = db.execute("SELECT id FROM artifact WHERE id=? AND case_id=?",
                         (artifact_id, case_id)).fetchone()
        if row is None:
            raise ValueError(f"evidence artifact {artifact_id!r} not found in this case")
        checked.append(artifact_id)
    return checked


def show(db: sqlite3.Connection, case_id: str) -> dict[str, Any]:
    """The whole draft report: items, blocking reasons, state (F07)."""
    head = _head(db, case_id)
    items: list[dict[str, Any]] = []
    blockers: list[dict[str, Any]] = []
    for row in db.execute("""SELECT id, source, raw_json, imported_at
        FROM finding_raw WHERE case_id=? ORDER BY imported_at, id""",
        (case_id,)):
        payload = _payload(row)
        reasons = _blockers(payload)
        decisions = _decisions(db, case_id, row["id"])
        open_ = bool(reasons) and not decisions
        items.append({"id": row["id"], "source": row["source"],
                      "imported_at": row["imported_at"], "open": open_,
                      "summary": _summary(payload),
                      "blockers": reasons, "decisions": decisions})
        if open_:
            blockers.append({"finding_id": row["id"], "reasons": reasons})
    approval = _latest_approval(db, case_id)
    approved = (approval is not None
                and approval["head_revision_id"] == head["head_revision_id"]
                and approval["queue_generation"] == head["queue_generation"]
                and not blockers)
    return {"case_id": case_id,
            "report_state": "approved" if approved else "draft",
            "head_revision_id": head["head_revision_id"],
            "queue_generation": head["queue_generation"],
            "items": items, "blockers": blockers,
            "approval": dict(approval) if approval is not None else None}


def diff(db: sqlite3.Connection, case_id: str) -> dict[str, Any]:
    """Preview the whole-report decision and bind a one-shot review token."""
    view = show(db, case_id)
    head = _head(db, case_id)
    token = str(uuid4())
    # Clean up stale tokens before issuing a new one (matches T3/T7/T8 pattern)
    db.execute("DELETE FROM report_token WHERE case_id=?", (case_id,))
    db.execute("""INSERT INTO report_token
        (token, case_id, head_revision_id, queue_generation, created_at)
        VALUES (?,?,?,?,?)""",
        (token, case_id, head["head_revision_id"], head["queue_generation"], _now()))
    view["review_token"] = token
    return view


def approve(db: sqlite3.Connection, case_id: str, token: str,
            reason: str) -> dict[str, Any]:
    """Approve the whole report — refused while any item still blocks it.

    An empty report has nothing to approve (symmetry with plan_approve,
    T7). Approval of the same reviewed state (head revision + queue
    generation) is idempotent: the existing approval is returned again, so
    two coexisting same-generation tokens can never fork the history into
    duplicate approval rows.
    """
    if not (reason or "").strip():
        raise ValueError("decision reason is required")
    _take_token(db, case_id, token)
    view = show(db, case_id)
    if not view["items"]:
        raise ValueError(
            "report cannot be approved yet: chưa có mục nào để duyệt")
    if view["blockers"]:
        detail = " | ".join(f"{b['finding_id']}: {'; '.join(b['reasons'])}"
                            for b in view["blockers"])
        raise ValueError("report cannot be approved yet: " + detail)
    head = _head(db, case_id)
    existing = db.execute("""SELECT * FROM report_approval
        WHERE case_id=? AND head_revision_id=? AND queue_generation=?
        ORDER BY rowid DESC LIMIT 1""",
        (case_id, head["head_revision_id"],
         head["queue_generation"])).fetchone()
    if existing is not None:
        return {"action": "approved", "case_id": case_id,
                "report_state": "approved", "approval_id": existing["id"],
                "head_revision_id": head["head_revision_id"],
                "queue_generation": head["queue_generation"]}
    approval_id = str(uuid4())
    db.execute("""INSERT INTO report_approval
        (id, case_id, head_revision_id, queue_generation, reason, decided_at)
        VALUES (?,?,?,?,?,?)""",
        (approval_id, case_id, head["head_revision_id"], head["queue_generation"],
         reason.strip(), _now()))
    return {"action": "approved", "case_id": case_id,
            "report_state": "approved", "approval_id": approval_id,
            "head_revision_id": head["head_revision_id"],
            "queue_generation": head["queue_generation"]}


def decide(db: sqlite3.Connection, case_id: str, finding_id: str,
           action: str, token: str, reason: str,
           evidence: list[str]) -> dict[str, Any]:
    """Record one item decision (confirmed / wrong) against the reviewed state.

    F07: a wrong determination needs a reason AND grounding evidence — every
    evidence reference must be an artifact of the same case. The decision bumps
    the queue generation: an accepted change after a whole-report approval
    returns the report to draft (F08).
    """
    if action not in ("confirmed", "wrong"):
        raise ValueError("action must be 'confirmed' or 'wrong'")
    if not (reason or "").strip():
        raise ValueError("decision reason is required")
    head = _head(db, case_id)
    _take_token(db, case_id, token)
    row = _item(db, case_id, finding_id)
    evidence = _check_evidence(db, case_id, list(evidence or []))
    if action == "wrong" and not evidence:
        raise ValueError("a 'wrong' decision needs reason and grounding evidence")
    decision_id = str(uuid4())
    db.execute("""INSERT INTO report_item_decision
        (id, case_id, finding_id, action, reason, evidence_json,
         reviewed_head_id, reviewed_generation, decided_at)
        VALUES (?,?,?,?,?,?,?,?,?)""",
        (decision_id, case_id, row["id"], action, reason.strip(),
         json.dumps(evidence, ensure_ascii=False), head["head_revision_id"],
         head["queue_generation"], _now()))
    db.execute("UPDATE casefile SET queue_generation=queue_generation+1 WHERE id=?",
               (case_id,))
    return {"action": action, "case_id": case_id, "finding_id": row["id"],
            "decision_id": decision_id,
            "queue_generation": head["queue_generation"] + 1}
