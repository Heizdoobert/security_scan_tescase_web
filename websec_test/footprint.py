"""Footprint review and evaluation planning (T7, F04 + the F06 footprint half).

The footprint is the case's list of assets with technology, version,
observation time, source and original evidence. It is reviewed with the same
diff/token/decision contract as the rest of the content: a proposal is
created, a preview token binds the decision to the head revision and the
queue generation, and exactly one decision consumes the token. Accepting a
footprint change snapshots an immutable footprint version; the evaluation
plan records the questions, the evidence still needed and the exit criteria,
and is approved against one of those versions.

A plan cannot be approved while the footprint is missing or any entry lacks
original evidence, a version or a time point: the CLI shows exactly what is
missing and the plan stays held. Any ACCEPTED footprint change after approval
makes the plan stale — it must be re-proposed and re-approved against the new
version (SRS F04: duyệt footprint trước khi lập kế hoạch; thay footprint cần
duyệt lại). A proposal that is still pending (or later rejected) does NOT
change the footprint and does not block approval: the plan only ever binds an
accepted version, and the next acceptance stales it again.

"Grounded" means the entry's evidence artifact row exists in the same case;
whether that artifact's own review proposal has been accepted is a separate
T3 concern (the original bytes are stored either way).

All state-changing functions assume the caller holds a write transaction
(`BEGIN IMMEDIATE`), the same contract as websec_test.review.
"""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any
from uuid import uuid4


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_schema(db: sqlite3.Connection) -> None:
    """Extend a v6 case database within the caller's migration transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS footprint_entry (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        asset TEXT NOT NULL,
        tech TEXT NOT NULL DEFAULT '',
        version TEXT NOT NULL DEFAULT '',
        observed_at TEXT,
        source TEXT NOT NULL,
        evidence_artifact_id TEXT REFERENCES artifact(id),
        grounded INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(case_id, asset, tech, source))""")
    db.execute("""CREATE TABLE IF NOT EXISTS footprint_version (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        entries_json TEXT NOT NULL,
        created_at TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS footprint_proposal (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        payload_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending','accepted','rejected')),
        created_at TEXT NOT NULL,
        decided_at TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS footprint_token (
        token TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        proposal_id TEXT NOT NULL REFERENCES footprint_proposal(id),
        head_revision_id TEXT NOT NULL REFERENCES revision(id),
        queue_generation INTEGER NOT NULL,
        created_at TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS footprint_decision (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        proposal_id TEXT NOT NULL REFERENCES footprint_proposal(id),
        action TEXT NOT NULL CHECK(action IN ('accepted','rejected')),
        reason TEXT NOT NULL,
        footprint_version_id TEXT REFERENCES footprint_version(id),
        reviewed_head_id TEXT NOT NULL REFERENCES revision(id),
        reviewed_generation INTEGER NOT NULL,
        decided_at TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS review_plan (
        case_id TEXT PRIMARY KEY REFERENCES casefile(id),
        footprint_version_id TEXT REFERENCES footprint_version(id),
        questions_json TEXT NOT NULL,
        evidence_needed_json TEXT NOT NULL,
        exit_criteria_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('draft','approved','stale')),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL)""")


def _head(db: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    row = db.execute("""
        SELECT c.head_revision_id, c.queue_generation
        FROM casefile AS c
        WHERE c.id = ?
    """, (case_id,)).fetchone()
    if row is None:
        raise KeyError(case_id)
    return row


def _tables_present(db: sqlite3.Connection) -> bool:
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='footprint_entry'"
    ).fetchone() is not None


def _require_tables(db: sqlite3.Connection) -> None:
    if not _tables_present(db):
        raise ValueError(
            "footprint not available: the case database is older than v7 "
            "(any footprint or plan command upgrades it)")


def _require_case(db: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    _require_tables(db)
    return _head(db, case_id)


def _clean_text(value: str, name: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValueError(f"{name} must not be empty")
    return value


def _clean_list(values: list[str] | tuple[str, ...] | None, name: str) -> list[str]:
    items = [(v or "").strip() for v in (values or [])]
    items = [v for v in items if v]
    if not items:
        raise ValueError(f"{name} must contain at least one item")
    return items


def _clean_observed_at(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError(f"observed_at must be ISO 8601: {value!r}") from error
    if parsed.tzinfo is None:
        raise ValueError("observed_at must carry a timezone")
    return value


def _entry_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {"id": row["id"], "asset": row["asset"], "tech": row["tech"],
            "version": row["version"], "observed_at": row["observed_at"],
            "source": row["source"],
            "evidence_artifact_id": row["evidence_artifact_id"],
            "grounded": bool(row["grounded"])}


def _current_entries(db: sqlite3.Connection, case_id: str) -> list[dict[str, Any]]:
    rows = db.execute("""SELECT * FROM footprint_entry WHERE case_id=?
        ORDER BY asset, tech, source""", (case_id,)).fetchall()
    return [_entry_dict(row) for row in rows]


def _entry_missing(entry: dict[str, Any]) -> list[str]:
    missing: list[str] = []
    if not entry["grounded"]:
        missing.append("thiếu bằng chứng gốc (evidence artifact)")
    if not entry["version"]:
        missing.append("thiếu phiên bản")
    if not entry["observed_at"]:
        missing.append("thiếu thời điểm quan sát")
    return missing


def _check_evidence(db: sqlite3.Connection, case_id: str,
                    artifact_id: str | None) -> str | None:
    if artifact_id is None:
        return None
    row = db.execute("SELECT id FROM artifact WHERE id=? AND case_id=?",
                     (artifact_id, case_id)).fetchone()
    if row is None:
        raise ValueError(f"evidence artifact {artifact_id!r} not found in this case")
    return artifact_id


def _latest_version(db: sqlite3.Connection, case_id: str) -> sqlite3.Row | None:
    # rowid is monotonic per insert — a sound "latest" that never depends on
    # clock resolution or random ids.
    return db.execute("""SELECT * FROM footprint_version WHERE case_id=?
        ORDER BY rowid DESC LIMIT 1""", (case_id,)).fetchone()


def _version_entries(db: sqlite3.Connection, version_id: str | None) -> list[dict]:
    """The asset entries of one immutable footprint version (or [])."""
    if version_id is None:
        return []
    row = db.execute("SELECT entries_json FROM footprint_version WHERE id=?",
                     (version_id,)).fetchone()
    if row is None:
        return []
    return json.loads(row["entries_json"])


def _plan_row(db: sqlite3.Connection, case_id: str) -> sqlite3.Row | None:
    return db.execute("SELECT * FROM review_plan WHERE case_id=?",
                      (case_id,)).fetchone()


def propose(db: sqlite3.Connection, case_id: str, *, asset: str, source: str,
            tech: str = "", version: str = "", observed_at: str | None = None,
            evidence_artifact_id: str | None = None) -> dict:
    """Queue one footprint entry (add or change) for review. No state changes yet."""
    head = _require_case(db, case_id)
    asset = _clean_text(asset, "asset")
    source = _clean_text(source, "source")
    tech = (tech or "").strip()
    version = (version or "").strip()
    observed_at = _clean_observed_at(observed_at)
    artifact_id = _check_evidence(db, case_id, evidence_artifact_id)
    pending = None
    for row in db.execute("SELECT id, payload_json FROM footprint_proposal "
                          "WHERE case_id=? AND status='pending'", (case_id,)):
        payload = json.loads(row["payload_json"])
        if (payload.get("asset"), payload.get("tech"), payload.get("source")) == \
                (asset, tech, source):
            pending = row
            break
    if pending is not None:
        raise ValueError("this footprint entry already has a pending proposal")
    proposal_id = str(uuid4())
    payload = {"asset": asset, "tech": tech, "version": version,
               "observed_at": observed_at, "source": source,
               "evidence_artifact_id": artifact_id}
    db.execute("""INSERT INTO footprint_proposal
        (id, case_id, payload_json, status, created_at)
        VALUES (?,?,?,'pending',?)""", (proposal_id, case_id,
                                        json.dumps(payload, ensure_ascii=False), _now()))
    db.execute("UPDATE casefile SET queue_generation=queue_generation+1 WHERE id=?",
               (case_id,))
    db.execute("DELETE FROM footprint_token WHERE case_id=?", (case_id,))
    # A pending proposal does not change the footprint and does not stale an
    # approved plan: only an ACCEPTED change does (see decide()).
    return {"id": proposal_id, "case_id": case_id, "status": "pending",
            "entry": payload, "head_revision_id": head["head_revision_id"],
            "queue_generation": head["queue_generation"] + 1}


def list_entries(db: sqlite3.Connection, case_id: str) -> dict:
    """Current footprint with the per-entry gaps and pending proposals."""
    _require_case(db, case_id)
    entries = _current_entries(db, case_id)
    missing = [{"asset": e["asset"], "tech": e["tech"], "source": e["source"],
                "missing": _entry_missing(e)} for e in entries if _entry_missing(e)]
    pending = [dict(row) for row in db.execute("""SELECT p.id, p.status, p.created_at,
        p.payload_json FROM footprint_proposal p
        WHERE p.case_id=? AND p.status='pending' ORDER BY p.created_at, p.id""",
        (case_id,))]
    latest = _latest_version(db, case_id)
    return {"case_id": case_id, "entries": entries, "missing": missing,
            "pending": [{"id": p["id"], "created_at": p["created_at"],
                         "entry": json.loads(p["payload_json"])} for p in pending],
            "latest_footprint_version_id": latest["id"] if latest else None}


def _applied_entries(db: sqlite3.Connection, case_id: str,
                     payload: dict[str, Any]) -> list[dict[str, Any]]:
    """The entry set that would exist if the proposal were accepted (upsert)."""
    entries = { (e["asset"], e["tech"], e["source"]): e for e in
                _current_entries(db, case_id) }
    key = (payload["asset"], payload["tech"], payload["source"])
    changed = dict(payload)
    changed["grounded"] = bool(payload.get("evidence_artifact_id"))
    entries[key] = {**entries.get(key, {"id": None, "created_at": None,
                                        "updated_at": None}), **changed}
    return [entries[k] for k in sorted(entries)]


def diff(db: sqlite3.Connection, case_id: str, proposal_id: str) -> dict:
    """Preview a pending footprint change and bind a one-shot review token."""
    head = _require_case(db, case_id)
    row = db.execute("""SELECT payload_json FROM footprint_proposal
        WHERE id=? AND case_id=? AND status='pending'""",
        (proposal_id, case_id)).fetchone()
    if row is None:
        raise KeyError(proposal_id)
    payload = json.loads(row["payload_json"])
    token = str(uuid4())
    db.execute("""INSERT INTO footprint_token
        (token,case_id,proposal_id,head_revision_id,queue_generation,created_at)
        VALUES (?,?,?,?,?,?)""", (token, case_id, proposal_id,
                                  head["head_revision_id"], head["queue_generation"],
                                  _now()))
    return {"before": _current_entries(db, case_id),
            "after": _applied_entries(db, case_id, payload),
            "proposal_id": proposal_id,
            "head_revision_id": head["head_revision_id"],
            "queue_generation": head["queue_generation"], "review_token": token}


def decide(db: sqlite3.Connection, case_id: str, proposal_id: str, token: str,
           accept: bool, reason: str) -> dict:
    """Consume a matching preview token; apply the entry or record the rejection."""
    if not (reason or "").strip():
        raise ValueError("decision reason is required")
    head = _require_case(db, case_id)
    stored = db.execute("""SELECT head_revision_id, queue_generation
        FROM footprint_token WHERE token=? AND case_id=? AND proposal_id=?""",
        (token, case_id, proposal_id)).fetchone()
    if stored is None or stored["head_revision_id"] != head["head_revision_id"] or \
            stored["queue_generation"] != head["queue_generation"]:
        raise ValueError("stale or invalid review token")
    proposal = db.execute("""SELECT payload_json FROM footprint_proposal
        WHERE id=? AND case_id=? AND status='pending'""",
        (proposal_id, case_id)).fetchone()
    if proposal is None:
        raise ValueError("proposal is no longer pending")
    payload = json.loads(proposal["payload_json"])
    action = "accepted" if accept else "rejected"
    version_id = None
    if accept:
        existing = db.execute("""SELECT id FROM footprint_entry
            WHERE case_id=? AND asset=? AND tech=? AND source=?""",
            (case_id, payload["asset"], payload["tech"], payload["source"])).fetchone()
        now = _now()
        if existing is None:
            entry_id = str(uuid4())
            db.execute("""INSERT INTO footprint_entry
                (id,case_id,asset,tech,version,observed_at,source,
                 evidence_artifact_id,grounded,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (entry_id, case_id, payload["asset"], payload["tech"],
                 payload["version"], payload["observed_at"], payload["source"],
                 payload["evidence_artifact_id"],
                 1 if payload["evidence_artifact_id"] else 0, now, now))
        else:
            entry_id = existing["id"]
            db.execute("""UPDATE footprint_entry SET version=?, observed_at=?,
                evidence_artifact_id=?, grounded=?, updated_at=? WHERE id=?""",
                (payload["version"], payload["observed_at"],
                 payload["evidence_artifact_id"],
                 1 if payload["evidence_artifact_id"] else 0, now, entry_id))
        version_id = str(uuid4())
        entries = _current_entries(db, case_id)
        db.execute("""INSERT INTO footprint_version (id,case_id,entries_json,created_at)
            VALUES (?,?,?,?)""",
            (version_id, case_id, json.dumps(entries, ensure_ascii=False), now))
        plan = _plan_row(db, case_id)
        if plan is not None:
            db.execute("""UPDATE review_plan SET status='stale', updated_at=?
                WHERE case_id=?""", (now, case_id))
    db.execute("""INSERT INTO footprint_decision
        (id,case_id,proposal_id,action,reason,footprint_version_id,
         reviewed_head_id,reviewed_generation,decided_at)
        VALUES (?,?,?,?,?,?,?,?,?)""",
        (str(uuid4()), case_id, proposal_id, action, reason, version_id,
         head["head_revision_id"], head["queue_generation"], _now()))
    db.execute("UPDATE footprint_proposal SET status=?, decided_at=? WHERE id=?",
               (action, _now(), proposal_id))
    db.execute("UPDATE casefile SET queue_generation=queue_generation+1 WHERE id=?",
               (case_id,))
    db.execute("DELETE FROM footprint_token WHERE case_id=?", (case_id,))
    return {"action": action, "case_id": case_id, "proposal_id": proposal_id,
            "footprint_version_id": version_id,
            "queue_generation": head["queue_generation"] + 1}


def _plan_dict(db: sqlite3.Connection, row: sqlite3.Row, blockers: list[str]) -> dict:
    """Plan payload; ``footprint`` exposes the assets of the bound version.

    SRS F04: the plan records the tài sản (assets) — they are the entries of
    the footprint version the plan is bound to, not an opaque id.
    """
    bound = row["footprint_version_id"]
    return {"case_id": row["case_id"], "status": row["status"],
            "footprint_version_id": bound,
            "footprint": {"version_id": bound,
                          "entries": _version_entries(db, bound)},
            "questions": json.loads(row["questions_json"]),
            "evidence_needed": json.loads(row["evidence_needed_json"]),
            "exit_criteria": json.loads(row["exit_criteria_json"]),
            "blockers": blockers, "created_at": row["created_at"],
            "updated_at": row["updated_at"]}


def plan_blockers(db: sqlite3.Connection, case_id: str) -> tuple[list[str], str | None]:
    """Live blockers for approving the plan, plus the version they block against."""
    latest = _latest_version(db, case_id)
    blockers: list[str] = []
    if latest is None:
        blockers.append("chưa có footprint đã duyệt (accept một đề xuất footprint trước)")
        return blockers, None
    entries = json.loads(latest["entries_json"])
    for entry in entries:
        gaps = _entry_missing(entry)
        if gaps:
            blockers.append(f"{entry['asset']} ({entry['tech'] or '—'}): "
                            + "; ".join(gaps))
    return blockers, latest["id"]


def plan_propose(db: sqlite3.Connection, case_id: str, *,
                 questions: list[str], evidence_needed: list[str],
                 exit_criteria: list[str]) -> dict:
    """Create or replace the evaluation plan (draft until approved)."""
    _require_case(db, case_id)
    q = _clean_list(questions, "questions")
    e = _clean_list(evidence_needed, "evidence_needed")
    c = _clean_list(exit_criteria, "exit_criteria")
    now = _now()
    existing = _plan_row(db, case_id)
    if existing is None:
        db.execute("""INSERT INTO review_plan (case_id,footprint_version_id,
            questions_json,evidence_needed_json,exit_criteria_json,status,
            created_at,updated_at) VALUES (?,?,?,?,?,'draft',?,?)""",
            (case_id, None, json.dumps(q, ensure_ascii=False),
             json.dumps(e, ensure_ascii=False), json.dumps(c, ensure_ascii=False),
             now, now))
    else:
        db.execute("""UPDATE review_plan SET questions_json=?,
            evidence_needed_json=?, exit_criteria_json=?, status='draft',
            footprint_version_id=NULL, updated_at=?
            WHERE case_id=?""",
            (json.dumps(q, ensure_ascii=False), json.dumps(e, ensure_ascii=False),
             json.dumps(c, ensure_ascii=False), now, case_id))
    row = _plan_row(db, case_id)
    if row is None:
        raise sqlite3.DatabaseError("plan row missing after upsert")
    blockers, version_id = plan_blockers(db, case_id)
    result = _plan_dict(db, row, blockers)
    result["pending_footprint_version_id"] = version_id
    result["pending_footprint"] = {"version_id": version_id,
                                   "entries": _version_entries(db, version_id)}
    return result


def plan_approve(db: sqlite3.Connection, case_id: str, reason: str) -> dict:
    """Approve the plan against the latest approved footprint version."""
    if not (reason or "").strip():
        raise ValueError("approval reason is required")
    _require_case(db, case_id)
    plan = _plan_row(db, case_id)
    if plan is None:
        raise ValueError("no plan to approve (create one with plan propose)")
    if plan["status"] == "stale":
        raise ValueError(
            "kế hoạch cần duyệt lại sau thay đổi footprint: "
            "chạy plan propose (xác nhận lại nội dung) rồi approve")
    blockers, version_id = plan_blockers(db, case_id)
    if blockers:
        raise ValueError("plan cannot be approved yet: " + " | ".join(blockers))
    db.execute("""UPDATE review_plan SET footprint_version_id=?, status='approved',
        updated_at=? WHERE case_id=?""", (version_id, _now(), case_id))
    fresh = _plan_row(db, case_id)
    if fresh is None:
        raise sqlite3.DatabaseError("plan row missing after approval")
    return _plan_dict(db, fresh, [])


def plan_show(db: sqlite3.Connection, case_id: str) -> dict:
    """Plan with its live status, its blockers, and the assets it covers."""
    _require_case(db, case_id)
    plan = _plan_row(db, case_id)
    if plan is None:
        raise ValueError("no plan exists for this case yet")
    blockers, _ = plan_blockers(db, case_id)
    return _plan_dict(db, plan, blockers)
