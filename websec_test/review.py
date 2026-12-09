"""Explicit evidence review with immutable case revisions."""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any
from uuid import uuid4


EMPTY_STATE = '{"artifact_ids":[]}'


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_schema(db: sqlite3.Connection) -> None:
    """Extend a v2 case database within the caller's migration transaction."""
    columns = {row[1] for row in db.execute("PRAGMA table_info(revision)")}
    if "parent_id" not in columns:
        db.execute("ALTER TABLE revision ADD COLUMN parent_id TEXT REFERENCES revision(id)")
    if "state_json" not in columns:
        db.execute("ALTER TABLE revision ADD COLUMN state_json TEXT NOT NULL "
                   "DEFAULT '{\"artifact_ids\":[]}'")
    if "status" not in columns:
        db.execute("ALTER TABLE revision ADD COLUMN status TEXT NOT NULL DEFAULT 'draft'")
    had_proposals = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='proposal'"
    ).fetchone() is not None
    db.execute("""CREATE TABLE IF NOT EXISTS proposal (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        artifact_id TEXT NOT NULL REFERENCES artifact(id),
        status TEXT NOT NULL CHECK(status IN ('pending','accepted','rejected')),
        created_at TEXT NOT NULL,
        decided_at TEXT
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS proposal_queue ON proposal(case_id,status,created_at)")
    db.execute("""CREATE TABLE IF NOT EXISTS review_token (
        token TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        proposal_id TEXT NOT NULL REFERENCES proposal(id),
        head_revision_id TEXT NOT NULL REFERENCES revision(id),
        queue_generation INTEGER NOT NULL,
        created_at TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS decision (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        proposal_id TEXT NOT NULL REFERENCES proposal(id),
        action TEXT NOT NULL CHECK(action IN ('accepted','rejected')),
        reason TEXT NOT NULL,
        revision_id TEXT REFERENCES revision(id),
        reviewed_head_id TEXT NOT NULL REFERENCES revision(id),
        reviewed_generation INTEGER NOT NULL,
        decided_at TEXT NOT NULL
    )""")
    if not had_proposals:
        for case_id, artifact_id in db.execute("SELECT case_id, id FROM artifact ORDER BY imported_at,id"):
            propose_artifact(db, case_id, artifact_id)


def _head(db: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    row = db.execute("""
        SELECT c.head_revision_id, c.queue_generation, r.state_json, r.status
        FROM casefile AS c JOIN revision AS r ON r.id = c.head_revision_id
        WHERE c.id = ? AND r.case_id = c.id
    """, (case_id,)).fetchone()
    if row is None:
        raise KeyError(case_id)
    return row


def _state(row: sqlite3.Row) -> dict[str, Any]:
    state = json.loads(row["state_json"])
    if not isinstance(state, dict) or not isinstance(state.get("artifact_ids"), list):
        raise ValueError("invalid revision state")
    if any(not isinstance(item, str) for item in state["artifact_ids"]):
        raise ValueError("invalid revision state")
    return state


def propose_artifact(db: sqlite3.Connection, case_id: str, artifact_id: str) -> dict:
    """Queue an existing same-case original; no report state changes yet."""
    head = _head(db, case_id)
    artifact = db.execute("SELECT id FROM artifact WHERE id=? AND case_id=?",
                          (artifact_id, case_id)).fetchone()
    if artifact is None:
        raise KeyError(artifact_id)
    if artifact_id in _state(head)["artifact_ids"]:
        raise ValueError("artifact is already attached")
    pending = db.execute("""SELECT 1 FROM proposal
        WHERE case_id=? AND artifact_id=? AND status='pending' LIMIT 1""",
        (case_id, artifact_id)).fetchone()
    if pending is not None:
        raise ValueError("artifact already has a pending proposal")
    proposal_id = str(uuid4())
    db.execute("""INSERT INTO proposal (id,case_id,artifact_id,status,created_at)
        VALUES (?,?,?,'pending',?)""", (proposal_id, case_id, artifact_id, _now()))
    db.execute("UPDATE casefile SET queue_generation=queue_generation+1 WHERE id=?", (case_id,))
    db.execute("DELETE FROM review_token WHERE case_id=?", (case_id,))
    return {"id": proposal_id, "case_id": case_id, "artifact_id": artifact_id,
            "status": "pending"}


def list_proposals(db: sqlite3.Connection, case_id: str) -> list[dict]:
    _head(db, case_id)
    return [dict(row) for row in db.execute("""SELECT id,case_id,artifact_id,status,created_at
        FROM proposal WHERE case_id=? AND status='pending' ORDER BY created_at,id""", (case_id,))]


def preview(db: sqlite3.Connection, case_id: str, proposal_id: str) -> dict:
    head = _head(db, case_id)
    proposal = db.execute("""SELECT p.artifact_id, a.kind, a.source, a.author,
        a.observed_at, a.imported_at, c.sha256, c.byte_count
        FROM proposal AS p JOIN artifact AS a ON a.id=p.artifact_id
        JOIN artifact_content AS c ON c.id=a.content_id
        WHERE p.id=? AND p.case_id=? AND p.status='pending' AND a.case_id=p.case_id""",
        (proposal_id, case_id)).fetchone()
    if proposal is None:
        raise KeyError(proposal_id)
    before = _state(head)
    artifact_id = proposal["artifact_id"]
    if artifact_id in before["artifact_ids"]:
        raise ValueError("artifact is already attached")
    after = {**before, "artifact_ids": [*before["artifact_ids"], artifact_id]}
    token = str(uuid4())
    db.execute("""INSERT INTO review_token
        (token,case_id,proposal_id,head_revision_id,queue_generation,created_at)
        VALUES (?,?,?,?,?,?)""", (token, case_id, proposal_id, head["head_revision_id"],
                                   head["queue_generation"], _now()))
    return {"before": before, "after": after, "artifact": dict(proposal),
            "head_revision_id": head["head_revision_id"],
            "queue_generation": head["queue_generation"], "review_token": token}


def decide(db: sqlite3.Connection, case_id: str, proposal_id: str, token: str,
           accept: bool, reason: str) -> dict:
    """Consume a matching preview, append a decision, and optionally append a revision."""
    if not reason.strip():
        raise ValueError("decision reason is required")
    head = _head(db, case_id)
    stored = db.execute("""SELECT head_revision_id,queue_generation FROM review_token
        WHERE token=? AND case_id=? AND proposal_id=?""", (token, case_id, proposal_id)).fetchone()
    if stored is None or stored["head_revision_id"] != head["head_revision_id"] or \
            stored["queue_generation"] != head["queue_generation"]:
        raise ValueError("stale or invalid review token")
    proposal = db.execute("""SELECT artifact_id FROM proposal
        WHERE id=? AND case_id=? AND status='pending'""", (proposal_id, case_id)).fetchone()
    if proposal is None:
        raise ValueError("proposal is no longer pending")
    action = "accepted" if accept else "rejected"
    revision_id = None
    if accept:
        state = _state(head)
        if proposal["artifact_id"] in state["artifact_ids"]:
            raise ValueError("artifact is already attached")
        state["artifact_ids"].append(proposal["artifact_id"])
        revision_id = str(uuid4())
        db.execute("""INSERT INTO revision
            (id,case_id,created_at,parent_id,state_json,status) VALUES (?,?,?,?,?,'draft')""",
            (revision_id, case_id, _now(), head["head_revision_id"],
             json.dumps(state, separators=(",", ":"))))
        db.execute("UPDATE casefile SET head_revision_id=? WHERE id=?", (revision_id, case_id))
    db.execute("""INSERT INTO decision
        (id,case_id,proposal_id,action,reason,revision_id,reviewed_head_id,
         reviewed_generation,decided_at) VALUES (?,?,?,?,?,?,?,?,?)""",
        (str(uuid4()), case_id, proposal_id, action, reason, revision_id,
         head["head_revision_id"], head["queue_generation"], _now()))
    db.execute("UPDATE proposal SET status=?,decided_at=? WHERE id=?",
               (action, _now(), proposal_id))
    db.execute("UPDATE casefile SET queue_generation=queue_generation+1 WHERE id=?", (case_id,))
    db.execute("DELETE FROM review_token WHERE case_id=?", (case_id,))
    return {"action": action, "case_id": case_id, "proposal_id": proposal_id,
            "revision_id": revision_id,
            "head_revision_id": revision_id or head["head_revision_id"],
            "queue_generation": head["queue_generation"] + 1}
