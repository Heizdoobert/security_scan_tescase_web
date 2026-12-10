"""Merge and restore of suspected-duplicate findings (T8, F05 + F08).

F05: the CLI shows, for two suspected-duplicate items, each side's source,
the points that match, the points that differ and each side's evidence
(the original artifact holding the item). A merge is applied only after the
owner reviews a diff and accepts it, and it can always be undone: restoring
re-opens both items and the original source link.

F08: every content change — merge and rollback alike — goes through the
diff/token/confirm contract (the same one-shot token bound to the head
revision and the queue generation as websec_test.review), and both the merge
and the restore are recorded in history with their reasons.

Items are the case's finding_raw rows (verbatim originals). Merging never
edits or deletes an item: it records a merge group (primary item + members)
whose status is 'merged' until a reviewed restore dissolves it. Both items
must expose a usable, identical asset (endpoint/asset) before a merge can be
proposed or applied — unknown or differing assets are refused, so the guard
fails closed rather than open.

All state-changing functions assume the caller holds a write transaction
(`BEGIN IMMEDIATE`), the same contract as websec_test.review.
"""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any
from uuid import uuid4

#: Finding payload fields compared for similarity (websec-test report keys).
COMPARE_KEYS = ("module", "test_name", "status", "severity", "endpoint",
                "expected", "actual", "recommendation")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_schema(db: sqlite3.Connection) -> None:
    """Extend a v7 case database within the caller's migration transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS merge_proposal (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        item_a_id TEXT NOT NULL REFERENCES finding_raw(id),
        item_b_id TEXT NOT NULL REFERENCES finding_raw(id),
        similarity_json TEXT NOT NULL,
        differences_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('pending','accepted','rejected')),
        created_at TEXT NOT NULL,
        decided_at TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS restore_proposal (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        merge_group_id TEXT NOT NULL REFERENCES merge_group(id),
        status TEXT NOT NULL CHECK(status IN ('pending','accepted','rejected')),
        created_at TEXT NOT NULL,
        decided_at TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS merge_token (
        token TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        kind TEXT NOT NULL CHECK(kind IN ('merge','restore')),
        proposal_id TEXT NOT NULL,
        head_revision_id TEXT NOT NULL REFERENCES revision(id),
        queue_generation INTEGER NOT NULL,
        created_at TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS merge_group (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        primary_item_id TEXT NOT NULL REFERENCES finding_raw(id),
        members_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('merged','restored')),
        created_at TEXT NOT NULL,
        restored_at TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS merge_decision (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        kind TEXT NOT NULL CHECK(kind IN ('merge','restore')),
        proposal_id TEXT NOT NULL,
        action TEXT NOT NULL CHECK(action IN ('accepted','rejected',
            'restored','restore_rejected')),
        reason TEXT NOT NULL,
        merge_group_id TEXT REFERENCES merge_group(id),
        reviewed_head_id TEXT NOT NULL REFERENCES revision(id),
        reviewed_generation INTEGER NOT NULL,
        decided_at TEXT NOT NULL)""")
    db.execute("CREATE INDEX IF NOT EXISTS merge_proposal_queue "
               "ON merge_proposal(case_id, status, created_at)")
    db.execute("CREATE INDEX IF NOT EXISTS merge_group_case "
               "ON merge_group(case_id, status)")


def _head(db: sqlite3.Connection, case_id: str) -> sqlite3.Row:
    row = db.execute("""SELECT c.head_revision_id, c.queue_generation
        FROM casefile AS c WHERE c.id = ?""", (case_id,)).fetchone()
    if row is None:
        raise KeyError(case_id)
    return row


def _item(db: sqlite3.Connection, case_id: str, item_id: str) -> sqlite3.Row:
    row = db.execute("""SELECT id, case_id, source, raw_json
        FROM finding_raw WHERE id=? AND case_id=?""", (item_id, case_id)).fetchone()
    if row is None:
        raise KeyError(item_id)
    return row


def _payload(row: sqlite3.Row) -> dict[str, Any]:
    payload = json.loads(row["raw_json"])
    if not isinstance(payload, dict):
        raise ValueError("finding payload is not an object")
    return payload


def _asset(payload: dict[str, Any]) -> str:
    """The item's asset (endpoint first, then asset) or '' when absent."""
    for key in ("endpoint", "asset"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _evidence(db: sqlite3.Connection, case_id: str,
              row: sqlite3.Row) -> dict[str, Any]:
    """The original artifact holding this item, with its sha256."""
    source = row["source"]
    artifact_id: str | None = None
    if source.startswith("websec-json:"):
        import_id = source.split(":", 1)[1]
        found = db.execute("""SELECT raw_artifact_id FROM report_import
            WHERE id=? AND case_id=?""", (import_id, case_id)).fetchone()
        if found is not None:
            artifact_id = found["raw_artifact_id"]
    evidence: dict[str, Any] = {"source": source, "artifact_id": artifact_id}
    if artifact_id is not None:
        digest = db.execute("""SELECT c.sha256 FROM artifact AS a
            JOIN artifact_content AS c ON c.id = a.content_id
            WHERE a.id=? AND a.case_id=?""", (artifact_id, case_id)).fetchone()
        if digest is not None:
            evidence["sha256"] = digest["sha256"]
    return evidence


def compare(db: sqlite3.Connection, case_id: str,
            item_a_id: str, item_b_id: str) -> dict[str, Any]:
    """Pure read: sources, matching points, differing points, both evidences."""
    _head(db, case_id)
    row_a = _item(db, case_id, item_a_id)
    row_b = _item(db, case_id, item_b_id)
    payload_a = _payload(row_a)
    payload_b = _payload(row_b)
    similarity: dict[str, Any] = {}
    differences: dict[str, Any] = {}
    for key in COMPARE_KEYS:
        in_a, in_b = key in payload_a, key in payload_b
        if in_a and in_b:
            if payload_a[key] == payload_b[key]:
                similarity[key] = payload_a[key]
            else:
                differences[key] = {"a": payload_a[key], "b": payload_b[key]}
        elif in_a or in_b:
            # Present on one side only is itself a difference (F05: the
            # reviewer must see every differing point); null marks the
            # side where the field is absent.
            differences[key] = {"a": payload_a[key] if in_a else None,
                                "b": payload_b[key] if in_b else None}
    return {
        "case_id": case_id,
        "items": [
            {"id": row_a["id"], "asset": _asset(payload_a),
             "evidence": _evidence(db, case_id, row_a)},
            {"id": row_b["id"], "asset": _asset(payload_b),
             "evidence": _evidence(db, case_id, row_b)},
        ],
        "same": similarity,
        "different": differences,
        "assets_match": _asset(payload_a) == _asset(payload_b) and bool(_asset(payload_a)),
    }


def _active_group_with_item(db: sqlite3.Connection, case_id: str,
                            item_id: str) -> sqlite3.Row | None:
    for row in db.execute("""SELECT * FROM merge_group
        WHERE case_id=? AND status='merged'""", (case_id,)):
        if item_id in json.loads(row["members_json"]):
            return row
    return None


def propose(db: sqlite3.Connection, case_id: str,
            item_a_id: str, item_b_id: str) -> dict[str, Any]:
    """Queue a merge proposal with its computed explanation. No state yet."""
    head = _head(db, case_id)
    if item_a_id == item_b_id:
        raise ValueError("a finding cannot be merged with itself")
    row_a = _item(db, case_id, item_a_id)
    row_b = _item(db, case_id, item_b_id)
    asset_a = _asset(_payload(row_a))
    asset_b = _asset(_payload(row_b))
    if not asset_a or not asset_b:
        # Fail closed: an item with no usable asset cannot be proven to share
        # one, so the proposal is refused instead of merged on faith.
        raise ValueError("asset unknown: an item is missing a usable "
                         "endpoint/asset field; cannot verify the items "
                         "share an asset")
    if asset_a != asset_b:
        raise ValueError(
            f"items live on different assets ({asset_a!r} vs {asset_b!r}): "
            "they cannot be merged")
    for row in db.execute("""SELECT id FROM merge_proposal
        WHERE case_id=? AND status='pending' AND ((item_a_id=? AND item_b_id=?)
            OR (item_a_id=? AND item_b_id=?))""",
        (case_id, item_a_id, item_b_id, item_b_id, item_a_id)):
        raise ValueError("a pending merge proposal already covers these items")
    for item_id in (item_a_id, item_b_id):
        if _active_group_with_item(db, case_id, item_id) is not None:
            raise ValueError(f"item {item_id} is already in an active merge group")
    view = compare(db, case_id, item_a_id, item_b_id)
    proposal_id = str(uuid4())
    db.execute("""INSERT INTO merge_proposal
        (id, case_id, item_a_id, item_b_id, similarity_json, differences_json,
         status, created_at) VALUES (?,?,?,?,?,?, 'pending', ?)""",
        (proposal_id, case_id, item_a_id, item_b_id,
         json.dumps(view["same"], ensure_ascii=False, sort_keys=True),
         json.dumps(view["different"], ensure_ascii=False, sort_keys=True),
         _now()))
    db.execute("UPDATE casefile SET queue_generation=queue_generation+1 WHERE id=?",
               (case_id,))
    db.execute("DELETE FROM merge_token WHERE case_id=?", (case_id,))
    return {"id": proposal_id, "case_id": case_id, "status": "pending",
            "items": [item_a_id, item_b_id],
            "same": view["same"], "different": view["different"],
            "queue_generation": head["queue_generation"] + 1}


def propose_restore(db: sqlite3.Connection, case_id: str,
                    merge_group_id: str) -> dict[str, Any]:
    """Queue a restore proposal for an active merge group. No state yet."""
    head = _head(db, case_id)
    group = db.execute("SELECT * FROM merge_group WHERE id=? AND case_id=?",
                       (merge_group_id, case_id)).fetchone()
    if group is None:
        raise KeyError(merge_group_id)
    if group["status"] != "merged":
        raise ValueError("this merge group was already restored")
    pending = db.execute("""SELECT id FROM restore_proposal
        WHERE case_id=? AND merge_group_id=? AND status='pending'""",
        (case_id, merge_group_id)).fetchone()
    if pending is not None:
        raise ValueError("a pending restore proposal already covers this group")
    proposal_id = str(uuid4())
    db.execute("""INSERT INTO restore_proposal
        (id, case_id, merge_group_id, status, created_at)
        VALUES (?,?,?,'pending',?)""",
        (proposal_id, case_id, merge_group_id, _now()))
    db.execute("UPDATE casefile SET queue_generation=queue_generation+1 WHERE id=?",
               (case_id,))
    db.execute("DELETE FROM merge_token WHERE case_id=?", (case_id,))
    return {"id": proposal_id, "case_id": case_id, "status": "pending",
            "kind": "restore", "merge_group_id": merge_group_id,
            "members": json.loads(group["members_json"]),
            "queue_generation": head["queue_generation"] + 1}


def _take_token(db: sqlite3.Connection, case_id: str, kind: str,
                proposal_id: str, token: str) -> None:
    head = _head(db, case_id)
    stored = db.execute("""SELECT head_revision_id, queue_generation
        FROM merge_token WHERE token=? AND case_id=? AND kind=? AND proposal_id=?""",
        (token, case_id, kind, proposal_id)).fetchone()
    if stored is None or stored["head_revision_id"] != head["head_revision_id"] or \
            stored["queue_generation"] != head["queue_generation"]:
        raise ValueError("stale or invalid review token")
    db.execute("DELETE FROM merge_token WHERE token=?", (token,))


def _diff_and_token(db: sqlite3.Connection, case_id: str, kind: str,
                    proposal_id: str) -> dict[str, Any]:
    head = _head(db, case_id)
    if kind == "merge":
        row = db.execute("""SELECT * FROM merge_proposal
            WHERE id=? AND case_id=? AND status='pending'""",
            (proposal_id, case_id)).fetchone()
        if row is None:
            raise KeyError(proposal_id)
        view = {
            "kind": "merge",
            "before": {"items": [row["item_a_id"], row["item_b_id"]], "group": None},
            "after": {"items": [row["item_a_id"], row["item_b_id"]],
                      "group": {"primary": row["item_a_id"],
                                "members": [row["item_a_id"], row["item_b_id"]]}},
            "same": json.loads(row["similarity_json"]),
            "different": json.loads(row["differences_json"]),
        }
    else:
        row = db.execute("""SELECT * FROM restore_proposal
            WHERE id=? AND case_id=? AND status='pending'""",
            (proposal_id, case_id)).fetchone()
        if row is None:
            raise KeyError(proposal_id)
        group = db.execute("SELECT * FROM merge_group WHERE id=? AND case_id=?",
                           (row["merge_group_id"], case_id)).fetchone()
        if group is None:
            raise KeyError(row["merge_group_id"])
        members = json.loads(group["members_json"])
        view = {
            "kind": "restore",
            "before": {"group": {"id": group["id"], "status": group["status"],
                                 "members": members}},
            "after": {"group": {"id": group["id"], "status": "restored",
                                "members": members}},
            "members": members,
        }
    token = str(uuid4())
    db.execute("""INSERT INTO merge_token
        (token,case_id,kind,proposal_id,head_revision_id,queue_generation,created_at)
        VALUES (?,?,?,?,?,?,?)""",
        (token, case_id, kind, proposal_id, head["head_revision_id"],
         head["queue_generation"], _now()))
    view["review_token"] = token
    view["head_revision_id"] = head["head_revision_id"]
    view["queue_generation"] = head["queue_generation"]
    return view


def diff(db: sqlite3.Connection, case_id: str, proposal_id: str) -> dict[str, Any]:
    """Preview a pending merge proposal and bind a one-shot review token."""
    return _diff_and_token(db, case_id, "merge", proposal_id)


def restore_diff(db: sqlite3.Connection, case_id: str,
                 proposal_id: str) -> dict[str, Any]:
    """Preview a pending restore proposal and bind a one-shot review token."""
    return _diff_and_token(db, case_id, "restore", proposal_id)


def _record_decision(db: sqlite3.Connection, case_id: str, kind: str,
                     proposal_id: str, action: str, reason: str,
                     merge_group_id: str | None) -> dict[str, Any]:
    head = _head(db, case_id)
    db.execute("""INSERT INTO merge_decision
        (id,case_id,kind,proposal_id,action,reason,merge_group_id,
         reviewed_head_id,reviewed_generation,decided_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (str(uuid4()), case_id, kind, proposal_id, action, reason, merge_group_id,
         head["head_revision_id"], head["queue_generation"], _now()))
    db.execute("UPDATE casefile SET queue_generation=queue_generation+1 WHERE id=?",
               (case_id,))
    db.execute("DELETE FROM merge_token WHERE case_id=?", (case_id,))
    return {"action": action, "case_id": case_id, "proposal_id": proposal_id,
            "merge_group_id": merge_group_id,
            "queue_generation": head["queue_generation"] + 1}


def accept(db: sqlite3.Connection, case_id: str, proposal_id: str, token: str,
           reason: str) -> dict[str, Any]:
    """Consume a merge-preview token and apply the group (both items stay)."""
    if not (reason or "").strip():
        raise ValueError("decision reason is required")
    _take_token(db, case_id, "merge", proposal_id, token)
    row = db.execute("""SELECT * FROM merge_proposal
        WHERE id=? AND case_id=? AND status='pending'""",
        (proposal_id, case_id)).fetchone()
    if row is None:
        raise ValueError("proposal is no longer pending")
    item_a_id, item_b_id = row["item_a_id"], row["item_b_id"]
    # Re-check the asset rule at apply time: the items are the originals.
    asset_a = _asset(_payload(_item(db, case_id, item_a_id)))
    asset_b = _asset(_payload(_item(db, case_id, item_b_id)))
    if not asset_a or not asset_b or asset_a != asset_b:
        raise ValueError("items do not share a known identical asset")
    for item_id in (item_a_id, item_b_id):
        if _active_group_with_item(db, case_id, item_id) is not None:
            raise ValueError(f"item {item_id} is already in an active merge group")
    members = [item_a_id, item_b_id]
    group_id = str(uuid4())
    db.execute("""INSERT INTO merge_group
        (id,case_id,primary_item_id,members_json,status,created_at)
        VALUES (?,?,?,?, 'merged', ?)""",
        (group_id, case_id, item_a_id, json.dumps(members), _now()))
    db.execute("UPDATE merge_proposal SET status='accepted', decided_at=? WHERE id=?",
               (_now(), proposal_id))
    return _record_decision(db, case_id, "merge", proposal_id, "accepted",
                            reason, group_id)


def reject(db: sqlite3.Connection, case_id: str, proposal_id: str, token: str,
           reason: str) -> dict[str, Any]:
    """Consume a merge-preview token and decline without touching state."""
    if not (reason or "").strip():
        raise ValueError("decision reason is required")
    _take_token(db, case_id, "merge", proposal_id, token)
    row = db.execute("""SELECT id FROM merge_proposal
        WHERE id=? AND case_id=? AND status='pending'""",
        (proposal_id, case_id)).fetchone()
    if row is None:
        raise ValueError("proposal is no longer pending")
    db.execute("UPDATE merge_proposal SET status='rejected', decided_at=? WHERE id=?",
               (_now(), proposal_id))
    return _record_decision(db, case_id, "merge", proposal_id, "rejected",
                            reason, None)


def accept_restore(db: sqlite3.Connection, case_id: str, proposal_id: str,
                   token: str, reason: str) -> dict[str, Any]:
    """Consume a restore-preview token and dissolve the group.

    Both items re-open with their original source link: merging never
    touched them, so restore only flips the group status and records the
    decision — the originals and their evidence hashes are untouched.
    """
    if not (reason or "").strip():
        raise ValueError("decision reason is required")
    _take_token(db, case_id, "restore", proposal_id, token)
    row = db.execute("""SELECT * FROM restore_proposal
        WHERE id=? AND case_id=? AND status='pending'""",
        (proposal_id, case_id)).fetchone()
    if row is None:
        raise ValueError("proposal is no longer pending")
    group = db.execute("SELECT * FROM merge_group WHERE id=? AND case_id=?",
                       (row["merge_group_id"], case_id)).fetchone()
    if group is None or group["status"] != "merged":
        raise ValueError("this merge group is no longer active")
    db.execute("UPDATE merge_group SET status='restored', restored_at=? WHERE id=?",
               (_now(), group["id"]))
    db.execute("UPDATE restore_proposal SET status='accepted', decided_at=? WHERE id=?",
               (_now(), proposal_id))
    return _record_decision(db, case_id, "restore", proposal_id, "restored",
                            reason, group["id"])


def reject_restore(db: sqlite3.Connection, case_id: str, proposal_id: str,
                   token: str, reason: str) -> dict[str, Any]:
    """Consume a restore-preview token and keep the group merged."""
    if not (reason or "").strip():
        raise ValueError("decision reason is required")
    _take_token(db, case_id, "restore", proposal_id, token)
    row = db.execute("""SELECT * FROM restore_proposal
        WHERE id=? AND case_id=? AND status='pending'""",
        (proposal_id, case_id)).fetchone()
    if row is None:
        raise ValueError("proposal is no longer pending")
    db.execute("UPDATE restore_proposal SET status='rejected', decided_at=? WHERE id=?",
               (_now(), proposal_id))
    return _record_decision(db, case_id, "restore", proposal_id, "restore_rejected",
                            reason, row["merge_group_id"])


def list_state(db: sqlite3.Connection, case_id: str) -> dict[str, Any]:
    """Pending proposals, all merge groups, and the currently merged items."""
    _head(db, case_id)
    groups = [dict(row) | {"members": json.loads(row["members_json"])}
              for row in db.execute("""SELECT * FROM merge_group
                  WHERE case_id=? ORDER BY created_at, id""", (case_id,))]
    merged_items = sorted({item for g in groups if g["status"] == "merged"
                           for item in g["members"]})
    pending_merge = [dict(row) | {"same": json.loads(row["similarity_json"]),
                                  "different": json.loads(row["differences_json"])}
                     for row in db.execute("""SELECT * FROM merge_proposal
                         WHERE case_id=? AND status='pending'
                         ORDER BY created_at, id""", (case_id,))]
    pending_restore = [dict(row) for row in db.execute("""SELECT * FROM restore_proposal
                         WHERE case_id=? AND status='pending'
                         ORDER BY created_at, id""", (case_id,))]
    return {"case_id": case_id, "pending_merge": pending_merge,
            "pending_restore": pending_restore, "groups": groups,
            "merged_items": merged_items}


def show_group(db: sqlite3.Connection, case_id: str,
               merge_group_id: str) -> dict[str, Any]:
    """One merge group with its full decision history (merge and restore)."""
    _head(db, case_id)
    group = db.execute("SELECT * FROM merge_group WHERE id=? AND case_id=?",
                       (merge_group_id, case_id)).fetchone()
    if group is None:
        raise KeyError(merge_group_id)
    history = [dict(row) for row in db.execute("""SELECT * FROM merge_decision
        WHERE case_id=? AND merge_group_id=? ORDER BY decided_at, id""",
        (case_id, merge_group_id))]
    return dict(group) | {"members": json.loads(group["members_json"]),
                          "history": history}
