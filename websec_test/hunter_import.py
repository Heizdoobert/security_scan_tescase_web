"""Read-only reconciliation of the CVE Hunter source database into a case.

Opens hunter.db read-only, reads a consistent snapshot in one source
transaction, stores each logical row as a source_snapshot, tracks presence
transitions (including A -> B -> A absence events) in source_state, and
queues at most one pending hunter_proposal per changed logical key. The
source is never written.
"""

from datetime import datetime, timezone
import hashlib
import json
import sqlite3
from pathlib import Path
from uuid import uuid4

#: Tables this importer understands mapped to their logical-key columns.
SUPPORTED_TABLES = {
    "findings": ("site", "cve_id", "matched_tech"),
    "fingerprints": ("site", "tech"),
    "assess_runs": ("site", "check_id"),
}


class HunterSourceError(RuntimeError):
    """Source database missing or schema not supported by this importer."""


def create_schema(db: sqlite3.Connection) -> None:
    """Extend a v4 case database within the caller's migration transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS source_snapshot (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        source_instance TEXT NOT NULL,
        table_name TEXT NOT NULL,
        logical_key TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        raw_json TEXT NOT NULL,
        seen_at TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS source_state (
        source_instance TEXT NOT NULL,
        table_name TEXT NOT NULL,
        logical_key TEXT NOT NULL,
        last_snapshot_id TEXT NOT NULL REFERENCES source_snapshot(id),
        present INTEGER NOT NULL,
        PRIMARY KEY (source_instance, table_name, logical_key)
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS hunter_proposal (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES casefile(id),
        source_instance TEXT NOT NULL,
        table_name TEXT NOT NULL,
        logical_key TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'resolved')),
        created_at TEXT NOT NULL,
        UNIQUE(source_instance, table_name, logical_key, content_hash)
    )""")
    db.execute("CREATE INDEX IF NOT EXISTS source_snapshot_case "
               "ON source_snapshot(case_id, table_name, seen_at)")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _open_readonly(path: Path) -> sqlite3.Connection:
    if not path.exists():
        raise HunterSourceError(f"hunter source not found: {path}")
    db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return db


def _source_instance(path: Path) -> str:
    return hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:16]


def _validate_schema(src: sqlite3.Connection) -> None:
    tables = {row[0] for row in src.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    missing = [name for name in SUPPORTED_TABLES if name not in tables]
    if missing:
        raise HunterSourceError(f"hunter source missing tables: {missing}")
    for table, key_columns in SUPPORTED_TABLES.items():
        columns = {row[1] for row in src.execute(f"PRAGMA table_info({table})")}
        absent = [col for col in key_columns if col not in columns]
        if absent:
            raise HunterSourceError(
                f"hunter table {table} missing key columns: {absent}")


def _read_rows(src: sqlite3.Connection, table: str) -> list[dict]:
    key_columns = SUPPORTED_TABLES[table]
    rows = src.execute(f"SELECT * FROM {table}").fetchall()
    out = []
    for row in rows:
        data = dict(row)
        key = "|".join(str(data.get(col, "")) for col in key_columns)
        out.append({"table": table, "key": key, "data": data})
    return out


def sync_hunter(db: sqlite3.Connection, case_id: str, hunter_path: Path) -> dict:
    """Reconcile the Hunter source into the case. Caller holds a write transaction.

    Raises HunterSourceError when the source is missing or its schema is
    unsupported; the caller's transaction then rolls back and the source is
    never written.
    """
    if db.execute("SELECT 1 FROM casefile WHERE id=?", (case_id,)).fetchone() is None:
        raise KeyError(case_id)
    source_instance = _source_instance(hunter_path)
    src = _open_readonly(hunter_path)
    try:
        _validate_schema(src)
        # One consistent source read transaction for the whole snapshot.
        src.execute("BEGIN")
        snapshots = 0
        absent_events = 0
        proposals_queued = 0
        for table in sorted(SUPPORTED_TABLES):
            entries = _read_rows(src, table)
            seen_keys = set()
            for entry in entries:
                seen_keys.add(entry["key"])
                raw = json.dumps(entry["data"], ensure_ascii=False, sort_keys=True,
                                 default=str)
                content_hash = hashlib.sha256(raw.encode()).hexdigest()
                snapshot_id = str(uuid4())
                seen_at = _utc_now()
                db.execute("""INSERT INTO source_snapshot
                    (id, case_id, source_instance, table_name, logical_key,
                     content_hash, raw_json, seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                           (snapshot_id, case_id, source_instance, table,
                            entry["key"], content_hash, raw, seen_at))
                snapshots += 1
                prev = db.execute("""SELECT present FROM source_state
                    WHERE source_instance=? AND table_name=? AND logical_key=?""",
                                  (source_instance, table, entry["key"])).fetchone()
                # Queue only when the row is new or its content changed, and
                # no pending proposal already covers this exact content.
                changed = prev is None or prev["present"] == 0
                already_pending = db.execute("""SELECT 1 FROM hunter_proposal
                    WHERE source_instance=? AND table_name=? AND logical_key=?
                      AND content_hash=? AND status='pending' LIMIT 1""",
                                             (source_instance, table, entry["key"],
                                              content_hash)).fetchone()
                if table == "findings" and entry["data"].get("status") == "kept" \
                        and (changed or already_pending is None) and not already_pending:
                    proposal_id = str(uuid4())
                    db.execute("""INSERT INTO hunter_proposal
                        (id, case_id, source_instance, table_name, logical_key,
                         content_hash, status, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)""",
                               (proposal_id, case_id, source_instance, table,
                                entry["key"], content_hash, seen_at))
                    proposals_queued += 1
                db.execute("""INSERT INTO source_state
                    (source_instance, table_name, logical_key, last_snapshot_id, present)
                    VALUES (?, ?, ?, ?, 1)
                    ON CONFLICT(source_instance, table_name, logical_key)
                    DO UPDATE SET last_snapshot_id=excluded.last_snapshot_id, present=1""",
                           (source_instance, table, entry["key"], snapshot_id))
            # Rows absent from this read: mark absent, keep the last snapshot.
            for row in db.execute("""SELECT logical_key FROM source_state
                WHERE source_instance=? AND table_name=?""",
                                  (source_instance, table)).fetchall():
                if row["logical_key"] not in seen_keys:
                    absent_events += 1
                    db.execute("""UPDATE source_state SET present=0
                        WHERE source_instance=? AND table_name=? AND logical_key=?""",
                               (source_instance, table, row["logical_key"]))
        src.rollback()  # close the read transaction; nothing was written
        return {"status": "ok", "snapshots": snapshots,
                "absent_events": absent_events,
                "proposals_queued": proposals_queued,
                "source_instance": source_instance}
    finally:
        src.close()
