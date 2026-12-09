"""Read-only reconciliation of the CVE Hunter source database into a case.

Opens hunter.db read-only, reads a consistent snapshot in one source
transaction, stores each logical row as a source_snapshot, tracks presence
transitions (including A -> B -> A absence events) in source_state, and
queues at most one pending hunter_proposal per logical key per case. The
source is never written.

Logical keys are JSON-encoded tuples (collision-free for untrusted source
data). hunter_proposal is keyed (case_id, source_instance, table_name,
logical_key): one row per key, content_hash updated on change, so resolving
a proposal never bricks later syncs.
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
        case_id TEXT NOT NULL REFERENCES casefile(id),
        source_instance TEXT NOT NULL,
        table_name TEXT NOT NULL,
        logical_key TEXT NOT NULL,
        last_snapshot_id TEXT NOT NULL REFERENCES source_snapshot(id),
        present INTEGER NOT NULL,
        PRIMARY KEY (case_id, source_instance, table_name, logical_key)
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
        UNIQUE(case_id, source_instance, table_name, logical_key)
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


def validate_source(hunter_path: Path) -> None:
    """Raise HunterSourceError when the source is missing or unsupported.

    Called before any case-DB migration so a bad source cannot leave the
    live database upgraded past its previous version.
    """
    src = _open_readonly(hunter_path)
    try:
        _validate_schema(src)
    finally:
        src.close()


def _source_instance(path: Path) -> str:
    return hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:16]


def _logical_key(data: dict, key_columns: tuple[str, ...]) -> str:
    # JSON-encoded tuple: collision-free even when source values contain
    # the old delimiter characters.
    return json.dumps([str(data.get(col, "")) for col in key_columns],
                      ensure_ascii=False, separators=(",", ":"))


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
        out.append({"table": table, "key": _logical_key(data, key_columns),
                    "data": data})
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
                    WHERE case_id=? AND source_instance=? AND table_name=?
                      AND logical_key=?""",
                                  (case_id, source_instance, table, entry["key"])).fetchone()
                reappearance = prev is None or prev["present"] == 0
                if table == "findings" and entry["data"].get("status") == "kept":
                    # One proposal row per key: queue on first sight or
                    # reappearance; refresh content_hash when it changes.
                    existing = db.execute("""SELECT id, content_hash, status
                        FROM hunter_proposal
                        WHERE case_id=? AND source_instance=? AND table_name=?
                          AND logical_key=?""",
                                          (case_id, source_instance, table,
                                           entry["key"])).fetchone()
                    if existing is None:
                        db.execute("""INSERT INTO hunter_proposal
                            (id, case_id, source_instance, table_name, logical_key,
                             content_hash, status, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)""",
                                   (str(uuid4()), case_id, source_instance, table,
                                    entry["key"], content_hash, seen_at))
                        proposals_queued += 1
                    elif existing["status"] == "pending" and \
                            existing["content_hash"] != content_hash:
                        db.execute("""UPDATE hunter_proposal SET content_hash=?
                            WHERE id=?""", (content_hash, existing["id"]))
                        proposals_queued += 1
                db.execute("""INSERT INTO source_state
                    (case_id, source_instance, table_name, logical_key,
                     last_snapshot_id, present)
                    VALUES (?, ?, ?, ?, ?, 1)
                    ON CONFLICT(case_id, source_instance, table_name, logical_key)
                    DO UPDATE SET last_snapshot_id=excluded.last_snapshot_id,
                                  present=1""",
                           (case_id, source_instance, table, entry["key"],
                            snapshot_id))
            # Rows absent from this read: mark absent (only on a 1->0
            # transition), keep the last snapshot.
            for row in db.execute("""SELECT logical_key FROM source_state
                WHERE case_id=? AND source_instance=? AND table_name=?
                  AND present=1""",
                                  (case_id, source_instance, table)).fetchall():
                if row["logical_key"] not in seen_keys:
                    absent_events += 1
                    db.execute("""UPDATE source_state SET present=0
                        WHERE case_id=? AND source_instance=? AND table_name=?
                          AND logical_key=?""",
                               (case_id, source_instance, table, row["logical_key"]))
        src.rollback()  # close the read transaction; nothing was written
        return {"status": "ok", "snapshots": snapshots,
                "absent_events": absent_events,
                "proposals_queued": proposals_queued,
                "source_instance": source_instance}
    finally:
        src.close()
