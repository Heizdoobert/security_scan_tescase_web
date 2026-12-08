"""Immutable original evidence stored in bounded SQLite chunks."""

from datetime import datetime, timezone
from hashlib import sha256
import sqlite3
from typing import BinaryIO
from uuid import uuid4


CHUNK_BYTES = 4 * 1024 * 1024
CASE_QUOTA_BYTES = 10_000_000_000
ARTIFACT_KINDS = frozenset({"image", "log", "http", "note"})


def create_schema(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS artifact_content (
            id TEXT PRIMARY KEY,
            sha256 TEXT UNIQUE,
            byte_count INTEGER NOT NULL CHECK (byte_count >= 0)
        )""")
    db.execute("""CREATE TABLE IF NOT EXISTS artifact_chunk (
            content_id TEXT NOT NULL REFERENCES artifact_content(id) ON DELETE CASCADE,
            seq INTEGER NOT NULL,
            bytes BLOB NOT NULL,
            PRIMARY KEY (content_id, seq)
        )""")
    db.execute("""CREATE TABLE IF NOT EXISTS artifact (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES casefile(id),
            content_id TEXT NOT NULL REFERENCES artifact_content(id),
            kind TEXT NOT NULL,
            source TEXT NOT NULL,
            author TEXT NOT NULL,
            observed_at TEXT,
            imported_at TEXT NOT NULL
        )""")
    db.execute("CREATE INDEX IF NOT EXISTS artifact_case_content ON artifact(case_id, content_id)")


def _metadata(db: sqlite3.Connection, case_id: str, artifact_id: str) -> dict:
    row = db.execute("""
        SELECT a.id, a.case_id, a.kind, a.source, a.author, a.observed_at,
               a.imported_at, c.sha256, c.byte_count, c.id AS content_id
        FROM artifact AS a JOIN artifact_content AS c ON c.id = a.content_id
        WHERE a.case_id = ? AND a.id = ?
    """, (case_id, artifact_id)).fetchone()
    if row is None:
        raise KeyError(artifact_id)
    return dict(row)


def _verify_content(db: sqlite3.Connection, content_id: str, expected_hash: str,
                    expected_size: int) -> None:
    digest = sha256()
    size = 0
    next_seq = 0
    for seq, chunk in db.execute(
        "SELECT seq, bytes FROM artifact_chunk WHERE content_id = ? ORDER BY seq",
        (content_id,),
    ):
        if seq != next_seq or len(chunk) > CHUNK_BYTES:
            raise ValueError("artifact chunks are incomplete or oversized")
        digest.update(chunk)
        size += len(chunk)
        next_seq += 1
    if next_seq == 0 or size != expected_size or digest.hexdigest() != expected_hash:
        raise ValueError("artifact content failed integrity check")


def add_artifact(db: sqlite3.Connection, case_id: str, stream: BinaryIO, kind: str,
                 source: str, author: str, observed_at: str | None) -> dict:
    """Import one original; caller holds a write transaction and rolls back errors."""
    if db.execute("SELECT 1 FROM casefile WHERE id = ?", (case_id,)).fetchone() is None:
        raise KeyError(case_id)
    if kind not in ARTIFACT_KINDS:
        raise ValueError("unsupported artifact kind")
    if not source.strip() or not author.strip():
        raise ValueError("artifact source and author are required")
    observed_utc = None
    if observed_at is not None:
        observed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
        if observed.tzinfo is None or observed.utcoffset() is None:
            raise ValueError("observed_at must include a UTC offset")
        observed_utc = observed.astimezone(timezone.utc).isoformat()

    content_id = str(uuid4())
    db.execute("INSERT INTO artifact_content (id, byte_count) VALUES (?, 0)", (content_id,))
    digest = sha256()
    byte_count = 0
    seq = 0
    while True:
        chunk = stream.read(CHUNK_BYTES)
        if not isinstance(chunk, bytes):
            raise TypeError("artifact stream must return bytes")
        if len(chunk) > CHUNK_BYTES:
            raise ValueError("artifact stream returned an oversized chunk")
        if not chunk and seq:
            break
        digest.update(chunk)
        byte_count += len(chunk)
        if byte_count > CASE_QUOTA_BYTES:
            raise ValueError("artifact exceeds case quota")
        db.execute("INSERT INTO artifact_chunk (content_id, seq, bytes) VALUES (?, ?, ?)",
                   (content_id, seq, chunk))
        seq += 1
        if not chunk:
            break

    content_hash = digest.hexdigest()
    existing = db.execute("SELECT id, byte_count FROM artifact_content WHERE sha256 = ?",
                          (content_hash,)).fetchone()
    if existing is not None:
        if existing[1] != byte_count:
            raise ValueError("artifact hash collision")
        db.execute("DELETE FROM artifact_content WHERE id = ?", (content_id,))
        content_id = existing[0]
    else:
        db.execute("UPDATE artifact_content SET sha256 = ?, byte_count = ? WHERE id = ?",
                   (content_hash, byte_count, content_id))

    used = db.execute("""
        SELECT COALESCE(SUM(byte_count), 0) FROM artifact_content
        WHERE id IN (SELECT content_id FROM artifact WHERE case_id = ?)
    """, (case_id,)).fetchone()[0]
    present = db.execute("SELECT 1 FROM artifact WHERE case_id = ? AND content_id = ? LIMIT 1",
                         (case_id, content_id)).fetchone()
    if present is None and used + byte_count > CASE_QUOTA_BYTES:
        raise ValueError("case evidence quota exceeded")
    _verify_content(db, content_id, content_hash, byte_count)

    artifact_id = str(uuid4())
    db.execute("""
        INSERT INTO artifact (id, case_id, content_id, kind, source, author,
                              observed_at, imported_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (artifact_id, case_id, content_id, kind, source, author, observed_utc,
          datetime.now(timezone.utc).isoformat()))
    return _metadata(db, case_id, artifact_id)


def get_artifact(db: sqlite3.Connection, case_id: str, artifact_id: str) -> dict:
    """Return provenance and content identity without loading original bytes."""
    return _metadata(db, case_id, artifact_id)


def write_artifact(db: sqlite3.Connection, case_id: str, artifact_id: str,
                   stream: BinaryIO) -> None:
    """Write an original to a binary stream, checking its stored checksum."""
    item = _metadata(db, case_id, artifact_id)
    digest = sha256()
    size = 0
    next_seq = 0
    for seq, chunk in db.execute(
        "SELECT seq, bytes FROM artifact_chunk WHERE content_id = ? ORDER BY seq",
        (item["content_id"],),
    ):
        if seq != next_seq or len(chunk) > CHUNK_BYTES:
            raise ValueError("artifact chunks are incomplete or oversized")
        written = stream.write(chunk)
        if written != len(chunk):
            raise OSError("short artifact write")
        digest.update(chunk)
        size += len(chunk)
        next_seq += 1
    if next_seq == 0 or size != item["byte_count"] or digest.hexdigest() != item["sha256"]:
        raise ValueError("artifact content failed integrity check")
