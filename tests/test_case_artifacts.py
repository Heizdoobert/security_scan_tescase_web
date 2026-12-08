import io
import sqlite3
from typing import Iterator

import pytest

from websec_test import artifacts


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("CREATE TABLE casefile (id TEXT PRIMARY KEY)")
    connection.executemany("INSERT INTO casefile (id) VALUES (?)", [("one",), ("two",)])
    artifacts.create_schema(connection)
    connection.commit()
    yield connection
    connection.close()


def test_original_roundtrip_and_independent_provenance(db: sqlite3.Connection,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(artifacts, "CHUNK_BYTES", 3)
    with db:
        first = artifacts.add_artifact(db, "one", io.BytesIO(b"abcdefg"), "log", "scanner",
                                       "analyst", "2026-12-08T14:00:00+07:00")
        second = artifacts.add_artifact(db, "one", io.BytesIO(b"abcdefg"), "log", "manual",
                                        "reviewer", None)
        third = artifacts.add_artifact(db, "two", io.BytesIO(b"abcdefg"), "log", "scanner",
                                       "analyst", "2026-12-08T07:00:00Z")
    assert len({first["id"], second["id"], third["id"]}) == 3
    assert first["content_id"] == second["content_id"] == third["content_id"]
    assert first["observed_at"] == "2026-12-08T07:00:00+00:00"
    assert second["observed_at"] is None
    assert second["source"] == "manual"
    assert artifacts.get_artifact(db, "one", first["id"]) == first
    with pytest.raises(KeyError):
        artifacts.get_artifact(db, "two", first["id"])
    output = io.BytesIO()
    artifacts.write_artifact(db, "one", first["id"], output)
    assert output.getvalue() == b"abcdefg"
    assert db.execute("SELECT COUNT(*) FROM artifact_content").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM artifact_chunk").fetchone()[0] == 3


def test_empty_original_and_per_case_unique_quota(db: sqlite3.Connection,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(artifacts, "CASE_QUOTA_BYTES", 5)
    with db:
        first = artifacts.add_artifact(db, "one", io.BytesIO(b"12345"), "http", "capture",
                                       "analyst", None)
        artifacts.add_artifact(db, "one", io.BytesIO(b"12345"), "http", "capture",
                               "analyst", None)
        artifacts.add_artifact(db, "two", io.BytesIO(b"abcde"), "http", "capture",
                               "analyst", None)
        empty = artifacts.add_artifact(db, "one", io.BytesIO(b""), "note", "manual",
                                       "analyst", None)
    assert first["byte_count"] == 5
    assert empty["byte_count"] == 0
    output = io.BytesIO()
    artifacts.write_artifact(db, "one", empty["id"], output)
    assert output.getvalue() == b""
    with pytest.raises(ValueError, match="quota"):
        with db:
            artifacts.add_artifact(db, "one", io.BytesIO(b"x"), "log", "scanner",
                                   "analyst", None)
    assert db.execute("SELECT COUNT(*) FROM artifact WHERE case_id='one'").fetchone()[0] == 3


def test_import_error_rolls_back_chunks(db: sqlite3.Connection) -> None:
    class Interrupted(io.BytesIO):
        def read(self, size: int = -1) -> bytes:
            if self.tell():
                raise OSError("interrupted")
            return super().read(size)

    with pytest.raises(OSError, match="interrupted"):
        with db:
            artifacts.add_artifact(db, "one", Interrupted(b"a" * (artifacts.CHUNK_BYTES + 1)),
                                   "log", "scanner", "analyst", None)
    assert db.execute("SELECT COUNT(*) FROM artifact_content").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM artifact_chunk").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM artifact").fetchone()[0] == 0
    with db:
        item = artifacts.add_artifact(db, "one", io.BytesIO(b"retry"), "log", "scanner",
                                      "analyst", None)
    output = io.BytesIO()
    artifacts.write_artifact(db, "one", item["id"], output)
    assert output.getvalue() == b"retry"


def test_integrity_and_input_validation(db: sqlite3.Connection) -> None:
    with pytest.raises(ValueError, match="offset"):
        with db:
            artifacts.add_artifact(db, "one", io.BytesIO(b"x"), "log", "scanner",
                                   "analyst", "2026-12-08T07:00:00")
    with pytest.raises(ValueError, match="author"):
        with db:
            artifacts.add_artifact(db, "one", io.BytesIO(b"x"), "log", "scanner", " ", None)
    with pytest.raises(ValueError, match="kind"):
        with db:
            artifacts.add_artifact(db, "one", io.BytesIO(b"x"), "binary", "scanner",
                                   "analyst", None)
    with db:
        item = artifacts.add_artifact(db, "one", io.BytesIO(b"original"), "log", "scanner",
                                      "analyst", None)
        db.execute("UPDATE artifact_chunk SET bytes = ? WHERE content_id = ?",
                   (b"tampered", item["content_id"]))
    with pytest.raises(ValueError, match="integrity"):
        artifacts.write_artifact(db, "one", item["id"], io.BytesIO())


def test_schema_creation_rolls_back_with_migration() -> None:
    db = sqlite3.connect(":memory:")
    db.execute("BEGIN IMMEDIATE")
    artifacts.create_schema(db)
    db.rollback()
    assert db.execute("SELECT name FROM sqlite_master WHERE name='artifact'").fetchone() is None
    db.close()
