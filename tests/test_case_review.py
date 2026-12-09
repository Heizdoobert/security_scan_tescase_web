import io
import json
import sqlite3

import pytest

from websec_test import artifacts, review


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
    db.commit()


def _artifact(db: sqlite3.Connection, case_id: str, data: bytes = b"evidence") -> str:
    with db:
        item = artifacts.add_artifact(db, case_id, io.BytesIO(data), "log", "scanner",
                                      "analyst", None)
    return item["id"]


def test_legacy_artifact_queued_and_accept_appends_snapshot(tmp_path) -> None:
    db = _connect(str(tmp_path / "review.db"))
    _prepare(db)
    artifact_id = _artifact(db, "one")
    with db:
        review.create_schema(db)
    queued = review.list_proposals(db, "one")
    assert [item["artifact_id"] for item in queued] == [artifact_id]
    assert db.execute("SELECT head_revision_id FROM casefile WHERE id='one'").fetchone()[0] == "head-one"
    with db:
        preview = review.preview(db, "one", queued[0]["id"])
    assert preview["before"] == {"artifact_ids": []}
    assert preview["after"] == {"artifact_ids": [artifact_id]}
    assert preview["artifact"]["sha256"]
    assert preview["artifact"]["source"] == "scanner"
    with db:
        decision = review.decide(db, "one", queued[0]["id"], preview["review_token"],
                                 True, "verified original")
    assert decision["action"] == "accepted"
    assert decision["revision_id"] != "head-one"
    old = db.execute("SELECT state_json,status FROM revision WHERE id='head-one'").fetchone()
    assert json.loads(old["state_json"]) == {"artifact_ids": []}
    assert old["status"] == "draft"
    new = db.execute("SELECT parent_id,state_json,status FROM revision WHERE id=?",
                     (decision["revision_id"],)).fetchone()
    assert new["parent_id"] == "head-one"
    assert json.loads(new["state_json"]) == {"artifact_ids": [artifact_id]}
    assert new["status"] == "draft"
    assert review.list_proposals(db, "one") == []
    db.close()


def test_new_queue_item_invalidates_preview(tmp_path) -> None:
    db = _connect(str(tmp_path / "review.db"))
    _prepare(db)
    with db:
        review.create_schema(db)
    first = _artifact(db, "one", b"first")
    second = _artifact(db, "one", b"second")
    with db:
        proposal = review.propose_artifact(db, "one", first)
    with db:
        token = review.preview(db, "one", proposal["id"])["review_token"]
    with db:
        review.propose_artifact(db, "one", second)
    with pytest.raises(ValueError, match="token"):
        with db:
            review.decide(db, "one", proposal["id"], token, True, "old preview")
    assert db.execute("SELECT head_revision_id FROM casefile WHERE id='one'").fetchone()[0] == "head-one"
    db.close()


def test_two_sessions_reject_stale_token_and_rejection_preserves_head(tmp_path) -> None:
    path = str(tmp_path / "review.db")
    first_db = _connect(path)
    _prepare(first_db)
    with first_db:
        review.create_schema(first_db)
    artifact_id = _artifact(first_db, "one")
    with first_db:
        proposal = review.propose_artifact(first_db, "one", artifact_id)
    second_db = _connect(path)
    with first_db:
        first_token = review.preview(first_db, "one", proposal["id"])["review_token"]
    with second_db:
        second_token = review.preview(second_db, "one", proposal["id"])["review_token"]
    with first_db:
        decision = review.decide(first_db, "one", proposal["id"], first_token,
                                 False, "not enough context")
    assert decision["revision_id"] is None
    assert decision["head_revision_id"] == "head-one"
    with pytest.raises(ValueError, match="token"):
        with second_db:
            review.decide(second_db, "one", proposal["id"], second_token,
                          True, "stale approval")
    assert first_db.execute("SELECT count(*) FROM decision").fetchone()[0] == 1
    assert first_db.execute("SELECT count(*) FROM revision").fetchone()[0] == 2
    second_db.close()
    first_db.close()


def test_accepted_change_resets_approved_head_to_draft(tmp_path) -> None:
    db = _connect(str(tmp_path / "review.db"))
    _prepare(db)
    with db:
        review.create_schema(db)
        db.execute("UPDATE revision SET status='approved' WHERE id='head-one'")
    artifact_id = _artifact(db, "one")
    with db:
        proposal = review.propose_artifact(db, "one", artifact_id)
        token = review.preview(db, "one", proposal["id"])["review_token"]
        decision = review.decide(db, "one", proposal["id"], token, True, "reviewed")
    assert db.execute("SELECT status FROM revision WHERE id='head-one'").fetchone()[0] == "approved"
    assert db.execute("SELECT status FROM revision WHERE id=?",
                      (decision["revision_id"],)).fetchone()[0] == "draft"
    db.close()


def test_same_case_and_pending_guards(tmp_path) -> None:
    db = _connect(str(tmp_path / "review.db"))
    _prepare(db)
    with db:
        review.create_schema(db)
    artifact_id = _artifact(db, "one")
    with pytest.raises(KeyError):
        with db:
            review.propose_artifact(db, "two", artifact_id)
    with db:
        review.propose_artifact(db, "one", artifact_id)
    with pytest.raises(ValueError, match="pending"):
        with db:
            review.propose_artifact(db, "one", artifact_id)
    db.close()
