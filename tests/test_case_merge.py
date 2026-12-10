"""T8: merge and restore of suspected-duplicate findings (F05 + F08).

Acceptance: same-type items on different assets are never auto-merged; after
approving the merge and then the rollback, every original source is intact
and both decisions are in history; merging and restoring duplicate items
leaves both items' evidence hashes unchanged.
"""
import contextlib
import io
import json
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

import pytest

from websec_test import artifacts, merge, review, websec_import
from websec_test.case_cli import run_case


def _connect(path) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def _prepare_case(db: sqlite3.Connection, case_id: str = "one") -> None:
    db.execute("""CREATE TABLE casefile (id TEXT PRIMARY KEY,
        head_revision_id TEXT NOT NULL, queue_generation INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (id,head_revision_id) REFERENCES revision(case_id,id)
        DEFERRABLE INITIALLY DEFERRED)""")
    db.execute("""CREATE TABLE revision (id TEXT PRIMARY KEY, case_id TEXT NOT NULL
        REFERENCES casefile(id), created_at TEXT NOT NULL, UNIQUE(case_id,id))""")
    db.execute("INSERT INTO casefile (id,head_revision_id) VALUES (?,?)",
               (case_id, "head-" + case_id))
    db.execute("INSERT INTO revision (id,case_id,created_at) VALUES (?,?,?)",
               ("head-" + case_id, case_id, "2026-12-08T00:00:00+00:00"))
    artifacts.create_schema(db)
    review.create_schema(db)
    websec_import.create_schema(db)
    merge.create_schema(db)
    db.commit()


def _case(tmp_path) -> sqlite3.Connection:
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    return db


def _finding(module: str, endpoint: str, severity: str) -> dict:
    return {"module": module, "test_name": "authz", "status": "pass",
            "severity": severity, "endpoint": endpoint,
            "expected": "200", "actual": "200", "recommendation": "none"}


def _import(tmp_path, db: sqlite3.Connection, case_id: str = "one") -> list[str]:
    """Import a report with three same-asset findings plus one same-type
    finding on a different asset; returns the finding ids in order."""
    findings = [
        _finding("api", "https://shop.example.test/api", "low"),
        _finding("api", "https://shop.example.test/api", "high"),
        _finding("api", "https://shop.example.test/api", "medium"),
        _finding("api", "https://other.example.test/api", "low"),
    ]
    report = {"target": "shop.example.test",
              "timestamp": "2026-12-08T09:00:00+00:00", "results": findings}
    path = Path(tmp_path) / f"report-{case_id}.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    with db:
        out = websec_import.import_report(db, case_id, path, "redteam")
    return out["finding_ids"]


def _evidence_sha(db: sqlite3.Connection, case_id: str, item_id: str) -> str:
    return merge.compare(db, case_id, item_id, item_id)["items"][0]["evidence"]["sha256"]


def _raw_bytes(db: sqlite3.Connection, case_id: str, item_id: str) -> str:
    return db.execute("SELECT raw_json FROM finding_raw WHERE id=? AND case_id=?",
                      (item_id, case_id)).fetchone()[0]


def _merged(db, finding_ids, reason="reviewed: same endpoint and request shape"):
    a, b = finding_ids
    with db:
        proposal = merge.propose(db, "one", a, b)
    with db:
        preview = merge.diff(db, "one", proposal["id"])
    with db:
        return merge.accept(db, "one", proposal["id"], preview["review_token"], reason)


def _restored(db, group_id, reason="rollback reviewed: items were distinct"):
    with db:
        proposal = merge.propose_restore(db, "one", group_id)
    with db:
        preview = merge.restore_diff(db, "one", proposal["id"])
    with db:
        return merge.accept_restore(db, "one", proposal["id"], preview["review_token"],
                                    reason)


# --- compare (F05: sources, matching, differing, both evidences) ------------


def test_compare_shows_similarity_difference_and_evidence(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    view = merge.compare(db, "one", f0, f1)
    assert view["assets_match"] is True
    assert view["items"][0]["asset"] == "https://shop.example.test/api"
    assert view["same"]["module"] == "api"
    assert view["same"]["endpoint"] == "https://shop.example.test/api"
    assert view["different"]["severity"] == {"a": "low", "b": "high"}
    for item in view["items"]:
        assert item["evidence"]["sha256"]
        assert item["evidence"]["artifact_id"]
        assert item["evidence"]["source"].startswith("websec-json:")
    db.close()


def test_compare_refuses_cross_case_item(tmp_path) -> None:
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    db.execute("INSERT INTO casefile (id,head_revision_id) VALUES ('other','head-other')")
    db.execute("INSERT INTO revision (id,case_id,created_at) VALUES ('head-other','other',"
               "'2026-12-08T00:00:00+00:00')")
    foreign = _import(tmp_path, db, "other")
    with pytest.raises(KeyError):
        merge.compare(db, "one", "nope", foreign[0])
    db.close()


def test_compare_reports_keys_present_on_one_side_only(tmp_path) -> None:
    """F-DI-02 regression: a field present on one side only is a genuine
    difference (F05 'điểm khác') and must reach the reviewer, not vanish."""
    db = _case(tmp_path)
    full = _finding("api", "https://shop.example.test/api", "low")
    partial = {k: v for k, v in full.items() if k not in ("severity", "expected")}
    report = {"target": "shop.example.test",
              "timestamp": "2026-12-08T09:00:00+00:00",
              "results": [full, partial]}
    path = Path(tmp_path) / "asym.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    with db:
        ids = websec_import.import_report(db, "one", path, "redteam")["finding_ids"]
    view = merge.compare(db, "one", ids[0], ids[1])
    assert view["different"]["severity"] == {"a": "low", "b": None}
    assert view["different"]["expected"] == {"a": "200", "b": None}
    assert "severity" not in view["same"]
    assert view["assets_match"] is True
    db.close()


# --- propose (F05 + the no-cross-asset acceptance) ----------------------------


def test_propose_refuses_unknown_asset(tmp_path) -> None:
    """F-DI-01 regression: the asset guard fails closed — an item with a
    missing, non-string or whitespace-only asset can never be merged, even
    with another item whose asset is equally unknown."""
    db = _case(tmp_path)
    known = _finding("api", "https://shop.example.test/api", "low")
    no_endpoint = {k: v for k, v in known.items() if k != "endpoint"}
    int_endpoint = {**known, "endpoint": 443}
    blank_endpoint = {**known, "endpoint": "   "}
    report = {"target": "shop.example.test",
              "timestamp": "2026-12-08T09:00:00+00:00",
              "results": [known, no_endpoint, int_endpoint, blank_endpoint]}
    path = Path(tmp_path) / "assets.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    with db:
        ids = websec_import.import_report(db, "one", path, "redteam")["finding_ids"]
    for other in ids[1:]:
        with pytest.raises(ValueError, match="asset unknown"):
            with db:
                merge.propose(db, "one", ids[0], other)
    db.close()


def test_propose_refuses_different_assets(tmp_path) -> None:
    """Acceptance: same-type items on different assets are never auto-merged."""
    db = _case(tmp_path)
    f0, _, _, f3 = _import(tmp_path, db)
    with pytest.raises(ValueError, match="different assets"):
        with db:
            merge.propose(db, "one", f0, f3)
    db.close()


def test_propose_refuses_itself_and_unknown(tmp_path) -> None:
    db = _case(tmp_path)
    f0, _, _, _ = _import(tmp_path, db)
    with pytest.raises(ValueError, match="itself"):
        with db:
            merge.propose(db, "one", f0, f0)
    with pytest.raises(KeyError):
        with db:
            merge.propose(db, "one", "nope", f0)
    db.close()


def test_propose_duplicate_pending_rejected(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    with db:
        merge.propose(db, "one", f0, f1)
    with pytest.raises(ValueError, match="already covers"):
        with db:
            merge.propose(db, "one", f1, f0)
    db.close()


def test_propose_refuses_item_in_active_group(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    _merged(db, [f0, f1])
    with pytest.raises(ValueError, match="already in an active merge group"):
        _second_pair_propose(db, f0)
    db.close()


def _second_pair_propose(db, a):
    """Create one more same-asset finding, then pair it with a merged item."""
    row = db.execute("SELECT raw_json FROM finding_raw WHERE id=?", (a,)).fetchone()
    payload = json.loads(row[0])
    payload["severity"] = "critical"
    db.execute("INSERT INTO finding_raw (id,case_id,source,raw_json,imported_at) "
               "VALUES ('extra','one','websec-json:x',?, '2026-12-08T09:00:00+00:00')",
               (json.dumps(payload),))
    db.commit()
    merge.propose(db, "one", a, "extra")


def test_new_proposal_invalidates_pending_tokens(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, f2, _ = _import(tmp_path, db)
    with db:
        proposal = merge.propose(db, "one", f0, f1)
        assert proposal["queue_generation"] == 1
    with db:
        preview = merge.diff(db, "one", proposal["id"])
        token = preview["review_token"]
    # A fresh proposal bumps the queue generation: the old token dies with it.
    with db:
        second = merge.propose(db, "one", f0, f2)
        assert second["queue_generation"] == 2
    with pytest.raises(ValueError, match="stale or invalid review token"):
        with db:
            merge.accept(db, "one", proposal["id"], token, "late")
    db.close()


# --- decide (F08: diff + confirm, both decisions recorded) --------------------


def test_accept_creates_group_and_records_decision(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    group = _merged(db, [f0, f1])
    row = db.execute("SELECT * FROM merge_group WHERE id=?",
                     (group["merge_group_id"],)).fetchone()
    assert row["status"] == "merged"
    assert json.loads(row["members_json"]) == [f0, f1]
    decision = db.execute("SELECT * FROM merge_decision WHERE proposal_id=?",
                          (group["proposal_id"],)).fetchone()
    assert decision["action"] == "accepted"
    assert decision["reason"]
    state = merge.list_state(db, "one")
    assert state["merged_items"] == sorted([f0, f1])
    db.close()


def test_accept_requires_reason(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    with db:
        proposal = merge.propose(db, "one", f0, f1)
    with db:
        preview = merge.diff(db, "one", proposal["id"])
    with pytest.raises(ValueError, match="reason is required"):
        with db:
            merge.accept(db, "one", proposal["id"], preview["review_token"], "  ")
    db.close()


def test_token_is_one_shot(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    with db:
        proposal = merge.propose(db, "one", f0, f1)
    with db:
        preview = merge.diff(db, "one", proposal["id"])
        token = preview["review_token"]
    with db:
        merge.accept(db, "one", proposal["id"], token, "reviewed: same endpoint")
    with pytest.raises(ValueError, match="stale or invalid review token"):
        with db:
            merge.accept(db, "one", proposal["id"], token, "second try")
    row = db.execute("SELECT status FROM merge_proposal WHERE id=?",
                     (proposal["id"],)).fetchone()
    assert row["status"] == "accepted"
    db.close()


def test_reject_keeps_items_independent(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    with db:
        proposal = merge.propose(db, "one", f0, f1)
    with db:
        preview = merge.diff(db, "one", proposal["id"])
    with db:
        out = merge.reject(db, "one", proposal["id"], preview["review_token"],
                           "endpoints are not the same service")
    assert out["action"] == "rejected"
    assert merge.list_state(db, "one")["groups"] == []
    decision = db.execute("SELECT * FROM merge_decision WHERE proposal_id=?",
                          (proposal["id"],)).fetchone()
    assert decision["action"] == "rejected"
    db.close()


# --- restore (F08: rollback is diff + confirm too; history keeps both) --------


def test_restore_cycle_keeps_originals_and_both_decisions(tmp_path) -> None:
    """Acceptance: after merge then rollback, every source is intact and the
    history has both decisions; the evidence hashes are unchanged."""
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    raw_before = [_raw_bytes(db, "one", f0), _raw_bytes(db, "one", f1)]
    sha_before = [_evidence_sha(db, "one", f0), _evidence_sha(db, "one", f1)]
    merged = _merged(db, [f0, f1], "reviewed: duplicate scanner output")
    group_id = merged["merge_group_id"]
    _restored(db, group_id, "rollback: items turn out distinct")
    group = db.execute("SELECT * FROM merge_group WHERE id=?", (group_id,)).fetchone()
    assert group["status"] == "restored"
    assert group["restored_at"]
    assert [_raw_bytes(db, "one", f0), _raw_bytes(db, "one", f1)] == raw_before
    assert [_evidence_sha(db, "one", f0), _evidence_sha(db, "one", f1)] == sha_before
    view = merge.show_group(db, "one", group_id)
    actions = [row["action"] for row in view["history"]]
    assert actions == ["accepted", "restored"]
    assert all(row["reason"] for row in view["history"])
    state = merge.list_state(db, "one")
    assert state["merged_items"] == []
    db.close()


def test_restore_refuses_unknown_and_already_restored(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    merged = _merged(db, [f0, f1])
    _restored(db, merged["merge_group_id"])
    with pytest.raises(ValueError, match="already restored"):
        with db:
            merge.propose_restore(db, "one", merged["merge_group_id"])
    with pytest.raises(KeyError):
        merge.propose_restore(db, "one", "no-group")
    db.close()


def test_restore_reject_keeps_group_merged(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    merged = _merged(db, [f0, f1])
    with db:
        proposal = merge.propose_restore(db, "one", merged["merge_group_id"])
    with db:
        preview = merge.restore_diff(db, "one", proposal["id"])
    with db:
        out = merge.reject_restore(db, "one", proposal["id"], preview["review_token"],
                                  "keep merged")
    assert out["action"] == "restore_rejected"
    row = db.execute("SELECT status FROM merge_group WHERE id=?",
                     (merged["merge_group_id"],)).fetchone()
    assert row["status"] == "merged"
    db.close()


def test_repropose_after_restore_allowed(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    first = _merged(db, [f0, f1])
    _restored(db, first["merge_group_id"])
    second = _merged(db, [f0, f1], "re-merged after review")
    assert second["merge_group_id"] != first["merge_group_id"]
    state = merge.list_state(db, "one")
    assert state["merged_items"] == sorted([f0, f1])
    assert len(state["groups"]) == 2
    db.close()


# --- concurrency ---------------------------------------------------------------


def test_two_sessions_only_one_accept_wins(tmp_path) -> None:
    db = _case(tmp_path)
    f0, f1, _, _ = _import(tmp_path, db)
    with db:
        proposal = merge.propose(db, "one", f0, f1)
    with db:
        preview = merge.diff(db, "one", proposal["id"])
        token = preview["review_token"]

    def worker(path: str) -> bool:
        with closing(_connect(path)) as other:
            other.execute("PRAGMA busy_timeout=5000")
            try:
                with other:
                    other.execute("BEGIN IMMEDIATE")
                    merge.accept(db=other, case_id="one",
                                 proposal_id=proposal["id"], token=token,
                                 reason="race")
                return True
            except ValueError:
                return False

    barrier = threading.Barrier(2)

    def guarded(path: str) -> bool:
        barrier.wait()
        return worker(path)

    threads = [threading.Thread(target=guarded, args=(str(tmp_path / "case.db"),))
               for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    groups = db.execute("SELECT * FROM merge_group WHERE case_id='one'").fetchall()
    assert len(groups) == 1
    db.close()


# --- CLI (F05/F08 through the single-JSON contract) ----------------------------


def _cli(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        run_case(argv)
    return json.loads(buf.getvalue())


def _expect_exit1(argv) -> None:
    """A domain error: exit 1 on stderr, stdout must stay empty (no partial JSON)."""
    buf = io.StringIO()
    with pytest.raises(SystemExit) as excinfo:
        with contextlib.redirect_stdout(buf):
            run_case(argv)
    assert excinfo.value.code == 1
    assert buf.getvalue() == ""


def _new_case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(home))
    return home, _cli(["new", "shop.example.test"])["id"]


def _import_cli(tmp_path, monkeypatch, case_id: str,
                extra_endpoint: bool) -> list[str]:
    findings = [
        _finding("api", "https://shop.example.test/api", "low"),
        _finding("api", "https://shop.example.test/api", "high"),
    ]
    if extra_endpoint:
        findings.append(_finding("api", "https://other.example.test/api", "low"))
    report = {"target": "shop.example.test",
              "timestamp": "2026-12-08T09:00:00+00:00", "results": findings}
    path = Path(tmp_path) / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    # The CLI import action walks the upgrade chain (v1 -> v4) for us.
    return _cli(["import", case_id, str(path), "--author", "redteam"])["finding_ids"]


def test_cli_merge_full_cycle(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    f0, f1, f2 = _import_cli(tmp_path, monkeypatch, case_id, True)
    # v1 database: the merge commands must walk the whole upgrade chain.
    view = _cli(["merge", "compare", case_id, f0, f1])
    assert view["same"]["endpoint"] == "https://shop.example.test/api"
    assert view["different"]["severity"] == {"a": "low", "b": "high"}
    sha_a = view["items"][0]["evidence"]["sha256"]
    sha_b = view["items"][1]["evidence"]["sha256"]
    # Different assets: refused, exit 1, empty stdout.
    _expect_exit1(["merge", "propose", case_id, f0, f2])
    proposal = _cli(["merge", "propose", case_id, f0, f1])
    preview = _cli(["merge", "diff", case_id, proposal["id"]])
    assert preview["after"]["group"]["members"] == [f0, f1]
    accepted = _cli(["merge", "accept", case_id, proposal["id"],
                     "--token", preview["review_token"], "--reason", "duplicate"])
    state = _cli(["merge", "list", case_id])
    assert state["merged_items"] == sorted([f0, f1])
    group_id = accepted["merge_group_id"]
    restore = _cli(["merge", "restore", "propose", case_id, group_id])
    rpreview = _cli(["merge", "restore", "diff", case_id, restore["id"]])
    _cli(["merge", "restore", "accept", case_id, restore["id"],
          "--token", rpreview["review_token"], "--reason", "rollback reviewed"])
    shown = _cli(["merge", "show", case_id, group_id])
    assert [row["action"] for row in shown["history"]] == ["accepted", "restored"]
    after = _cli(["merge", "compare", case_id, f0, f1])
    assert after["items"][0]["evidence"]["sha256"] == sha_a
    assert after["items"][1]["evidence"]["sha256"] == sha_b
    with closing(sqlite3.connect(str(home / "cases.db"))) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 8
        assert db.execute("SELECT COUNT(*) FROM finding_raw WHERE case_id=?",
                          (case_id,)).fetchone()[0] == 3
    # Read-only commands still work on a v8 database.
    assert _cli(["list"])


def test_cli_unknown_item_and_token_exits(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    f0, f1 = _import_cli(tmp_path, monkeypatch, case_id, False)
    for argv in (["merge", "compare", case_id, "nope", f0],
                 ["merge", "propose", case_id, "nope", f0],
                 ["merge", "diff", case_id, "no-such-proposal"]):
        _expect_exit1(argv)
    # A forged token must fail without partial JSON.
    proposal = _cli(["merge", "propose", case_id, f0, f1])
    _expect_exit1(["merge", "accept", case_id, proposal["id"],
                   "--token", "forged", "--reason", "haste"])
    # Restore without the diff/token flow must fail the same way.
    with closing(sqlite3.connect(str(home / "cases.db"))) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        with db:
            preview = merge.diff(db, case_id, proposal["id"])
            merge.accept(db, case_id, proposal["id"], preview["review_token"], "ok")
        group_id = db.execute("SELECT id FROM merge_group").fetchone()[0]
    _expect_exit1(["merge", "restore", "accept", case_id, "no-such",
                   "--token", "forged", "--reason", "haste"])
    assert group_id
