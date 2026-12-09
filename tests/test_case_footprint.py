"""T7: footprint review and evaluation planning (F04 + the F06 footprint half).

Acceptance: a footprint without grounded evidence shows its gaps and the
plan stays held; the plan records questions, evidence to add and exit
criteria; changing the footprint requires re-approval of the plan.
"""
import contextlib
import io
import json
import os
import sqlite3
import threading
from contextlib import closing

import pytest

from websec_test import artifacts, footprint, review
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
    footprint.create_schema(db)
    db.commit()


def _case(tmp_path) -> sqlite3.Connection:
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    return db


def _artifact(db: sqlite3.Connection, case_id: str = "one",
              content: bytes = b"nginx/1.25.3 /etc/nginx") -> str:
    with db:
        item = artifacts.add_artifact(db, case_id, io.BytesIO(content), "log",
                                      "scanner", "redteam", None)
    return item["id"]


def _entry(db: sqlite3.Connection, case_id: str = "one") -> list:
    return [dict(row) for row in db.execute(
        "SELECT * FROM footprint_entry WHERE case_id=?", (case_id,))]


def _accept(db, proposal_id, token, case_id="one", reason="reviewed and correct"):
    with db:
        return footprint.decide(db, case_id, proposal_id, token, True, reason)


# --- proposal lifecycle ------------------------------------------------------


def test_propose_creates_pending_and_bumps_generation(tmp_path) -> None:
    db = _case(tmp_path)
    with db:
        out = footprint.propose(db, "one", asset="shop.example.test",
                                tech="nginx", version="1.25.3",
                                observed_at="2026-12-08T09:00:00+00:00",
                                source="hunter:shop")
    assert out["status"] == "pending"
    assert out["queue_generation"] == 1
    row = db.execute("SELECT * FROM footprint_proposal WHERE id=?",
                     (out["id"],)).fetchone()
    assert row["status"] == "pending"
    db.close()


def test_duplicate_pending_key_rejected(tmp_path) -> None:
    db = _case(tmp_path)
    with db:
        footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                          source="hunter:shop")
    with pytest.raises(ValueError, match="pending proposal"):
        with db:
            footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                              source="hunter:shop")
    db.close()


def test_unknown_evidence_rejected(tmp_path) -> None:
    db = _case(tmp_path)
    with pytest.raises(ValueError, match="not found in this case"):
        with db:
            footprint.propose(db, "one", asset="shop.example.test",
                              source="hunter:shop",
                              evidence_artifact_id="nope")
    db.close()


def test_cross_case_evidence_rejected(tmp_path) -> None:
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    db.execute("INSERT INTO casefile (id,head_revision_id) VALUES ('other','head-other')")
    db.execute("INSERT INTO revision (id,case_id,created_at) VALUES ('head-other','other',"
               "'2026-12-08T00:00:00+00:00')")
    other_artifact = _artifact(db, "other")
    with pytest.raises(ValueError, match="not found in this case"):
        with db:
            footprint.propose(db, "one", asset="shop.example.test",
                              source="hunter:shop",
                              evidence_artifact_id=other_artifact)
    db.close()


def test_bad_observed_at_rejected(tmp_path) -> None:
    db = _case(tmp_path)
    for bad in ("2026-12-08", "not-a-date"):
        with pytest.raises(ValueError, match="observed_at"):
            with db:
                footprint.propose(db, "one", asset="shop.example.test",
                                  source="hunter:shop", observed_at=bad)
    db.close()


def test_diff_shows_before_after_and_token(tmp_path) -> None:
    db = _case(tmp_path)
    with db:
        proposal = footprint.propose(db, "one", asset="shop.example.test",
                                     tech="nginx", version="1.25.3",
                                     source="hunter:shop")
    with db:
        preview = footprint.diff(db, "one", proposal["id"])
    assert preview["before"] == []
    assert len(preview["after"]) == 1
    assert preview["after"][0]["asset"] == "shop.example.test"
    assert preview["review_token"]
    db.close()


def test_accept_applies_and_snapshots_version(tmp_path) -> None:
    db = _case(tmp_path)
    artifact = _artifact(db)
    with db:
        proposal = footprint.propose(db, "one", asset="shop.example.test",
                                     tech="nginx", version="1.25.3",
                                     observed_at="2026-12-08T09:00:00+00:00",
                                     source="hunter:shop",
                                     evidence_artifact_id=artifact)
        preview = footprint.diff(db, "one", proposal["id"])
    out = _accept(db, proposal["id"], preview["review_token"])
    assert out["footprint_version_id"]
    entries = _entry(db)
    assert len(entries) == 1
    assert entries[0]["grounded"] == 1
    assert entries[0]["evidence_artifact_id"] == artifact
    version = db.execute("SELECT * FROM footprint_version WHERE id=?",
                         (out["footprint_version_id"],)).fetchone()
    assert json.loads(version["entries_json"])[0]["asset"] == "shop.example.test"
    decision = db.execute("SELECT * FROM footprint_decision").fetchone()
    assert decision["action"] == "accepted"
    assert decision["footprint_version_id"] == out["footprint_version_id"]
    db.close()


def test_accept_updates_existing_entry_without_duplicate(tmp_path) -> None:
    db = _case(tmp_path)
    artifact = _artifact(db)
    with db:
        p1 = footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                               version="1.25.3", source="hunter:shop",
                               evidence_artifact_id=artifact)
        t1 = footprint.diff(db, "one", p1["id"])["review_token"]
    _accept(db, p1["id"], t1)
    with db:
        p2 = footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                               version="1.26.0", source="hunter:shop",
                               evidence_artifact_id=artifact)
        t2 = footprint.diff(db, "one", p2["id"])["review_token"]
    _accept(db, p2["id"], t2)
    entries = _entry(db)
    assert len(entries) == 1
    assert entries[0]["version"] == "1.26.0"
    assert db.execute("SELECT COUNT(*) FROM footprint_version").fetchone()[0] == 2
    db.close()


def test_reject_keeps_state(tmp_path) -> None:
    db = _case(tmp_path)
    with db:
        proposal = footprint.propose(db, "one", asset="shop.example.test",
                                     source="hunter:shop")
        token = footprint.diff(db, "one", proposal["id"])["review_token"]
    with db:
        out = footprint.decide(db, "one", proposal["id"], token, False,
                               "wrong asset")
    assert out["action"] == "rejected"
    assert out["footprint_version_id"] is None
    assert _entry(db) == []
    assert db.execute("SELECT COUNT(*) FROM footprint_version").fetchone()[0] == 0
    assert db.execute("SELECT action FROM footprint_decision").fetchone()[0] == "rejected"
    db.close()


def test_token_single_use(tmp_path) -> None:
    db = _case(tmp_path)
    with db:
        proposal = footprint.propose(db, "one", asset="shop.example.test",
                                     source="hunter:shop")
        token = footprint.diff(db, "one", proposal["id"])["review_token"]
    _accept(db, proposal["id"], token)
    with pytest.raises(ValueError, match="stale or invalid"):
        with db:
            footprint.decide(db, "one", proposal["id"], token, True, "twice")
    db.close()


def test_decide_with_token_from_other_case_rejected(tmp_path) -> None:
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db)
    db.execute("INSERT INTO casefile (id,head_revision_id) VALUES ('other','head-other')")
    db.execute("INSERT INTO revision (id,case_id,created_at) VALUES ('head-other','other',"
               "'2026-12-08T00:00:00+00:00')")
    with db:
        other_proposal = footprint.propose(db, "other", asset="a.example.test",
                                           source="note")
        token = footprint.diff(db, "other", other_proposal["id"])["review_token"]
    with pytest.raises(ValueError, match="stale or invalid"):
        with db:
            footprint.decide(db, "one", other_proposal["id"], token, True, "wrong case")
    db.close()


def test_stale_token_after_new_proposal(tmp_path) -> None:
    db = _case(tmp_path)
    with db:
        p1 = footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                               source="hunter:shop")
        token1 = footprint.diff(db, "one", p1["id"])["review_token"]
        # A second change arrives while the first preview is open: the queue
        # generation moves and the old token must no longer count.
        p2 = footprint.propose(db, "one", asset="api.example.test", source="note")
    with pytest.raises(ValueError, match="stale or invalid"):
        with db:
            footprint.decide(db, "one", p1["id"], token1, True, "late approval")
    db.close()


def test_two_sessions_only_one_decision_wins(tmp_path) -> None:
    path = str(tmp_path / "case.db")
    first = _connect(path)
    _prepare_case(first)
    second = _connect(path)
    with first:
        proposal = footprint.propose(first, "one", asset="shop.example.test",
                                     source="hunter:shop")
    with first:
        token_a = footprint.diff(first, "one", proposal["id"])["review_token"]
    with second:
        token_b = footprint.diff(second, "one", proposal["id"])["review_token"]
    with first:
        decision = footprint.decide(first, "one", proposal["id"], token_a,
                                    True, "first session approves")
    assert decision["action"] == "accepted"
    with pytest.raises(ValueError, match="stale or invalid"):
        with second:
            footprint.decide(second, "one", proposal["id"], token_b,
                             False, "second session is late")
    assert first.execute("SELECT COUNT(*) FROM footprint_decision").fetchone()[0] == 1
    first.close()
    second.close()


def test_list_shows_missing_gaps(tmp_path) -> None:
    db = _case(tmp_path)
    artifact = _artifact(db)
    with db:
        grounded = footprint.propose(db, "one", asset="shop.example.test",
                                     tech="nginx", version="1.25.3",
                                     observed_at="2026-12-08T09:00:00+00:00",
                                     source="hunter:shop",
                                     evidence_artifact_id=artifact)
        ungrounded = footprint.propose(db, "one", asset="api.example.test",
                                       tech="php", source="report")
    with db:
        ta = footprint.diff(db, "one", grounded["id"])["review_token"]
        _accept(db, grounded["id"], ta)
        tb = footprint.diff(db, "one", ungrounded["id"])["review_token"]
        footprint.decide(db, "one", ungrounded["id"], tb, True, "keep for now")
    listing = footprint.list_entries(db, "one")
    assert len(listing["entries"]) == 2
    assert len(listing["missing"]) == 1
    gap = listing["missing"][0]
    assert gap["asset"] == "api.example.test"
    assert any("bằng chứng gốc" in m for m in gap["missing"])
    assert any("thời điểm" in m for m in gap["missing"])
    db.close()


# --- plan lifecycle ----------------------------------------------------------


def test_plan_cannot_approve_without_footprint(tmp_path) -> None:
    db = _case(tmp_path)
    with db:
        plan = footprint.plan_propose(db, "one", questions=["q1"],
                                      evidence_needed=["e1"],
                                      exit_criteria=["c1"])
    assert plan["status"] == "draft"
    assert any("footprint" in b for b in plan["blockers"])
    with pytest.raises(ValueError, match="footprint"):
        with db:
            footprint.plan_approve(db, "one", "ready")
    db.close()


def test_plan_held_while_footprint_ungrounded(tmp_path) -> None:
    db = _case(tmp_path)
    with db:
        proposal = footprint.propose(db, "one", asset="shop.example.test",
                                     source="hunter:shop")  # no evidence
        token = footprint.diff(db, "one", proposal["id"])["review_token"]
    _accept(db, proposal["id"], token)
    with db:
        plan = footprint.plan_propose(db, "one", questions=["q1"],
                                      evidence_needed=["e1"],
                                      exit_criteria=["c1"])
    assert plan["status"] == "draft"
    with pytest.raises(ValueError, match="bằng chứng gốc") as excinfo:
        with db:
            footprint.plan_approve(db, "one", "ready")
    assert "shop.example.test" in str(excinfo.value)
    shown = footprint.plan_show(db, "one")
    assert shown["status"] == "draft"
    assert shown["blockers"]
    db.close()


def test_plan_approval_binds_latest_version(tmp_path) -> None:
    db = _case(tmp_path)
    artifact = _artifact(db)
    with db:
        p1 = footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                               version="1.25.3",
                               observed_at="2026-12-08T09:00:00+00:00",
                               source="hunter:shop",
                               evidence_artifact_id=artifact)
        t1 = footprint.diff(db, "one", p1["id"])["review_token"]
    v1 = _accept(db, p1["id"], t1)["footprint_version_id"]
    with db:
        p2 = footprint.propose(db, "one", asset="shop.example.test", tech="php",
                               version="8.3",
                               observed_at="2026-12-08T09:05:00+00:00",
                               source="hunter:shop",
                               evidence_artifact_id=artifact)
        t2 = footprint.diff(db, "one", p2["id"])["review_token"]
    v2 = _accept(db, p2["id"], t2)["footprint_version_id"]
    assert v2 != v1
    with db:
        footprint.plan_propose(db, "one", questions=["q1"],
                               evidence_needed=["e1"],
                               exit_criteria=["c1"])
        out = footprint.plan_approve(db, "one", "footprint verified")
    assert out["status"] == "approved"
    assert out["footprint_version_id"] == v2
    assert out["blockers"] == []
    db.close()


def test_plan_show_surfaces_bound_assets(tmp_path) -> None:
    """SRS F04: the plan records tài sản — the CLI must show the assets of the
    footprint version the plan is bound to, even after it goes stale."""
    db = _case(tmp_path)
    artifact = _artifact(db)
    with db:
        p1 = footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                               version="1.25.3",
                               observed_at="2026-12-08T09:00:00+00:00",
                               source="hunter:shop",
                               evidence_artifact_id=artifact)
        t1 = footprint.diff(db, "one", p1["id"])["review_token"]
    v1 = _accept(db, p1["id"], t1)["footprint_version_id"]
    with db:
        footprint.plan_propose(db, "one", questions=["q1"], evidence_needed=["e1"],
                               exit_criteria=["c1"])
        approved = footprint.plan_approve(db, "one", "footprint verified")
    assert approved["footprint"]["version_id"] == v1
    assert [e["asset"] for e in approved["footprint"]["entries"]] == ["shop.example.test"]
    # A new (ungrounded) asset is accepted: the plan goes stale but must keep
    # exposing the assets of the version it is bound to.
    with db:
        p2 = footprint.propose(db, "one", asset="api.example.test", tech="php",
                               source="report")
        t2 = footprint.diff(db, "one", p2["id"])["review_token"]
    _accept(db, p2["id"], t2)
    shown = footprint.plan_show(db, "one")
    assert shown["status"] == "stale"
    assert shown["footprint"]["version_id"] == v1
    assert [e["asset"] for e in shown["footprint"]["entries"]] == ["shop.example.test"]
    # While the current footprint (list) already contains the new asset...
    listing = footprint.list_entries(db, "one")
    assert {e["asset"] for e in listing["entries"]} == \
        {"shop.example.test", "api.example.test"}
    db.close()


def test_pending_or_rejected_change_keeps_plan_approved(tmp_path) -> None:
    """Only an ACCEPTED footprint change stales the plan (SRS F04): a pending
    proposal and a rejected one both leave the approved plan in place."""
    db = _case(tmp_path)
    artifact = _artifact(db)
    with db:
        p1 = footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                               version="1.25.3",
                               observed_at="2026-12-08T09:00:00+00:00",
                               source="hunter:shop",
                               evidence_artifact_id=artifact)
        t1 = footprint.diff(db, "one", p1["id"])["review_token"]
    _accept(db, p1["id"], t1)
    with db:
        footprint.plan_propose(db, "one", questions=["q1"], evidence_needed=["e1"],
                               exit_criteria=["c1"])
        footprint.plan_approve(db, "one", "footprint verified")
    assert footprint.plan_show(db, "one")["status"] == "approved"
    with db:
        p2 = footprint.propose(db, "one", asset="api.example.test", source="note")
        t2 = footprint.diff(db, "one", p2["id"])["review_token"]
    assert footprint.plan_show(db, "one")["status"] == "approved"  # pending
    with db:
        footprint.decide(db, "one", p2["id"], t2, False, "not part of this review")
    shown = footprint.plan_show(db, "one")
    assert shown["status"] == "approved"  # rejected: footprint unchanged
    assert shown["footprint"]["version_id"]
    assert [e["asset"] for e in _entry(db)] == ["shop.example.test"]
    db.close()


def test_repropose_draft_clears_stale_binding(tmp_path) -> None:
    db = _case(tmp_path)
    artifact = _artifact(db)
    with db:
        p1 = footprint.propose(db, "one", asset="shop.example.test", tech="nginx",
                               version="1.25.3",
                               observed_at="2026-12-08T09:00:00+00:00",
                               source="hunter:shop",
                               evidence_artifact_id=artifact)
        t1 = footprint.diff(db, "one", p1["id"])["review_token"]
    _accept(db, p1["id"], t1)
    with db:
        footprint.plan_propose(db, "one", questions=["q1"], evidence_needed=["e1"],
                               exit_criteria=["c1"])
        footprint.plan_approve(db, "one", "footprint verified")
    draft = footprint.plan_propose(db, "one", questions=["q2"], evidence_needed=["e2"],
                                   exit_criteria=["c2"])
    assert draft["status"] == "draft"
    # A draft binds nothing yet — the old binding must not linger in the JSON.
    assert draft["footprint_version_id"] is None
    assert draft["footprint"]["entries"] == []
    assert draft["pending_footprint_version_id"]
    assert draft["pending_footprint"]["entries"]
    db.close()


def test_footprint_change_stales_plan_until_reapproved(tmp_path) -> None:
    """Acceptance: duyệt footprint rồi nhập bản thay đổi → kế hoạch phải
    trở về trạng thái cần duyệt lại."""
    db = _case(tmp_path)
    artifact = _artifact(db)
    kwargs = dict(asset="shop.example.test", tech="nginx",
                  observed_at="2026-12-08T09:00:00+00:00",
                  source="hunter:shop", evidence_artifact_id=artifact)
    with db:
        p1 = footprint.propose(db, "one", version="1.25.3", **kwargs)
        t1 = footprint.diff(db, "one", p1["id"])["review_token"]
    _accept(db, p1["id"], t1)
    with db:
        footprint.plan_propose(db, "one", questions=["q1"],
                               evidence_needed=["e1"],
                               exit_criteria=["c1"])
        footprint.plan_approve(db, "one", "footprint verified")
    assert footprint.plan_show(db, "one")["status"] == "approved"
    # A changed version of the same entry arrives and is accepted.
    with db:
        p2 = footprint.propose(db, "one", version="1.26.0", **kwargs)
        t2 = footprint.diff(db, "one", p2["id"])["review_token"]
    _accept(db, p2["id"], t2)
    stale = footprint.plan_show(db, "one")
    assert stale["status"] == "stale"
    with pytest.raises(ValueError, match="stale|footprint|duyệt lại"):
        with db:
            footprint.plan_approve(db, "one", "again")
    with db:
        footprint.plan_propose(db, "one", questions=["q1"],
                               evidence_needed=["e1"],
                               exit_criteria=["c1"])
        out = footprint.plan_approve(db, "one", "re-reviewed after change")
    assert out["status"] == "approved"
    latest = db.execute("""SELECT id FROM footprint_version ORDER BY created_at
        DESC, id DESC LIMIT 1""").fetchone()["id"]
    assert out["footprint_version_id"] == latest
    db.close()


def test_plan_show_without_plan_fails_cleanly(tmp_path) -> None:
    db = _case(tmp_path)
    with pytest.raises(ValueError, match="no plan"):
        footprint.plan_show(db, "one")
    with pytest.raises(ValueError, match="reason"):
        with db:
            footprint.plan_approve(db, "one", "   ")
    db.close()


def test_plan_lists_require_content(tmp_path) -> None:
    db = _case(tmp_path)
    for kwargs in ({"questions": []}, {"evidence_needed": []},
                   {"exit_criteria": []}):
        with pytest.raises(ValueError):
            with db:
                footprint.plan_propose(db, "one",
                                       questions=kwargs.get("questions", ["q"]),
                                       evidence_needed=kwargs.get("evidence_needed", ["e"]),
                                       exit_criteria=kwargs.get("exit_criteria", ["c"]))
    db.close()


# --- CLI ---------------------------------------------------------------------


def _cli(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        run_case(argv)
    return json.loads(buf.getvalue())


def _new_case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(home))
    return home, _cli(["new", "shop.example.test"])["id"]


def test_cli_footprint_and_plan_end_to_end(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    # v1 database: the footprint commands must walk the whole upgrade chain.
    out = _cli(["footprint", "add", case_id, "shop.example.test",
                "--tech", "nginx", "--version", "1.25.3",
                "--observed-at", "2026-12-08T09:00:00+00:00",
                "--source", "hunter:shop"])
    proposal_id = out["id"]
    preview = _cli(["footprint", "diff", case_id, proposal_id])
    token = preview["review_token"]
    _cli(["footprint", "accept", case_id, proposal_id,
          "--token", token, "--reason", "verified against source"])
    listing = _cli(["footprint", "list", case_id])
    assert len(listing["entries"]) == 1
    assert listing["missing"][0]["missing"]  # ungrounded entry shows its gaps
    _cli(["plan", "propose", case_id, "--questions", "phím bản nào?",
          "--evidence-needed", "bằng chứng gốc", "--exit-criteria", "khớp footprint"])
    with pytest.raises(SystemExit) as excinfo:
        _cli(["plan", "approve", case_id, "--reason", "sẵn sàng"])
    assert excinfo.value.code == 1  # held: entry lacks original evidence
    shown = _cli(["plan", "show", case_id])
    assert shown["status"] == "draft"
    assert shown["blockers"]
    with closing(sqlite3.connect(str(home / "cases.db"))) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 7
    # Read-only commands must still work on a v7 database.
    assert _cli(["list"])
    assert _cli(["watcher-status", case_id])


def test_cli_unknown_proposal_exits(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    # A real case with a fake proposal id: a domain error (exit 1), and stdout
    # must stay empty — no partial JSON document.
    buf = io.StringIO()
    with pytest.raises(SystemExit) as excinfo:
        with contextlib.redirect_stdout(buf):
            run_case(["footprint", "diff", case_id, "no-such-proposal"])
    assert excinfo.value.code == 1
    assert buf.getvalue() == ""


def test_cli_empty_plan_lists_rejected(tmp_path, monkeypatch) -> None:
    _case_home, case_id = _new_case(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as excinfo:
        _cli(["plan", "propose", case_id, "--questions", ";;;",
              "--evidence-needed", "e", "--exit-criteria", "c"])
    assert excinfo.value.code == 1


def test_cli_semicolon_lists_and_unicode(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    out = _cli(["plan", "propose", case_id,
                "--questions", "phím bản nào?;; kiểm tra, sâu ;",
                "--evidence-needed", "bằng chứng gốc",
                "--exit-criteria", "khớp footprint"])
    # Empty segments dropped, surrounding spaces stripped, commas kept.
    assert out["questions"] == ["phím bản nào?", "kiểm tra, sâu"]
    assert out["evidence_needed"] == ["bằng chứng gốc"]
    with closing(sqlite3.connect(str(home / "cases.db"))) as db:
        raw = db.execute("SELECT questions_json FROM review_plan WHERE case_id=?",
                         (case_id,)).fetchone()[0]
    # Stored as real UTF-8 text, not \uXXXX escapes.
    assert "phím bản nào?" in raw


def test_cli_held_approve_has_empty_stdout(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    pid = _cli(["footprint", "add", case_id, "shop.example.test",
                "--source", "hunter:shop"])["id"]
    token = _cli(["footprint", "diff", case_id, pid])["review_token"]
    _cli(["footprint", "accept", case_id, pid, "--token", token,
          "--reason", "kept for review"])  # ungrounded on purpose
    _cli(["plan", "propose", case_id, "--questions", "q",
          "--evidence-needed", "e", "--exit-criteria", "c"])
    buf = io.StringIO()
    with pytest.raises(SystemExit) as excinfo:
        with contextlib.redirect_stdout(buf):
            run_case(["plan", "approve", case_id, "--reason", "sẵn sàng"])
    assert excinfo.value.code == 1
    assert buf.getvalue() == ""  # error: message on stderr, stdout untouched
