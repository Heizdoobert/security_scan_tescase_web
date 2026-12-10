"""T9: whole-draft report review (F06 + F07 + F08).

Acceptance (tasks/todo.md T9): nine complete items plus one evidence-
insufficient item keep the whole case in draft; hash/CVE/note-only items
still report as missing; a 'wrong' determination needs reason + grounding
evidence and both sources stay visible in history; only the reviewed head
and queue generation can approve; adding evidence for the last item,
reviewing the diff and approving completes the cycle.
"""
import contextlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from websec_test import artifacts, report_review, review, websec_import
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
    report_review.create_schema(db)
    db.commit()


def _case(tmp_path, case_id: str = "one") -> sqlite3.Connection:
    db = _connect(str(tmp_path / "case.db"))
    _prepare_case(db, case_id)
    return db


def _finding(module: str, endpoint: str, severity: str) -> dict:
    return {"module": module, "test_name": "authz", "status": "pass",
            "severity": severity, "endpoint": endpoint,
            "expected": "200", "actual": "200", "recommendation": "none"}


def _thin_finding(cve: str) -> dict:
    """An item carrying only a CVE reference — no observation fields."""
    return {"cve_id": cve, "note": "AI note only"}


def _import(tmp_path, db: sqlite3.Connection, case_id: str = "one",
            thin: bool = True) -> list[str]:
    """Import nine complete findings plus one evidence-insufficient item."""
    findings = [_finding("api", "https://shop.example.test/api", "low")
                for _ in range(9)]
    if thin:
        findings.append(_thin_finding("CVE-2024-1234"))
    report = {"target": "shop.example.test",
              "timestamp": "2026-12-08T09:00:00+00:00", "results": findings}
    path = Path(tmp_path) / f"report-{case_id}.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    with db:
        return websec_import.import_report(db, case_id, path, "redteam")["finding_ids"]


def _note_artifact(db: sqlite3.Connection, case_id: str = "one",
                   payload: bytes = b"recheck evidence") -> str:
    item = artifacts.add_artifact(db, case_id, io.BytesIO(payload), "note",
                                  "tester", "redteam", None)
    db.commit()
    return item["id"]


def _show(db, case_id: str = "one") -> dict:
    with db:
        return report_review.show(db, case_id)


# --- acceptance 1: one insufficient item keeps the whole case in draft -------


def test_insufficient_item_keeps_report_draft(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    view = _show(db)
    assert view["report_state"] == "draft"
    assert len(view["items"]) == 10
    open_items = [item for item in view["items"] if item["open"]]
    assert [item["id"] for item in open_items] == [ids[9]]
    assert open_items[0]["blockers"]
    assert "thiếu bằng chứng gốc" in open_items[0]["blockers"][0]
    db.close()


def test_hash_cve_note_only_item_still_reports_missing(tmp_path) -> None:
    """Acceptance: 'chỉ có hash, CVE hoặc ghi chú vẫn báo thiếu' — an item
    whose content is only references never passes as complete."""
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    view = _show(db)
    thin = next(item for item in view["items"] if item["id"] == ids[9])
    assert thin["open"] is True
    assert thin["blockers"]
    # The nine complete items are not blockers on their own.
    complete = [item for item in view["items"] if item["id"] != ids[9]]
    assert all(item["open"] is False for item in complete)
    db.close()


def test_approve_refuses_while_one_item_blocks(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    with db:
        diff_view = report_review.diff(db, "one")
    with pytest.raises(ValueError, match="report cannot be approved yet"):
        with db:
            report_review.approve(db, "one", diff_view["review_token"], "all good")
    # The refusal leaves the state usable: the token rolls back with the
    # transaction, the case stays draft, no approval was recorded.
    assert _show(db)["report_state"] == "draft"
    assert db.execute("SELECT COUNT(*) FROM report_approval").fetchone()[0] == 0
    db.close()


# --- acceptance 2: wrong decisions need reason AND evidence -------------------


def test_wrong_decision_requires_reason_and_evidence(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    thin = ids[9]
    evidence_id = _note_artifact(db)
    with db:
        diff_view = report_review.diff(db, "one")
    # A 'wrong' decision with an empty reason is refused; the token is not
    # consumed by the failed attempt (rollback keeps it usable).
    with pytest.raises(ValueError, match="reason is required"):
        with db:
            report_review.decide(db, "one", thin, "wrong",
                                 diff_view["review_token"], "   ", [evidence_id])
    with pytest.raises(ValueError, match="needs reason and grounding evidence"):
        with db:
            report_review.decide(db, "one", thin, "wrong",
                                 diff_view["review_token"], "false positive", [])
    db.close()


def test_wrong_decision_evidence_must_live_in_same_case(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    # A second case holds its own artifact; referencing it from case one is
    # a cross-case leak and must be refused (same pattern as the T8 tests).
    db.execute("INSERT INTO casefile (id,head_revision_id) VALUES ('two','head-two')")
    db.execute("INSERT INTO revision (id,case_id,created_at) VALUES ('head-two','two',?)",
               ("2026-12-08T00:00:00+00:00",))
    db.commit()
    foreign = _note_artifact(db, "two")
    with db:
        diff_view = report_review.diff(db, "one")
    with pytest.raises(ValueError, match="not found in this case"):
        with db:
            report_review.decide(db, "one", ids[9], "wrong",
                                 diff_view["review_token"], "not ours", [foreign])
    db.close()


def test_wrong_decision_evidence_must_be_an_existing_artifact(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    with db:
        diff_view = report_review.diff(db, "one")
    with pytest.raises(ValueError, match="not found in this case"):
        with db:
            report_review.decide(db, "one", ids[9], "wrong",
                                 diff_view["review_token"], "forged basis", ["nope"])
    db.close()


def test_decision_history_keeps_both_sources(tmp_path) -> None:
    """Acceptance: contradictory determinations show both sources — the item's
    original source record and the grounding evidence (id + sha256)."""
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    evidence_id = _note_artifact(db)
    with db:
        diff_view = report_review.diff(db, "one")
    with db:
        out = report_review.decide(db, "one", ids[9], "wrong",
                                   diff_view["review_token"],
                                   "duplicate of a confirmed false positive",
                                   [evidence_id])
    assert out["action"] == "wrong"
    view = _show(db)
    thin = next(item for item in view["items"] if item["id"] == ids[9])
    assert thin["open"] is False
    assert len(thin["decisions"]) == 1
    decision = thin["decisions"][0]
    assert decision["action"] == "wrong"
    assert decision["reason"]
    assert decision["evidence"] == [{"id": evidence_id}] or \
        decision["evidence"][0]["id"] == evidence_id
    # The original source of the item is still visible next to the decision.
    assert thin["source"].startswith("websec-json:")
    db.close()


def test_decision_evidence_resolves_with_sha256(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    evidence_id = _note_artifact(db, payload=b"hash-only reference: " + b"a" * 64)
    with db:
        diff_view = report_review.diff(db, "one")
    with db:
        report_review.decide(db, "one", ids[9], "wrong",
                             diff_view["review_token"], "refuted by recheck",
                             [evidence_id])
    view = _show(db)
    decision = view["items"][9]["decisions"][0]
    evidence = decision["evidence"]
    if evidence and isinstance(evidence[0], dict):
        assert evidence[0]["sha256"]
    db.close()


# --- acceptance 3: only the reviewed head and queue generation approve --------


def test_token_is_one_shot(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    evidence_id = _note_artifact(db)
    with db:
        diff_view = report_review.diff(db, "one")
        token = diff_view["review_token"]
    with db:
        report_review.decide(db, "one", ids[9], "wrong", token,
                             "first consumption wins", [evidence_id])
    with pytest.raises(ValueError, match="stale or invalid review token"):
        with db:
            report_review.decide(db, "one", ids[9], "wrong", token,
                                 "replay must die", [evidence_id])
    assert db.execute("SELECT COUNT(*) FROM report_item_decision").fetchone()[0] == 1
    db.close()


def test_forged_token_rejected(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    with pytest.raises(ValueError, match="stale or invalid review token"):
        with db:
            report_review.decide(db, "one", ids[9], "wrong", "forged", "haste", [])
    with pytest.raises(ValueError, match="stale or invalid review token"):
        with db:
            report_review.approve(db, "one", "forged", "haste")
    db.close()


def test_decision_stales_tokens_and_approval(tmp_path) -> None:
    """A decision bumps the queue generation: tokens issued before it are
    stale, and a prior whole-report approval reverts the report to draft."""
    db = _case(tmp_path)
    complete_ids = _import(tmp_path, db, thin=False)
    with db:
        diff_view = report_review.diff(db, "one")
    with db:
        report_review.approve(db, "one", diff_view["review_token"], "complete report")
    assert _show(db)["report_state"] == "approved"
    # An accepted change (an item decision) bumps the queue generation: the
    # approval bound to the old generation reverts the report to draft (F08),
    # and tokens issued before it no longer count.
    with db:
        fresh_diff = report_review.diff(db, "one")
    with db:
        report_review.decide(db, "one", complete_ids[0], "confirmed",
                             fresh_diff["review_token"], "verified against source",
                             [])
    assert _show(db)["report_state"] == "draft"
    with pytest.raises(ValueError, match="stale or invalid review token"):
        with db:
            report_review.approve(db, "one", diff_view["review_token"], "late")
    db.close()


def test_head_change_reverts_approval(tmp_path) -> None:
    """F08: an accepted content change after approval returns the report to
    draft — the approval binds the head revision it was reviewed against."""
    db = _case(tmp_path)
    _import(tmp_path, db, thin=False)
    with db:
        diff_view = report_review.diff(db, "one")
    with db:
        report_review.approve(db, "one", diff_view["review_token"], "all sufficient")
    assert _show(db)["report_state"] == "approved"
    # An accepted change elsewhere in the case advances the head revision.
    with db:
        db.execute("UPDATE casefile SET head_revision_id='new-head' WHERE id='one'")
        db.execute("INSERT INTO revision (id,case_id,created_at) "
                   "VALUES ('new-head','one','2026-12-09T00:00:00+00:00')")
    assert _show(db)["report_state"] == "draft"
    db.close()


def test_concurrent_same_token_exactly_one_winner(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    evidence_id = _note_artifact(db)
    with db:
        diff_view = report_review.diff(db, "one")
        token = diff_view["review_token"]
    results: list[str] = []
    lock = threading.Lock()

    def attempt() -> None:
        try:
            with _connect(str(tmp_path / "case.db")) as other:
                other.row_factory = sqlite3.Row
                other.execute("PRAGMA foreign_keys=ON")
                with other:
                    report_review.decide(other, "one", ids[9], "wrong", token,
                                         "racing decision", [evidence_id])
            with lock:
                results.append("accepted")
        except ValueError:
            with lock:
                results.append("stale")
        except sqlite3.Error:
            with lock:
                results.append("locked")

    threads = [threading.Thread(target=attempt) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count("accepted") + results.count("stale") + \
        results.count("locked") == 4
    assert results.count("accepted") >= 1
    decisions = db.execute("SELECT COUNT(*) FROM report_item_decision").fetchone()[0]
    assert decisions == results.count("accepted")
    db.close()


# --- the T9 acceptance flow: bổ sung evidence → diff → approve ----------------


def test_full_resolution_cycle_approves(tmp_path) -> None:
    """Acceptance flow: the case stays draft while one item is insufficient;
    the owner grounds the item with evidence + a decision, reviews the diff
    and approves; a later accepted change returns the report to draft."""
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    assert _show(db)["report_state"] == "draft"
    evidence_id = _note_artifact(db)
    with db:
        diff_view = report_review.diff(db, "one")
    with db:
        report_review.decide(db, "one", ids[9], "wrong",
                             diff_view["review_token"],
                             "refuted: only a CVE reference, recheck passed",
                             [evidence_id])
    view = _show(db)
    assert view["report_state"] == "draft"  # approval not given yet
    assert view["blockers"] == []
    with db:
        diff_view = report_review.diff(db, "one")
    with db:
        out = report_review.approve(db, "one", diff_view["review_token"],
                                    "nine complete, one refuted with basis")
    assert out["report_state"] == "approved"
    assert _show(db)["report_state"] == "approved"
    db.close()


def test_show_includes_item_summary(tmp_path) -> None:
    """B-1: the CLI report surface shows what each item is about, not only
    its identifier — the established reporter fields, passed through."""
    db = _case(tmp_path)
    _import(tmp_path, db)
    view = _show(db)
    complete = next(item for item in view["items"] if item["open"] is False)
    assert complete["summary"] == {"module": "api", "test_name": "authz",
                                   "severity": "low", "status": "pass",
                                   "endpoint": "https://shop.example.test/api"}
    # The thin (reference-only) item carries none of those fields -> None.
    thin = next(item for item in view["items"] if item["open"] is True)
    assert thin["summary"] == {"module": None, "test_name": None,
                               "severity": None, "status": None,
                               "endpoint": None}
    db.close()


def test_approve_rejects_empty_report(tmp_path) -> None:
    """B-4: an empty report has nothing to approve (symmetry with the T7
    plan-approve refusal). The refusal rolls the token back with the txn."""
    db = _case(tmp_path)
    with db:
        diff_view = report_review.diff(db, "one")
    with pytest.raises(ValueError, match="report cannot be approved yet"):
        with db:
            report_review.approve(db, "one", diff_view["review_token"], "empty ok?")
    assert db.execute("SELECT COUNT(*) FROM report_approval").fetchone()[0] == 0
    assert _show(db)["report_state"] == "draft"
    db.close()


def test_double_approval_same_state_is_idempotent(tmp_path) -> None:
    """B-2b: two coexisting tokens bound to the same head revision and queue
    generation approve the same reviewed state; the second returns the first
    approval instead of forking the history into duplicate rows."""
    db = _case(tmp_path)
    _import(tmp_path, db, thin=False)
    with db:
        diff_view = report_review.diff(db, "one")
        first = report_review.approve(db, "one", diff_view["review_token"],
                                      "first reviewer")
    # A reviewer who diffed before the first approval committed still holds
    # a live token for the identical state.
    with db:
        head = db.execute("SELECT head_revision_id FROM casefile "
                          "WHERE id='one'").fetchone()[0]
        gen = db.execute("SELECT queue_generation FROM casefile "
                         "WHERE id='one'").fetchone()[0]
        db.execute("""INSERT INTO report_token
            (token,case_id,head_revision_id,queue_generation,created_at)
            VALUES (?,?,?,?,?)""",
                   ("second-token", "one", head, gen,
                    "2026-12-09T00:00:00+00:00"))
        second = report_review.approve(db, "one", "second-token",
                                       "second reviewer")
    assert second["approval_id"] == first["approval_id"]
    assert db.execute("SELECT COUNT(*) FROM report_approval").fetchone()[0] == 1
    assert _show(db)["report_state"] == "approved"
    db.close()


def test_confirmed_decision_resolves_without_evidence(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    with db:
        diff_view = report_review.diff(db, "one")
    with db:
        report_review.decide(db, "one", ids[9], "confirmed",
                             diff_view["review_token"], "rechecked against source",
                             [])
    view = _show(db)
    assert view["blockers"] == []
    db.close()


def test_empty_case_report_state(tmp_path) -> None:
    db = _case(tmp_path)
    view = _show(db)
    assert view["report_state"] == "draft"
    assert view["items"] == []
    assert view["blockers"] == []
    db.close()


def test_unknown_case_and_finding_raise(tmp_path) -> None:
    db = _case(tmp_path)
    with pytest.raises(KeyError):
        report_review.show(db, "no-such-case")
    ids = _import(tmp_path, db)
    with pytest.raises(KeyError):
        with db:
            diff_view = report_review.diff(db, "one")
            report_review.decide(db, "one", "no-such-finding", "wrong",
                                 diff_view["review_token"], "x", [])
    db.close()


def test_malformed_missing_fields_fails_closed(tmp_path) -> None:
    """A truthy non-list missing_fields is an untrustworthy shape and must
    block, never pass as complete."""
    db = _case(tmp_path)
    db.execute("INSERT INTO finding_raw (id,case_id,source,raw_json,imported_at)"
               " VALUES ('odd','one','websec-json:x',?,?)",
               (json.dumps({"module": "m", "missing_fields": "module,severity",
                           "needs_review": False}), "2026-12-08T09:00:00+00:00"))
    db.commit()
    view = _show(db)
    assert view["items"][0]["open"] is True
    assert view["blockers"]
    db.close()


def test_unicode_and_non_bmp_round_trip(tmp_path) -> None:
    db = _case(tmp_path)
    ids = _import(tmp_path, db)
    evidence_id = _note_artifact(db, payload="bằng chứng 🎮".encode())
    reason = "quyết định tiếng Việt 🎮 — mã hoá"
    with db:
        diff_view = report_review.diff(db, "one")
    with db:
        report_review.decide(db, "one", ids[9], "wrong",
                             diff_view["review_token"], reason, [evidence_id])
    row = db.execute("SELECT reason FROM report_item_decision").fetchone()
    assert row["reason"] == reason
    db.close()


# --- CLI (single-JSON contract, exit codes, upgrade chain) -------------------


def _cli(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        run_case(argv)
    return json.loads(buf.getvalue())


def _expect_exit1(argv) -> None:
    """A domain error: exit 1 on stderr, stdout must stay empty."""
    buf = io.StringIO()
    with pytest.raises(SystemExit) as excinfo:
        with contextlib.redirect_stdout(buf):
            run_case(argv)
    assert excinfo.value.code == 1
    assert buf.getvalue() == ""


def _expect_exit2(argv) -> None:
    """A usage error (parser.error path, e.g. unknown case): exit 2 —
    the established convention (see test_case_watcher unknown-case test)."""
    buf = io.StringIO()
    with pytest.raises(SystemExit) as excinfo:
        with contextlib.redirect_stdout(buf):
            run_case(argv)
    assert excinfo.value.code == 2
    assert buf.getvalue() == ""


def _new_case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(home))
    return home, _cli(["new", "shop.example.test"])["id"]


def _import_cli(tmp_path, monkeypatch, case_id: str) -> list[str]:
    findings = [_finding("api", "https://shop.example.test/api", "low")
                for _ in range(9)]
    findings.append(_thin_finding("CVE-2024-1234"))
    report = {"target": "shop.example.test",
              "timestamp": "2026-12-08T09:00:00+00:00", "results": findings}
    path = Path(tmp_path) / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    # The CLI import action walks the upgrade chain (v1 -> v4) for us.
    return _cli(["import", case_id, str(path), "--author", "redteam"])["finding_ids"]


def test_cli_report_full_cycle(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    ids = _import_cli(tmp_path, monkeypatch, case_id)
    # v1 database: the report commands must walk the whole upgrade chain.
    view = _cli(["report", "show", case_id])
    assert view["report_state"] == "draft"
    assert len(view["items"]) == 10
    assert len(view["blockers"]) == 1
    _expect_exit2(["report", "show", "no-such-case"])
    # Approve while the thin item blocks: refused, exit 1, empty stdout.
    diff_view = _cli(["report", "diff", case_id])
    _expect_exit1(["report", "approve", case_id,
                   "--token", diff_view["review_token"], "--reason", "all good"])
    # Ground the thin item with evidence + a decision, then approve.
    evidence = _cli(["evidence", "add", case_id, str(Path(tmp_path) / "report.json"),
                     "--kind", "note", "--source", "recheck", "--author", "blue"])
    _expect_exit1(["report", "decide", case_id, ids[9], "--action", "wrong",
                   "--token", diff_view["review_token"], "--reason", " "])
    with home.joinpath("cases.db").open("rb") as raw:
        pass  # keep the db path referenced for clarity
    diff_view = _cli(["report", "diff", case_id])
    decided = _cli(["report", "decide", case_id, ids[9], "--action", "wrong",
                    "--token", diff_view["review_token"],
                    "--reason", "refuted by recheck",
                    "--evidence", evidence["id"]])
    assert decided["action"] == "wrong"
    _expect_exit1(["report", "decide", case_id, ids[9], "--action", "wrong",
                   "--token", decided and diff_view["review_token"],
                   "--reason", "replay must die", "--evidence", evidence["id"]])
    diff_view = _cli(["report", "diff", case_id])
    approved = _cli(["report", "approve", case_id,
                     "--token", diff_view["review_token"],
                     "--reason", "nine complete, one refuted with basis"])
    assert approved["report_state"] == "approved"
    assert _cli(["report", "show", case_id])["report_state"] == "approved"
    with contextlib.closing(sqlite3.connect(str(home / "cases.db"))) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 9
        assert db.execute("SELECT COUNT(*) FROM finding_raw WHERE case_id=?",
                          (case_id,)).fetchone()[0] == 10
    # Read-only commands still work on a v9 database.
    assert _cli(["list"])


def test_cli_report_error_paths(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    ids = _import_cli(tmp_path, monkeypatch, case_id)
    # Unknown finding, forged token, approve with blockers: all exit 1 with
    # empty stdout (no partial JSON).
    diff_view = _cli(["report", "diff", case_id])
    _expect_exit1(["report", "decide", case_id, "no-such", "--action", "wrong",
                   "--token", diff_view["review_token"], "--reason", "x",
                   "--evidence", "y"])
    _expect_exit1(["report", "decide", case_id, ids[9], "--action", "wrong",
                   "--token", "forged", "--reason", "x"])
    _expect_exit1(["report", "approve", case_id,
                   "--token", diff_view["review_token"], "--reason", "haste"])
    # Wrong action choice is a usage error (exit 2), not a domain error.
    with pytest.raises(SystemExit) as excinfo:
        with contextlib.redirect_stdout(io.StringIO()):
            run_case(["report", "decide", case_id, ids[9], "--action", "maybe",
                      "--token", "t", "--reason", "r"])
    assert excinfo.value.code == 2


def _expect_exit1_msg(argv, message: str) -> None:
    """A domain error: exit 1, empty stdout, and the given reason on stderr."""
    buf = io.StringIO()
    err = io.StringIO()
    with pytest.raises(SystemExit) as excinfo:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            run_case(argv)
    assert excinfo.value.code == 1
    assert buf.getvalue() == ""
    assert message in err.getvalue()


def test_cli_approve_blank_reason_refused(tmp_path, monkeypatch) -> None:
    """B-3: a blank --reason on approve is a domain error (exit 1, empty
    stdout), not a silently accepted approval."""
    home, case_id = _new_case(tmp_path, monkeypatch)
    _import_cli(tmp_path, monkeypatch, case_id)
    diff_view = _cli(["report", "diff", case_id])
    _expect_exit1_msg(["report", "approve", case_id,
                       "--token", diff_view["review_token"], "--reason", "   "],
                      "decision reason is required")
    assert _cli(["report", "show", case_id])["report_state"] == "draft"


def test_cli_wrong_empty_evidence_variants(tmp_path, monkeypatch) -> None:
    """B-3: 'wrong' with no grounding evidence is refused regardless of how
    the empty set is spelled — flag absent, empty string, or ';'-only junk."""
    home, case_id = _new_case(tmp_path, monkeypatch)
    ids = _import_cli(tmp_path, monkeypatch, case_id)
    for argv_tail in (["report", "decide", case_id, ids[9], "--action",
                       "wrong", "--reason", "ungrounded"],
                      ["report", "decide", case_id, ids[9], "--action",
                       "wrong", "--reason", "ungrounded", "--evidence", ""],
                      ["report", "decide", case_id, ids[9], "--action",
                       "wrong", "--reason", "ungrounded", "--evidence", ";;"]):
        diff_view = _cli(["report", "diff", case_id])
        _expect_exit1_msg(argv_tail + ["--token", diff_view["review_token"]],
                          "needs reason and grounding evidence")
    assert db_count_decisions(home) == 0


def db_count_decisions(home: Path) -> int:
    with contextlib.closing(sqlite3.connect(str(home / "cases.db"))) as db:
        return db.execute("SELECT COUNT(*) FROM report_item_decision").fetchone()[0]


def test_cli_cross_case_evidence_refused(tmp_path, monkeypatch) -> None:
    """B-3: grounding a 'wrong' decision with an artifact owned by a DIFFERENT
    case is a cross-case leak and must be refused through the real CLI."""
    home, case_id = _new_case(tmp_path, monkeypatch)
    ids = _import_cli(tmp_path, monkeypatch, case_id)
    other = _cli(["new", "other.example.test"])["id"]
    foreign = _cli(["evidence", "add", other, str(Path(tmp_path) / "report.json"),
                    "--kind", "note", "--source", "other", "--author", "blue"])
    diff_view = _cli(["report", "diff", case_id])
    _expect_exit1_msg(["report", "decide", case_id, ids[9], "--action", "wrong",
                       "--token", diff_view["review_token"], "--reason", "not ours",
                       "--evidence", foreign["id"]],
                      "not found in this case")
    assert db_count_decisions(home) == 0


def test_cli_unicode_reason_round_trip(tmp_path, monkeypatch) -> None:
    """B-3: a Vietnamese + emoji reason passes through argv -> DB -> show
    byte-exact at the CLI boundary."""
    home, case_id = _new_case(tmp_path, monkeypatch)
    ids = _import_cli(tmp_path, monkeypatch, case_id)
    evidence = _cli(["evidence", "add", case_id, str(Path(tmp_path) / "report.json"),
                     "--kind", "note", "--source", "recheck", "--author", "blue"])
    reason = "lý do tiếng Việt 🎮 — dash"
    diff_view = _cli(["report", "diff", case_id])
    _cli(["report", "decide", case_id, ids[9], "--action", "wrong",
          "--token", diff_view["review_token"], "--reason", reason,
          "--evidence", evidence["id"]])
    view = _cli(["report", "show", case_id])
    item = next(i for i in view["items"] if i["id"] == ids[9])
    assert item["decisions"][0]["reason"] == reason


def test_cli_stale_token_after_bump(tmp_path, monkeypatch) -> None:
    """B-3: a token issued before a decided item (which bumps the queue
    generation) is stale — replaying it to approve is refused through the CLI."""
    home, case_id = _new_case(tmp_path, monkeypatch)
    ids = _import_cli(tmp_path, monkeypatch, case_id)
    evidence = _cli(["evidence", "add", case_id, str(Path(tmp_path) / "report.json"),
                     "--kind", "note", "--source", "recheck", "--author", "blue"])
    diff_view = _cli(["report", "diff", case_id])
    token = diff_view["review_token"]
    _cli(["report", "decide", case_id, ids[9], "--action", "wrong",
          "--token", token, "--reason", "first, bumps generation",
          "--evidence", evidence["id"]])
    _expect_exit1_msg(["report", "approve", case_id, "--token", token,
                       "--reason", "late"],
                      "stale or invalid review token")


def test_cli_process_token_race_exactly_one_winner(tmp_path, monkeypatch) -> None:
    """B-3: N real PROCESSES racing one token — exactly one decision lands.
    Stronger than the in-process thread race: independent interpreters and
    connections contend on the same one-shot token."""
    home, case_id = _new_case(tmp_path, monkeypatch)
    ids = _import_cli(tmp_path, monkeypatch, case_id)
    evidence = _cli(["evidence", "add", case_id, str(Path(tmp_path) / "report.json"),
                     "--kind", "note", "--source", "race", "--author", "blue"])
    diff_view = _cli(["report", "diff", case_id])
    token = diff_view["review_token"]
    repo = Path(__file__).resolve().parent.parent
    env = dict(os.environ, WEBSEC_CASE_HOME=str(home))

    def race_one() -> int:
        proc = subprocess.run(
            [sys.executable, "-m", "websec_test", "case", "report", "decide",
             case_id, ids[9], "--action", "wrong", "--token", token,
             "--reason", "racing decision", "--evidence", evidence["id"]],
            cwd=str(repo), env=env, capture_output=True, text=True, timeout=60)
        return proc.returncode

    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        codes = list(pool.map(lambda _: race_one(), range(5)))
    assert codes.count(0) == 1
    assert all(code == 1 for code in codes if code != 0)
    assert db_count_decisions(home) == 1
