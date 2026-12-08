import json
import sqlite3

import pytest

from websec_test.case_cli import run_case


def test_explicit_new_and_reopen(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(tmp_path))
    run_case(["list"])
    assert json.loads(capsys.readouterr().out) == []
    assert not (tmp_path / "cases.db").exists()
    created = []
    for _ in range(2):
        run_case(["new", "demo"])
        created.append(json.loads(capsys.readouterr().out))
    assert created[0]["id"] != created[1]["id"]
    for case in created:
        run_case(["show", case["id"]])
        assert json.loads(capsys.readouterr().out) == case
    with sqlite3.connect(tmp_path / "cases.db") as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute("SELECT count(*) FROM revision").fetchone() == (2,)


def test_unknown_schema_kept(monkeypatch, tmp_path):
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(tmp_path))
    with sqlite3.connect(tmp_path / "cases.db") as db:
        db.execute("PRAGMA user_version=9")
    with pytest.raises(SystemExit):
        run_case(["new", "demo"])
    with sqlite3.connect(tmp_path / "cases.db") as db:
        assert db.execute("PRAGMA user_version").fetchone() == (9,)
        assert not db.execute("SELECT * FROM sqlite_master").fetchall()
