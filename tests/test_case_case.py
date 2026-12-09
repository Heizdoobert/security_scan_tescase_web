import json
import os
import sqlite3
import subprocess
import sys

import pytest

from websec_test.case_cli import run_case


def test_explicit_new_and_reopen(monkeypatch, tmp_path, capsys) -> None:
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


def test_unknown_schema_kept(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(tmp_path))
    with sqlite3.connect(tmp_path / "cases.db") as db:
        db.execute("PRAGMA user_version=9")
    (tmp_path / "cases.db").chmod(0o600)
    with pytest.raises(SystemExit):
        run_case(["new", "demo"])
    with sqlite3.connect(tmp_path / "cases.db") as db:
        assert db.execute("PRAGMA user_version").fetchone() == (9,)
        assert not db.execute("SELECT * FROM sqlite_master").fetchall()


def test_case_reopens_in_new_process(tmp_path) -> None:
    env = {**os.environ, "WEBSEC_CASE_HOME": str(tmp_path)}
    command = [sys.executable, "-m", "websec_test", "case"]
    created = subprocess.run(command + ["new", "demo"], env=env, capture_output=True,
                             text=True, check=True)
    case = json.loads(created.stdout)
    reopened = subprocess.run(command + ["show", case["id"]], env=env,
                             capture_output=True, text=True, check=True)
    assert json.loads(reopened.stdout) == case


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_shared_existing_storage_rejected_on_new_and_read(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(tmp_path))
    run_case(["new", "private"])
    case = json.loads(capsys.readouterr().out)
    db_path = tmp_path / "cases.db"
    db_path.chmod(0o644)
    for action in (["new", "secret"], ["show", case["id"]], ["list"]):
        with pytest.raises(SystemExit) as error:
            run_case(action)
        assert error.value.code == 1
    assert sqlite3.connect(db_path).execute("SELECT count(*) FROM casefile").fetchone() == (1,)
    db_path.chmod(0o600)
    tmp_path.chmod(0o755)
    with pytest.raises(SystemExit):
        run_case(["list"])


def test_symlink_and_nonregular_storage_rejected(monkeypatch, tmp_path) -> None:
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    db_path = root / "cases.db"
    db_path.mkdir()
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(root))
    with pytest.raises(SystemExit):
        run_case(["list"])
    db_path.rmdir()
    target = tmp_path / "outside.db"
    target.touch(mode=0o600)
    try:
        db_path.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(SystemExit):
        run_case(["new", "demo"])
    assert target.stat().st_size == 0
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(tmp_path / "linked"))
    (tmp_path / "linked").symlink_to(root, target_is_directory=True)
    with pytest.raises(SystemExit):
        run_case(["list"])


def test_case_evidence_upgrade_and_private_export(monkeypatch, tmp_path, capsys) -> None:
    root = tmp_path / "store"
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(root))
    run_case(["new", "example"])
    case = json.loads(capsys.readouterr().out)
    original = tmp_path / "input.log"
    original.write_bytes(b"binary\x00\xff\n")
    run_case(["evidence", "add", case["id"], str(original), "--kind", "log", "--source",
              "fixture", "--author", "analyst", "--observed-at", "2026-12-01T12:30:00Z"])
    observation = json.loads(capsys.readouterr().out)
    backups = list(root.glob("cases-v1-*.db"))
    assert len(backups) == 1
    with sqlite3.connect(backups[0]) as backup:
        assert backup.execute("PRAGMA user_version").fetchone() == (1,)
        assert backup.execute("SELECT id FROM casefile").fetchone() == (case["id"],)
        assert not backup.execute("SELECT name FROM sqlite_master WHERE name='artifact'").fetchall()
    output = tmp_path / "copy.log"
    command = ["evidence", "read", case["id"], observation["id"], "--output", str(output)]
    run_case(command)
    assert output.read_bytes() == original.read_bytes()
    assert output.stat().st_mode & 0o077 == 0
    output.write_bytes(b"existing")
    with pytest.raises(SystemExit):
        run_case(command)
    assert output.read_bytes() == b"existing"


def test_review_cli_rejects_stale_preview(tmp_path) -> None:
    env = {**os.environ, "WEBSEC_CASE_HOME": str(tmp_path / "private")}

    def command(*args: str) -> dict:
        result = subprocess.run([sys.executable, "-m", "websec_test", "case", *args],
                                env=env, capture_output=True, text=True, check=True)
        return json.loads(result.stdout)

    case = command("new", "review")
    evidence = tmp_path / "log"
    evidence.write_bytes(b"review evidence")
    item = command("evidence", "add", case["id"], str(evidence),
                   "--kind", "log", "--source", "fixture", "--author", "reviewer")
    first = command("review", "diff", case["id"], item["proposal_id"])
    second = command("review", "diff", case["id"], item["proposal_id"])
    command("review", "accept", case["id"], item["proposal_id"],
            "--token", first["review_token"], "--reason", "checked")
    stale = subprocess.run([sys.executable, "-m", "websec_test", "case", "review", "accept",
                            case["id"], item["proposal_id"], "--token", second["review_token"],
                            "--reason", "checked"], env=env, capture_output=True, text=True)
    assert stale.returncode != 0
    assert command("show", case["id"])["head_revision_id"] != case["head_revision_id"]
    history = command("review", "history", case["id"])
    assert len(history) == 2


def test_legacy_v2_artifacts_queued_once(monkeypatch, tmp_path, capsys) -> None:
    from io import BytesIO
    from websec_test.artifacts import add_artifact
    from websec_test.store import upgrade_evidence_schema

    root = tmp_path / "store"
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(root))
    run_case(["new", "legacy"])
    case = json.loads(capsys.readouterr().out)
    path = root / "cases.db"
    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        upgrade_evidence_schema(db, path)
        add_artifact(db, case["id"], BytesIO(b"old"), "log", "legacy", "reviewer", None)
    for _ in range(2):
        run_case(["review", "list", case["id"]])
        assert len(json.loads(capsys.readouterr().out)) == 1
    run_case(["show", case["id"]])
    assert json.loads(capsys.readouterr().out)["head_revision_id"] == case["head_revision_id"]
    backups = list(root.glob("cases-v2-*.db"))
    assert len(backups) == 1
    with sqlite3.connect(backups[0]) as backup:
        assert backup.execute("PRAGMA user_version").fetchone() == (2,)
        assert backup.execute("SELECT count(*) FROM artifact").fetchone() == (1,)
        assert not backup.execute("SELECT name FROM sqlite_master WHERE name='proposal'").fetchall()


def test_cli_hunter_sync_reconciles_source(tmp_path) -> None:
    env = {**os.environ, "WEBSEC_CASE_HOME": str(tmp_path / "private")}

    def command(*args: str) -> dict:
        result = subprocess.run([sys.executable, "-m", "websec_test", "case", *args],
                                env=env, capture_output=True, text=True, check=True)
        return json.loads(result.stdout)

    case = command("new", "hunter-case")
    hunter = tmp_path / "hunter.db"
    with sqlite3.connect(hunter) as src:
        src.executescript("""
            CREATE TABLE findings (
                site TEXT NOT NULL, cve_id TEXT NOT NULL, matched_tech TEXT NOT NULL,
                matched_version TEXT NOT NULL DEFAULT '', ecosystem TEXT NOT NULL DEFAULT '',
                affected_pkg TEXT NOT NULL DEFAULT '', range_min TEXT NOT NULL DEFAULT '',
                range_max TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT '',
                cvss_score REAL, kev INTEGER NOT NULL DEFAULT 0,
                confidence TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'kept' CHECK (status IN ('kept','dropped')),
                reason TEXT NOT NULL DEFAULT '', "references" TEXT NOT NULL DEFAULT '',
                detected_at TEXT NOT NULL, UNIQUE(site, cve_id, matched_tech));
            CREATE TABLE fingerprints (
                id INTEGER PRIMARY KEY AUTOINCREMENT, site TEXT NOT NULL,
                started TEXT NOT NULL, tech TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '',
                UNIQUE(site, tech));
            CREATE TABLE assess_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, site TEXT NOT NULL,
                category TEXT NOT NULL, check_id TEXT NOT NULL, title TEXT NOT NULL,
                severity TEXT NOT NULL, cvss_score REAL,
                cvss_vector TEXT NOT NULL DEFAULT '', cwe TEXT NOT NULL DEFAULT '',
                owasp TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
                impact TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '',
                remediation TEXT NOT NULL DEFAULT '', "references" TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'found', created_at TEXT NOT NULL,
                UNIQUE(site, check_id));
            INSERT INTO findings (site, cve_id, matched_tech, status, detected_at, severity)
            VALUES ('shop', 'CVE-1', 'nginx', 'kept', '2026-12-08T00:00:00Z', 'high');
        """)
    result = command("hunter-sync", case["id"], str(hunter))
    assert result["status"] == "ok"
    assert result["snapshots"] == 1
    assert result["proposals_queued"] == 1
    # Schema migrated v1 -> v5 through the real CLI path.
    with sqlite3.connect(tmp_path / "private" / "cases.db") as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5
        assert db.execute("SELECT COUNT(*) FROM source_snapshot").fetchone()[0] == 1
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_cli_imports_current_and_legacy_reports(monkeypatch, tmp_path, capsys) -> None:
    root = tmp_path / "store"
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(root))
    run_case(["new", "report-case"])
    case = json.loads(capsys.readouterr().out)

    # Current-format report: 2 findings, only the fail one queues a proposal.
    current = tmp_path / "current.json"
    current.write_text(json.dumps({
        "target": "https://shop.example.test",
        "timestamp": "2026-12-08T07:30:00+00:00",
        "results": [
            {"module": "configuration", "test_name": "headers", "status": "pass",
             "severity": "info", "endpoint": "/headers", "expected": "secure",
             "actual": "HSTS present", "recommendation": ""},
            {"module": "injection", "test_name": "sqli_login", "status": "fail",
             "severity": "critical", "endpoint": "/login", "expected": "reject",
             "actual": "error-based SQLi response", "recommendation": "use parameters"},
        ],
    }), encoding="utf-8")
    run_case(["import", case["id"], str(current), "--author", "analyst"])
    first = json.loads(capsys.readouterr().out)
    assert len(first["finding_ids"]) == 2
    assert len(first["proposal_ids"]) == 1
    run_case(["import", case["id"], str(current), "--author", "analyst"])
    second = json.loads(capsys.readouterr().out)
    assert second["finding_ids"] == first["finding_ids"]
    assert second["skipped"] == "duplicate"

    # Legacy report missing most fields still imports and is flagged.
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps({
        "target": "http://legacy.example.test",
        "results": [{"test_name": "old_check", "status": "warn", "evidence": "string only"}],
    }), encoding="utf-8")
    run_case(["import", case["id"], str(legacy), "--author", "analyst"])
    third = json.loads(capsys.readouterr().out)
    assert len(third["finding_ids"]) == 1
    assert len(third["proposal_ids"]) == 1
    run_case(["review", "list", case["id"]])
    pending = json.loads(capsys.readouterr().out)
    assert len(pending) == 2
    first_proposal = pending[0]
    run_case(["review", "diff", case["id"], first_proposal["id"]])
    preview = json.loads(capsys.readouterr().out)
    run_case(["review", "accept", case["id"], first_proposal["id"],
             "--token", preview["review_token"], "--reason", "checked"])
    capsys.readouterr()  # clear the accept output
    run_case(["show", case["id"]])
    assert json.loads(capsys.readouterr().out)["head_revision_id"] != case["head_revision_id"]
