"""T6: the watcher keeps a Hunter source flowing into the case queue after the CLI closes.

Acceptance: within the 10-minute budget while the machine is awake, source
commits reach the queue; restart, a locked database and sleep/wake never
duplicate items; the CLI shows the last success and a lag warning.
"""
import contextlib
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from contextlib import closing

import pytest

from websec_test import hunter_import, watcher
from websec_test.case_cli import run_case


def _connect(path) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


HUNTER_SCHEMA = """
CREATE TABLE sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE,
    permission TEXT NOT NULL CHECK (permission IN ('safe','full')),
    notes TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL
);
CREATE TABLE findings (
    site TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    matched_tech TEXT NOT NULL,
    matched_version TEXT NOT NULL DEFAULT '',
    ecosystem TEXT NOT NULL DEFAULT '',
    affected_pkg TEXT NOT NULL DEFAULT '',
    range_min TEXT NOT NULL DEFAULT '',
    range_max TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    cvss_score REAL,
    kev INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'kept' CHECK (status IN ('kept','dropped')),
    reason TEXT NOT NULL DEFAULT '',
    "references" TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL,
    UNIQUE(site, cve_id, matched_tech)
);
CREATE TABLE fingerprints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site TEXT NOT NULL,
    started TEXT NOT NULL,
    tech TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    UNIQUE(site, tech)
);
CREATE TABLE assess_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site TEXT NOT NULL,
    category TEXT NOT NULL,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss_score REAL,
    cvss_vector TEXT NOT NULL DEFAULT '',
    cwe TEXT NOT NULL DEFAULT '',
    owasp TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    impact TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    "references" TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'found',
    created_at TEXT NOT NULL,
    UNIQUE(site, check_id)
);
"""


def _make_hunter_db(path: Path, findings: list[tuple]) -> None:
    with sqlite3.connect(path) as db:
        db.executescript(HUNTER_SCHEMA)
        db.execute("INSERT INTO sites (url,name,permission,added_at) VALUES "
                   "('https://shop.example.test','shop','safe','2026-12-08T00:00:00Z')")
        db.executemany(
            "INSERT INTO findings (site,cve_id,matched_tech,status,detected_at,severity) "
            "VALUES (?,?,?,?,?,?)",
            [(row[0], row[1], row[2], row[3], "2026-12-08T00:00:00Z", row[4])
             for row in findings])


def _prepare_case(db: sqlite3.Connection) -> None:
    from websec_test import artifacts, review

    db.execute("""CREATE TABLE casefile (id TEXT PRIMARY KEY,
        head_revision_id TEXT NOT NULL, queue_generation INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (id,head_revision_id) REFERENCES revision(case_id,id)
        DEFERRABLE INITIALLY DEFERRED)""")
    db.execute("""CREATE TABLE revision (id TEXT PRIMARY KEY, case_id TEXT NOT NULL
        REFERENCES casefile(id), created_at TEXT NOT NULL, UNIQUE(case_id,id))""")
    db.execute("INSERT INTO casefile (id,head_revision_id) VALUES ('one','head-one')")
    db.execute("INSERT INTO revision (id,case_id,created_at) VALUES ('head-one','one',"
               "'2026-12-08T00:00:00+00:00')")
    artifacts.create_schema(db)
    review.create_schema(db)
    hunter_import.create_schema(db)
    watcher.create_schema(db)
    db.commit()


def _case(db_path):
    db = _connect(str(db_path))
    _prepare_case(db)
    return db


def _state(db: sqlite3.Connection):
    return db.execute("SELECT * FROM watcher_state WHERE case_id='one'").fetchone()


def _tick(db, hunter, **kw):
    kw.setdefault("base_delay", 0)
    kw.setdefault("sleep", lambda s: None)
    with db:
        return watcher.sync_with_retry(db, "one", hunter, **kw)


# --- tick: success, retry, failure -----------------------------------------


def test_tick_records_success_and_fills_queue(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _case(tmp_path / "case.db")
    result = _tick(db, hunter)
    assert result["attempts"] == 1
    state = _state(db)
    assert state["last_success_at"]
    assert state["consecutive_failures"] == 0
    assert state["last_error"] is None
    assert db.execute("SELECT COUNT(*) FROM hunter_proposal WHERE status='pending'"
                      "").fetchone()[0] == 1
    db.close()


def test_busy_database_is_retried_then_succeeds(tmp_path, monkeypatch) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _case(tmp_path / "case.db")
    real = hunter_import.sync_hunter
    calls = {"n": 0}

    def flaky(db, case_id, path):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise sqlite3.OperationalError("database is locked")
        return real(db, case_id, path)

    monkeypatch.setattr(hunter_import, "sync_hunter", flaky)
    result = _tick(db, hunter)
    assert result["attempts"] == 3
    assert _state(db)["consecutive_failures"] == 0
    # One committed transaction: no partial snapshot from the failed attempts.
    assert db.execute("SELECT COUNT(*) FROM source_snapshot").fetchone()[0] == 1
    db.close()


def test_busy_exhaustion_records_failure_and_raises(tmp_path, monkeypatch) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _case(tmp_path / "case.db")

    def always_busy(db, case_id, path):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(hunter_import, "sync_hunter", always_busy)
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        watcher.sync_with_retry(db, "one", hunter, attempts=4, base_delay=0,
                                sleep=lambda s: None)
    state = _state(db)
    # One failed tick = one recorded failure (retries are internal to the tick).
    assert state["consecutive_failures"] == 1
    assert "locked" in state["last_error"]
    assert db.execute("SELECT COUNT(*) FROM source_snapshot").fetchone()[0] == 0
    db.close()


def test_non_busy_sqlite_error_is_recorded_not_retried(tmp_path, monkeypatch) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _case(tmp_path / "case.db")
    calls = {"n": 0}

    def denied(db, case_id, path):
        calls["n"] += 1
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(hunter_import, "sync_hunter", denied)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        watcher.sync_with_retry(db, "one", hunter, attempts=5, base_delay=0,
                                sleep=lambda s: None)
    assert calls["n"] == 1
    assert _state(db)["consecutive_failures"] == 1
    db.close()


def test_bad_source_failure_is_recorded_for_status(tmp_path) -> None:
    db = _case(tmp_path / "case.db")
    with pytest.raises(hunter_import.HunterSourceError):
        watcher.sync_with_retry(db, "one", tmp_path / "missing.db", base_delay=0,
                                sleep=lambda s: None)
    state = _state(db)
    assert state["consecutive_failures"] == 1
    assert "HunterSourceError" in state["last_error"]
    db.close()


def test_restart_does_not_duplicate_queue_items(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db_path = tmp_path / "case.db"
    db = _case(db_path)
    _tick(db, hunter)
    proposals = db.execute("SELECT COUNT(*) FROM hunter_proposal").fetchone()[0]
    pending = db.execute("SELECT COUNT(*) FROM hunter_proposal WHERE status='pending'"
                         "").fetchone()[0]
    db.close()  # the terminal closed / the service restarted
    db = _connect(str(db_path))
    _tick(db, hunter)
    assert db.execute("SELECT COUNT(*) FROM hunter_proposal").fetchone()[0] == proposals
    assert db.execute("SELECT COUNT(*) FROM hunter_proposal WHERE status='pending'"
                      "").fetchone()[0] == pending
    db.close()


# --- run loop ----------------------------------------------------------------


def test_loop_stops_between_ticks(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _case(tmp_path / "case.db")
    stop = threading.Event()

    def on_tick(ok, result):
        assert ok
        stop.set()

    summary = watcher.run_loop(db, "one", hunter, interval=0.01, stop=stop,
                               on_tick=on_tick, base_delay=0, sleep=lambda s: None)
    assert summary["ticks"] == 1
    assert summary["failures"] == 0
    db.close()


def test_loop_survives_bad_source_and_reports(tmp_path) -> None:
    db = _case(tmp_path / "case.db")
    stop = threading.Event()

    def on_tick(ok, result):
        assert not ok
        stop.set()

    summary = watcher.run_loop(db, "one", tmp_path / "missing.db", interval=0.01,
                               stop=stop, on_tick=on_tick, base_delay=0,
                               sleep=lambda s: None)
    assert summary["failures"] == 1
    state = _state(db)
    assert state["consecutive_failures"] == 1
    assert "HunterSourceError" in state["last_error"]
    db.close()


def test_loop_keeps_going_after_one_bad_source(tmp_path, monkeypatch) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _case(tmp_path / "case.db")
    seen = []

    def on_tick(ok, result):
        seen.append(ok)
        if len(seen) == 2:
            stop.set()

    stop = threading.Event()
    # First tick: source moved away (failure). Second tick: back (success).
    ticks = {"n": 0}
    real = hunter_import.sync_hunter

    def moved(db, case_id, path):
        ticks["n"] += 1
        if ticks["n"] == 1:
            raise hunter_import.HunterSourceError("hunter source missing tables")
        return real(db, case_id, path)

    monkeypatch.setattr(hunter_import, "sync_hunter", moved)
    summary = watcher.run_loop(db, "one", hunter, interval=0.01, stop=stop,
                               on_tick=on_tick, base_delay=0, sleep=lambda s: None)
    assert seen == [False, True]
    assert summary["ticks"] == 2 and summary["failures"] == 1
    assert _state(db)["last_success_at"]
    db.close()


# --- status ------------------------------------------------------------------


def test_status_fresh_has_no_warning(tmp_path) -> None:
    db = _case(tmp_path / "case.db")
    st = watcher.read_status(db, "one")
    assert st["synced"] is False
    assert st["warn"] is False
    assert st["warn_reasons"] == []
    db.close()


def test_status_shows_success_and_lag_warning(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    db = _case(tmp_path / "case.db")
    _tick(db, hunter)
    st = watcher.read_status(db, "one")
    assert st["synced"] is True
    assert st["warn"] is False
    last_success = datetime.fromisoformat(st["last_success_at"]).timestamp()
    # Source changed 100s after the last sync and is still not picked up 900s on.
    os.utime(hunter, (last_success + 100, last_success + 100))
    now = datetime.fromtimestamp(last_success + 1000, tz=timezone.utc)
    st = watcher.read_status(db, "one", now=now)
    assert st["warn"] is True
    assert st["source_pending_since_sync"] is True
    assert any("still not synced" in reason for reason in st["warn_reasons"])
    db.close()


def test_status_warns_on_recorded_failures(tmp_path) -> None:
    db = _case(tmp_path / "case.db")
    with pytest.raises(hunter_import.HunterSourceError):
        watcher.sync_with_retry(db, "one", tmp_path / "missing.db", base_delay=0,
                                sleep=lambda s: None)
    st = watcher.read_status(db, "one")
    assert st["warn"] is True
    assert st["last_error"]
    assert any("consecutive failures" in reason for reason in st["warn_reasons"])
    db.close()


# --- systemd user service ------------------------------------------------------


def _fake_run():
    calls = []

    def run(args):
        calls.append(args)
        return "ok"

    return run, calls


def test_install_writes_private_unit_and_enables(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    run, calls = _fake_run()
    result = watcher.service_command("watcher-install", "one", hunter_path=hunter,
                                     unit_dir=tmp_path / "units", run=run)
    unit = Path(result["unit"])
    assert unit.exists()
    assert unit.stat().st_mode & 0o777 == 0o600
    text = unit.read_text()
    assert "websec-watcher-one" in unit.name
    assert "watcher-run one" in text
    assert str(hunter) in text
    assert "Restart=on-failure" in text
    assert calls == [["daemon-reload"],
                     ["enable", "--now", "websec-watcher-one.service"]]


def test_render_unit_is_deterministic() -> None:
    a = watcher.render_unit("one", "/tmp/h.db", interval=120.0,
                            case_home="/tmp/case-home", python="/usr/bin/python3")
    b = watcher.render_unit("one", "/tmp/h.db", interval=120.0,
                            case_home="/tmp/case-home", python="/usr/bin/python3")
    assert a == b
    assert "ExecStart=/usr/bin/python3 -m websec_test case watcher-run one /tmp/h.db" \
        in a
    # A startup failure (e.g. case deleted) must not become a restart storm.
    assert "StartLimitIntervalSec=300" in a
    assert "StartLimitBurst=5" in a


def test_render_unit_rejects_unsafe_values() -> None:
    kwargs = dict(case_home="/tmp/case-home", python="/usr/bin/python3")
    # A space splits the ExecStart argv; a newline injects unit directives;
    # $ and ` are expanded by systemd; = starts a new assignment.
    for hunter in ("/tmp/my dir/hunter.db",
                   "/tmp/evil\nExecStartPre=touch /pwned",
                   "/tmp/$EVIL.db", "/tmp/`id`.db"):
        with pytest.raises(watcher.WatcherServiceError, match="hunter_db path"):
            watcher.render_unit("one", hunter, interval=120.0, **kwargs)
    with pytest.raises(watcher.WatcherServiceError, match="WEBSEC_CASE_HOME"):
        watcher.render_unit("one", "/tmp/h.db", interval=120.0,
                            case_home="/tmp/case\nEnvironment=PATH=/evil",
                            python="/usr/bin/python3")
    for case_id in ("one\nExecStartPost=touch /pwned", "a/b", "a b", ""):
        with pytest.raises(watcher.WatcherServiceError, match="case id"):
            watcher.render_unit(case_id, "/tmp/h.db", interval=120.0, **kwargs)


def test_install_refuses_symlinked_unit_path(tmp_path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("do not overwrite")
    units = tmp_path / "units"
    units.mkdir()
    (units / "websec-watcher-one.service").symlink_to(victim)
    with pytest.raises(watcher.WatcherServiceError, match="non-regular"):
        watcher.service_command("watcher-install", "one", hunter_path=tmp_path / "h.db",
                                unit_dir=units, run=lambda args: "")
    assert victim.read_text() == "do not overwrite"


def test_uninstall_removes_unit(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    run, _ = _fake_run()
    watcher.service_command("watcher-install", "one", hunter_path=hunter,
                            unit_dir=tmp_path / "units", run=run)
    run, calls = _fake_run()
    result = watcher.service_command("watcher-uninstall", "one",
                                     unit_dir=tmp_path / "units", run=run)
    assert result["removed"] is True
    assert result["warnings"] is None
    assert not Path(result["unit"]).exists()
    assert ["disable", "--now", "websec-watcher-one.service"] in calls
    assert ["daemon-reload"] in calls


def test_uninstall_without_unit_is_clean(tmp_path) -> None:
    run, calls = _fake_run()
    result = watcher.service_command("watcher-uninstall", "one",
                                     unit_dir=tmp_path / "units", run=run)
    assert result["removed"] is False
    assert result["warnings"] is None
    assert calls == []


def test_uninstall_reports_every_failed_step(tmp_path) -> None:
    hunter = tmp_path / "hunter.db"
    run, _ = _fake_run()
    watcher.service_command("watcher-install", "one", hunter_path=hunter,
                            unit_dir=tmp_path / "units", run=run)

    def fail(args):
        raise watcher.WatcherServiceError(f"systemctl {args[0]} failed")

    result = watcher.service_command("watcher-uninstall", "one",
                                     unit_dir=tmp_path / "units", run=fail)
    assert result["removed"] is True
    assert len(result["warnings"]) == 2
    assert any("disable" in w for w in result["warnings"])
    assert any("daemon-reload" in w for w in result["warnings"])


def test_install_validates_inputs(tmp_path) -> None:
    with pytest.raises(watcher.WatcherServiceError, match="hunter_db path"):
        watcher.service_command("watcher-install", "one", unit_dir=tmp_path,
                                run=lambda args: "")
    with pytest.raises(watcher.WatcherServiceError, match="positive"):
        watcher.service_command("watcher-install", "one",
                                hunter_path=tmp_path / "h.db", interval=0,
                                unit_dir=tmp_path, run=lambda args: "")
    with pytest.raises(ValueError, match="unknown"):
        watcher.service_command("watcher-bogus", "one", unit_dir=tmp_path,
                                run=lambda args: "")

    def boom(args):
        raise watcher.WatcherServiceError("systemctl missing")

    unit_path = watcher.unit_file_path("one", tmp_path)
    with pytest.raises(watcher.WatcherServiceError, match="systemctl"):
        watcher.service_command("watcher-install", "one", hunter_path=tmp_path / "h.db",
                                unit_dir=tmp_path, run=boom)
    # A failing systemctl must not leave a half-installed unit behind.
    assert not unit_path.exists()


# --- CLI -----------------------------------------------------------------------


def _cli(argv):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        run_case(argv)
    return json.loads(buf.getvalue())


def _new_case(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    monkeypatch.setenv("WEBSEC_CASE_HOME", str(home))
    return home, _cli(["new", "shop"])["id"]


def test_cli_watcher_run_once_and_status(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    hunter = home / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    out = _cli(["watcher-run", case_id, str(hunter), "--once"])
    assert out["attempts"] == 1
    st = _cli(["watcher-status", case_id])
    assert st["synced"] is True
    assert st["warn"] is False
    with closing(sqlite3.connect(str(home / "cases.db"))) as db:
        assert db.execute("SELECT COUNT(*) FROM hunter_proposal WHERE status='pending'"
                          "").fetchone()[0] == 1


def test_cli_watcher_run_upgrades_v5_to_v6(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    hunter = home / "hunter.db"
    _make_hunter_db(hunter, [("shop", "CVE-1", "nginx", "kept", "high")])
    _cli(["hunter-sync", case_id, str(hunter)])
    with closing(sqlite3.connect(str(home / "cases.db"))) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5
    _cli(["watcher-run", case_id, str(hunter), "--once"])
    with closing(sqlite3.connect(str(home / "cases.db"))) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 6
        assert db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                          "AND name='watcher_state'").fetchone()
    # Read-only commands must still work on a v6 database.
    assert _cli(["list"])
    assert _cli(["watcher-status", case_id])["synced"] is True


def test_cli_status_unknown_case_exits(tmp_path, monkeypatch) -> None:
    _new_case(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as excinfo:
        _cli(["watcher-status", "nope"])
    assert excinfo.value.code == 2


def test_cli_watcher_run_rejects_nonpositive_interval(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    hunter = home / "hunter.db"
    _make_hunter_db(hunter, [])
    with pytest.raises(SystemExit) as excinfo:
        _cli(["watcher-run", case_id, str(hunter), "--once", "--interval", "0"])
    assert excinfo.value.code == 2


def test_cli_watcher_run_rejects_nan_interval(tmp_path, monkeypatch) -> None:
    home, case_id = _new_case(tmp_path, monkeypatch)
    hunter = home / "hunter.db"
    _make_hunter_db(hunter, [])
    with pytest.raises(SystemExit) as excinfo:
        _cli(["watcher-run", case_id, str(hunter), "--once", "--interval", "nan"])
    assert excinfo.value.code == 2


def test_cli_loop_mode_records_failure_not_death(tmp_path, monkeypatch) -> None:
    """A bad source at service startup must become a recorded tick failure,
    not a process exit (the systemd restart-storm regression)."""
    home, case_id = _new_case(tmp_path, monkeypatch)
    repo = Path(__file__).resolve().parent.parent
    env = dict(os.environ, WEBSEC_CASE_HOME=str(home))
    proc = subprocess.Popen(
        [sys.executable, "-m", "websec_test", "case", "watcher-run", case_id,
         str(home / "missing.db"), "--interval", "0.05"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=repo)
    time.sleep(1.5)  # let a few ticks fail
    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=15)
    assert proc.returncode == 0
    summary = json.loads(out)  # one valid JSON document on stdout
    assert summary["failures"] >= 1
    st = _cli(["watcher-status", case_id])
    assert st["synced"] is False
    assert st["warn"] is True
    assert st["last_error"]


def test_cli_watcher_install_bad_source_exits(tmp_path, monkeypatch) -> None:
    _home, case_id = _new_case(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as excinfo:
        _cli(["watcher-install", case_id, str(tmp_path / "missing.db")])
    assert excinfo.value.code == 1
