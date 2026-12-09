"""Background reconciliation of a Hunter source into a case (T6, F02).

Wraps hunter_import.sync_hunter in a bounded-retry tick loop so source rows
keep reaching the case queue while the CLI is closed. Each tick is one
transaction: source snapshot, proposals and watcher state commit together, so
a restart, a locked database or a sleep/wake cycle never duplicates queue
items (the T5 unique keys already dedupe per logical key). Operational state
(last success, consecutive failures, last error, source path) lives in
watcher_state; the systemd user unit that runs the loop is generated here,
never hand-written.
"""

from datetime import datetime, timezone
import os
import re
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

from websec_test import hunter_import

#: SRS: while the machine is awake and the source stays readable, the queue
#: must record source commits within 10 minutes. The default poll interval
#: leaves room for bounded retries inside that budget.
WATCH_BUDGET_SECONDS = 600
DEFAULT_INTERVAL_SECONDS = 120.0
DEFAULT_ATTEMPTS = 5
DEFAULT_BASE_DELAY_SECONDS = 0.5


class WatcherServiceError(RuntimeError):
    """The OS service manager could not be driven (systemctl missing/failed)."""


def create_schema(db: sqlite3.Connection) -> None:
    """Extend a v5 case database within the caller's migration transaction."""
    db.execute("""CREATE TABLE IF NOT EXISTS watcher_state (
        case_id TEXT PRIMARY KEY REFERENCES casefile(id),
        source_path TEXT,
        last_success_at TEXT,
        last_error TEXT,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
    )""")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_busy(error: sqlite3.OperationalError) -> bool:
    message = str(error).lower()
    return "locked" in message or "busy" in message


def _safe_rollback(db: sqlite3.Connection) -> None:
    try:
        db.rollback()
    except sqlite3.Error:
        pass


def _record_success(db: sqlite3.Connection, case_id: str, source_path: str) -> None:
    db.execute("""INSERT INTO watcher_state
        (case_id, source_path, last_success_at, last_error,
         consecutive_failures, updated_at)
        VALUES (?, ?, ?, NULL, 0, ?)
        ON CONFLICT(case_id) DO UPDATE SET
            source_path=excluded.source_path,
            last_success_at=excluded.last_success_at,
            last_error=NULL,
            consecutive_failures=0,
            updated_at=excluded.updated_at""",
        (case_id, source_path, _utc_now(), _utc_now()))


def _record_failure(db: sqlite3.Connection, case_id: str, source_path: str,
                    error: BaseException) -> None:
    db.execute("""INSERT INTO watcher_state
        (case_id, source_path, last_success_at, last_error,
         consecutive_failures, updated_at)
        VALUES (?, ?, NULL, ?, 1, ?)
        ON CONFLICT(case_id) DO UPDATE SET
            source_path=excluded.source_path,
            last_error=excluded.last_error,
            consecutive_failures=watcher_state.consecutive_failures + 1,
            updated_at=excluded.updated_at""",
        (case_id, source_path, f"{type(error).__name__}: {error}", _utc_now()))


def _record_failure_best_effort(db: sqlite3.Connection, case_id: str,
                                source_path: str, error: BaseException) -> None:
    """Failure telemetry must never mask the error that caused it."""
    try:
        _safe_rollback(db)
        db.execute("BEGIN IMMEDIATE")
        _record_failure(db, case_id, source_path, error)
        db.commit()
    except sqlite3.Error:
        pass


def sync_with_retry(db: sqlite3.Connection, case_id: str, hunter_path: Path,
                    *, attempts: int = DEFAULT_ATTEMPTS,
                    base_delay: float = DEFAULT_BASE_DELAY_SECONDS,
                    sleep=time.sleep) -> dict:
    """One watched reconciliation tick with bounded retry on a busy database.

    Each attempt is its own write transaction: the Hunter snapshot, the queue
    proposals and the watcher state row commit together. Busy/locked errors are
    retried up to ``attempts`` times with exponential backoff; any other error
    (missing source, unsupported schema, unknown case) is recorded as a
    failure and re-raised without retrying.

    Requires the v6 schema (the watcher_state table); the CLI migrates first.
    """
    source_path = str(Path(hunter_path).resolve())
    last_error: BaseException | None = None
    for attempt in range(1, attempts + 1):
        try:
            _safe_rollback(db)
            if not db.in_transaction:
                db.execute("BEGIN IMMEDIATE")
            result = hunter_import.sync_hunter(db, case_id, hunter_path)
            _record_success(db, case_id, source_path)
            db.commit()
            return {**result, "attempts": attempt}
        except sqlite3.OperationalError as error:
            if not _is_busy(error):
                _record_failure_best_effort(db, case_id, source_path, error)
                raise
            _safe_rollback(db)
            last_error = error
            if attempt < attempts:
                sleep(base_delay * (2 ** (attempt - 1)))
        except (sqlite3.Error, hunter_import.HunterSourceError, KeyError) as error:
            # Deterministic failure (missing/bad source, unknown case): record
            # it for watcher-status, then re-raise — retrying would not help.
            _record_failure_best_effort(db, case_id, source_path, error)
            raise
    assert last_error is not None  # the loop only falls through after a busy error
    _record_failure_best_effort(db, case_id, source_path, last_error)
    raise last_error


def install_stop_signal() -> threading.Event:
    """Event set on SIGTERM/SIGINT so the service stops between ticks."""
    stop = threading.Event()

    def _handler(signum, frame):  # noqa: ANN001, ARG001 - signal signature
        stop.set()

    for name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            signal.signal(sig, _handler)
        except (ValueError, OSError):
            pass  # not the main thread, or unsupported on this platform
    return stop


def run_loop(db: sqlite3.Connection, case_id: str, hunter_path: Path, *,
             interval: float = DEFAULT_INTERVAL_SECONDS,
             stop: threading.Event | None = None,
             on_tick=None,
             attempts: int = DEFAULT_ATTEMPTS,
             base_delay: float = DEFAULT_BASE_DELAY_SECONDS,
             sleep=time.sleep) -> dict:
    """Tick until stopped; every tick failure is recorded and the loop goes on.

    ``on_tick(ok, result)`` observes each tick (tests and future logging hook
    in here). The inter-tick wait uses the stop event, so SIGTERM/SIGINT or a
    test setting the event ends the loop between ticks, never mid-transaction.
    """
    stop_event = stop if stop is not None else threading.Event()
    ticks = 0
    failures = 0
    last_result: dict | None = None
    last_error: str | None = None
    while not stop_event.is_set():
        ticks += 1
        try:
            last_result = sync_with_retry(db, case_id, hunter_path,
                                         attempts=attempts, base_delay=base_delay,
                                         sleep=sleep)
            last_error = None
        except Exception as error:  # a service loop must survive any tick failure
            failures += 1
            last_error = f"{type(error).__name__}: {error}"
        if on_tick is not None:
            on_tick(last_error is None, last_result)
        if stop_event.wait(interval):
            break
    return {"ticks": ticks, "failures": failures, "interval": interval,
            "last_result": last_result, "last_error": last_error}


def _status_shape(case_id: str, budget: int) -> dict:
    return {"case_id": case_id, "synced": False, "last_success_at": None,
            "seconds_since_success": None, "source_path": None,
            "source_pending_since_sync": False, "pending_seconds": None,
            "consecutive_failures": 0, "last_error": None,
            "warn": False, "warn_reasons": [], "budget_seconds": budget}


def _epoch(iso: str) -> float:
    return datetime.fromisoformat(iso).timestamp()


def read_status(db: sqlite3.Connection, case_id: str, *,
                now: datetime | None = None,
                budget: int = WATCH_BUDGET_SECONDS) -> dict:
    """Last success, lag and delay warning for one case (CLI watcher-status).

    The warning fires on recorded failures, on a source that changed since the
    last successful sync and has been pending longer than ``budget`` seconds,
    and never on a case the watcher has not seen yet (nothing is late until
    the service owns it).
    """
    now = now or datetime.now(timezone.utc)
    status = _status_shape(case_id, budget)
    has_table = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='watcher_state'"
    ).fetchone()
    if has_table is None:
        return status
    row = db.execute("SELECT * FROM watcher_state WHERE case_id=?",
                     (case_id,)).fetchone()
    if row is None:
        return status
    status["source_path"] = row["source_path"]
    status["consecutive_failures"] = row["consecutive_failures"]
    status["last_error"] = row["last_error"]
    status["last_success_at"] = row["last_success_at"]
    if row["last_success_at"]:
        status["synced"] = True
        status["seconds_since_success"] = now.timestamp() - _epoch(row["last_success_at"])
    reasons: list[str] = []
    if row["consecutive_failures"]:
        reasons.append(f"{row['consecutive_failures']} consecutive failures")
    if row["last_error"]:
        reasons.append(f"last error: {row['last_error']}")
    if row["source_path"]:
        source = Path(row["source_path"])
        if source.exists():
            modified = source.stat().st_mtime
            pending_since = row["last_success_at"] and modified > _epoch(row["last_success_at"])
            if pending_since:
                status["source_pending_since_sync"] = True
                status["pending_seconds"] = now.timestamp() - modified
                if status["pending_seconds"] > budget:
                    reasons.append(
                        f"source changed {status['pending_seconds']:.0f}s ago "
                        "and is still not synced")
    status["warn_reasons"] = reasons
    status["warn"] = bool(reasons)
    return status


def unit_file_name(case_id: str) -> str:
    return f"websec-watcher-{case_id}.service"


#: case ids are uuid4-style; anything else must not be able to shape the unit.
_UNIT_ID = re.compile(r"^[A-Za-z0-9._-]+$")
#: Characters that could split an ExecStart argv or inject unit directives.
_UNSAFE_UNIT_CHARS = "\n\r\t $`=\"'"


def _check_unit_safe(value: str, name: str) -> None:
    """Reject values that would break or spoof the generated systemd unit."""
    if not value or any(char in value for char in _UNSAFE_UNIT_CHARS):
        raise WatcherServiceError(f"unsafe {name} for a systemd unit: {value!r}")


def _write_private_unit(path: Path, text: str) -> None:
    """Write a 0600 unit file without following a planted symlink."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise WatcherServiceError(f"refusing to replace a non-regular unit file: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(text)


def unit_file_path(case_id: str, unit_dir: Path | str | None = None) -> Path:
    if unit_dir is None:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
        unit_dir = base / "systemd" / "user"
    return Path(unit_dir) / unit_file_name(case_id)


def render_unit(case_id: str, hunter_path: Path | str, *, interval: float,
                case_home: str | None = None, python: str | None = None) -> str:
    """Deterministic systemd *user* unit text for one watched case.

    Refuses values that systemd would split, expand or read as new directives
    (whitespace, newlines, $, backticks, quotes, =) instead of escaping them.
    """
    if not _UNIT_ID.match(case_id):
        raise WatcherServiceError(f"unsafe case id for a systemd unit: {case_id!r}")
    python = python or sys.executable
    hunter = Path(hunter_path).expanduser()
    if case_home is None:
        case_home = os.environ.get("WEBSEC_CASE_HOME") or str(Path.home() / ".websec-test")
    _check_unit_safe(python, "python interpreter path")
    _check_unit_safe(str(hunter), "hunter_db path")
    _check_unit_safe(str(case_home), "WEBSEC_CASE_HOME")
    return f"""[Unit]
Description=WebSec case watcher for {case_id}
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
ExecStart={python} -m websec_test case watcher-run {case_id} {hunter} --interval {interval:g}
Restart=on-failure
RestartSec=30
Environment=WEBSEC_CASE_HOME={case_home}
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=default.target
"""


def _systemctl(args: list[str]) -> str:
    try:
        completed = subprocess.run(["systemctl", "--user", *args],
                                   capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise WatcherServiceError(f"systemctl --user {' '.join(args)}: {error}") from error
    if completed.returncode != 0:
        detail = completed.stderr.strip() or f"exit {completed.returncode}"
        raise WatcherServiceError(f"systemctl --user {' '.join(args)}: {detail}")
    return completed.stdout.strip()


def service_command(action: str, case_id: str, *, hunter_path: Path | str | None = None,
                    interval: float = DEFAULT_INTERVAL_SECONDS,
                    unit_dir: Path | str | None = None,
                    run=_systemctl) -> dict:
    """Install or remove the systemd user unit for one watched case."""
    path = unit_file_path(case_id, unit_dir)
    if action == "watcher-uninstall":
        existed = path.exists()
        warnings: list[str] = []
        if existed:
            try:
                run(["disable", "--now", unit_file_name(case_id)])
            except WatcherServiceError as error:
                warnings.append(str(error))
            path.unlink()
            try:
                run(["daemon-reload"])
            except WatcherServiceError as error:
                warnings.append(str(error))
        return {"unit": str(path), "removed": existed, "warnings": warnings or None}
    if action != "watcher-install":
        raise ValueError(f"unknown watcher service action: {action}")
    if hunter_path is None:
        raise WatcherServiceError("watcher-install requires the hunter_db path")
    if interval <= 0:
        raise WatcherServiceError("--interval must be positive")
    # Render first: an unsafe value must not leave a directory or unit behind.
    unit_text = render_unit(case_id, hunter_path, interval=interval)
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_private_unit(path, unit_text)
    try:
        run(["daemon-reload"])
        run(["enable", "--now", unit_file_name(case_id)])
    except WatcherServiceError:
        path.unlink(missing_ok=True)  # never leave a half-installed unit behind
        raise
    return {"unit": str(path), "enabled": True}