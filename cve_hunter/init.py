"""``cve-hunter init`` — first-run setup (S10, contracts/s10.md).

Pinned by contracts/s10.md:
- creates (never overwrites) the first-run artifacts, in this order:
  ``data/config.json`` (pinned bytes), ``sites.json`` (pinned sample
  entry — only if the file is absent), and the SQLite DB via the existing
  S1 connection path (``db.connect``: directory + pinned schema);
- stdout is exactly one line per artifact then the final line (paths are
  ABSOLUTE): ``INIT config <abs>: created|exists`` / ``INIT sites <abs>:
  created|exists`` / ``INIT db <abs>: created|exists`` / ``INIT OK``;
  ``created`` on first run, ``exists`` when already present (untouched);
- exit 0 on success; exit 1 on failure with the single line
  ``INIT FAILED: <reason>`` — no traceback (F15);
- idempotent: a second run never modifies any existing file (bytes
  identical).
"""
from __future__ import annotations

import json

from . import db, paths

#: pinned config.json content (default daily run 06:00 local; the scheduler
#: is cron — the tool itself never runs a daemon)
_CONFIG_OBJ = {"schedule_minute": 0, "schedule_hour": 6}

#: pinned sample sites.json entry — intentionally omits ``added_at`` (a
#: timestamp) to keep init byte-deterministic; S1 tolerates its absence
_SAMPLE_SITES = [
    {
        "name": "example",
        "notes": "sample site — replace me",
        "permission": "safe",
        "url": "https://example.com",
    }
]


def _pinned(obj: object) -> str:
    """The pinned serialization rule: ``json.dumps(indent=2, sort_keys=True) + "\\n"``."""
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def _ensure_config() -> bool:
    """Create ``data/config.json`` if absent; returns True iff created."""
    path = paths.home_dir() / "data" / "config.json"
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_pinned(_CONFIG_OBJ), encoding="utf-8")
    return True


def _ensure_sites() -> bool:
    """Create the sample ``sites.json`` if absent; returns True iff created."""
    path = paths.sites_path()
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_pinned(_SAMPLE_SITES), encoding="utf-8")
    return True


def _ensure_db() -> bool:
    """Ensure the DB via the existing S1 connection path; True iff created."""
    path = paths.db_path()
    if path.exists():
        return False
    conn = db.connect()  # S1 path: creates data/ + applies the pinned schema
    conn.close()
    return True


def run_init() -> int:
    """``cve-hunter init`` core. Exit 0 ok / 1 failure (single line)."""
    try:
        cfg_created = _ensure_config()
        sites_created = _ensure_sites()
        db_created = _ensure_db()
    except Exception as e:  # F15: one line, never a traceback
        reason = f"{type(e).__name__}: {e}".replace("\n", " ")
        print(f"INIT FAILED: {reason}", flush=True)
        return 1
    state = (
        ("config", (paths.home_dir() / "data" / "config.json").resolve(), cfg_created),
        ("sites", paths.sites_path().resolve(), sites_created),
        ("db", paths.db_path().resolve(), db_created),
    )
    for label, path, created in state:
        print(f"INIT {label} {path}: {'created' if created else 'exists'}", flush=True)
    print("INIT OK", flush=True)
    return 0
