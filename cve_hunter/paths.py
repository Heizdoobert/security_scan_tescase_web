"""State location (pinned by contract S1).

`sites.json` and `data/hunter.db` resolve relative to the current working
directory, overridable with the env var CVE_HUNTER_HOME.
"""
from __future__ import annotations

import os
from pathlib import Path

ENV_HOME = "CVE_HUNTER_HOME"


def home_dir() -> Path:
    """Directory holding all state: CVE_HUNTER_HOME if set, else CWD."""
    raw = os.environ.get(ENV_HOME, "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.cwd()


def sites_path() -> Path:
    return home_dir() / "sites.json"


def db_path() -> Path:
    return home_dir() / "data" / "hunter.db"
