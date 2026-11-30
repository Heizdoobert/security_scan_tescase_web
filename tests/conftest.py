"""Shared fixtures for all tests — isolated state dir + CLI subprocess helper.

This conftest lives in tests/ (parent of both cve_hunter/ and top-level tests)
so every test file can use the `home`, `cli`, and `sync_cli` fixtures.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CVE_HUNTER_TESTS = Path(__file__).resolve().parent / "cve_hunter"


@pytest.fixture()
def home(tmp_path, monkeypatch):
    """Point CVE_HUNTER_HOME at a temp dir so tests never touch real state."""
    monkeypatch.setenv("CVE_HUNTER_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture()
def cli(home):
    """Run cve-hunter CLI as a subprocess with isolated HOME."""
    def run(*args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["CVE_HUNTER_HOME"] = str(home)
        return subprocess.run(
            [sys.executable, "-m", "cve_hunter", *args],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
            env=env,
            timeout=60,
        )
    return run


@pytest.fixture()
def sync_cli(home, cli, monkeypatch):
    """CLI with all 5 source endpoints pointed at the local fixture server.

    Offline by construction: the recorded payloads in tests/fixtures/ are
    the only data the CLI sees.
    """
    sys.path.insert(0, str(CVE_HUNTER_TESTS))
    try:
        from fixture_server import start_fixture_server
    finally:
        sys.path.remove(str(CVE_HUNTER_TESTS))

    server = start_fixture_server()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setenv("CVE_HUNTER_NVD_URL", base + "/rest/json/cves/2.0")
    monkeypatch.setenv("CVE_HUNTER_OSV_URL", base + "/v1/query")
    monkeypatch.setenv("CVE_HUNTER_GITHUB_URL", base + "/advisories")
    monkeypatch.setenv(
        "CVE_HUNTER_CISA_KEV_URL",
        base + "/known_exploited_vulnerabilities.json",
    )
    monkeypatch.setenv(
        "CVE_HUNTER_NUCLEI_URL",
        base + "/repos/projectdiscovery/nuclei-templates/contents/http/cves",
    )
    yield cli
    server.shutdown()
    server.server_close()


def sites_file(home: Path) -> list:
    return json.loads((home / "sites.json").read_text(encoding="utf-8"))
