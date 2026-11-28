"""S1 acceptance tests (contracts/s1.md): sites round trip, rejections,
gate matrix, audit rows, gate-check CLI exit codes.

Pinned exit codes under test: 0 success, 1 validation/usage, 2 gate DENY.
"""
from __future__ import annotations

import json
import re
import sqlite3

import pytest

from conftest import sites_file

from cve_hunter.gate import Allow, Deny, Gate

TS_RE = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"


def test_sites_add_list_remove_show(home, cli):
    # add two sites (safe + full)
    r = cli("sites", "add", "https://alpha.test", "--name", "alpha",
            "--permission", "safe")
    assert r.returncode == 0, r.stderr
    assert "alpha" in r.stdout and "https://alpha.test" in r.stdout

    r = cli("sites", "add", "https://beta.test", "--name", "beta",
            "--permission", "full", "--notes", "staging box")
    assert r.returncode == 0, r.stderr

    # list: table with name, url, permission, added_at
    r = cli("sites", "list")
    assert r.returncode == 0, r.stderr
    for token in ("name", "url", "permission", "added_at",
                  "alpha", "beta", "https://alpha.test", "https://beta.test",
                  "safe", "full"):
        assert token in r.stdout

    # show: exact JSON shape {url, name, permission, notes, added_at}
    r = cli("sites", "show", "alpha")
    assert r.returncode == 0, r.stderr
    entry = json.loads(r.stdout)
    assert set(entry) == {"url", "name", "permission", "notes", "added_at"}
    assert entry["url"] == "https://alpha.test"
    assert entry["name"] == "alpha"
    assert entry["permission"] == "safe"
    assert entry["notes"] == ""
    assert re.match(TS_RE, entry["added_at"])

    # show by url works too
    r = cli("sites", "show", "https://beta.test")
    assert r.returncode == 0
    entry = json.loads(r.stdout)
    assert entry["permission"] == "full"
    assert entry["notes"] == "staging box"

    # remove by name; then list no longer shows it
    r = cli("sites", "remove", "beta")
    assert r.returncode == 0, r.stderr
    assert "beta" in r.stdout

    r = cli("sites", "list")
    assert r.returncode == 0
    assert "alpha" in r.stdout
    assert "beta" not in r.stdout

    # persisted file shape
    data = sites_file(home)
    assert len(data) == 1
    assert data[0]["url"] == "https://alpha.test"

    # remove a missing site -> exit 1, no traceback
    r = cli("sites", "remove", "ghost")
    assert r.returncode == 1
    assert "no site matches" in r.stderr
    assert "Traceback" not in r.stderr


def test_sites_rejects(home, cli):
    # bad url
    r = cli("sites", "add", "not-a-url", "--name", "x", "--permission", "safe")
    assert r.returncode == 1
    assert "url" in r.stderr.lower()
    assert "Traceback" not in r.stderr

    # bad permission
    r = cli("sites", "add", "https://a.test", "--name", "a", "--permission", "yolo")
    assert r.returncode == 1
    assert "permission" in r.stderr.lower()
    assert "Traceback" not in r.stderr

    # seed one site for the duplicate checks
    r = cli("sites", "add", "https://dup.test", "--name", "dup", "--permission", "safe")
    assert r.returncode == 0, r.stderr

    # duplicate url (same url, different name)
    r = cli("sites", "add", "https://dup.test", "--name", "other", "--permission", "safe")
    assert r.returncode == 1
    assert "url" in r.stderr.lower()
    assert "Traceback" not in r.stderr

    # duplicate name (different url)
    r = cli("sites", "add", "https://other.test", "--name", "dup", "--permission", "safe")
    assert r.returncode == 1
    assert "name" in r.stderr.lower()
    assert "Traceback" not in r.stderr

    # nothing was written by the rejected adds
    data = sites_file(home)
    assert len(data) == 1
    assert data[0]["url"] == "https://dup.test"


def test_gate_matrix():
    safe = {"url": "https://s.test", "name": "s", "permission": "safe"}
    full = {"url": "https://f.test", "name": "f", "permission": "full"}

    # the 2x3 allow/deny matrix
    assert isinstance(Gate.check(safe, "recon"), Allow)
    assert isinstance(Gate.check(safe, "poc_safe"), Allow)
    d = Gate.check(safe, "exploit_verify")
    assert isinstance(d, Deny) and d.reason

    assert isinstance(Gate.check(full, "recon"), Allow)
    assert isinstance(Gate.check(full, "poc_safe"), Allow)
    assert isinstance(Gate.check(full, "exploit_verify"), Allow)  # dry-run, no network

    # fail-closed: unknown probe class, on ANY site
    for site in (safe, full):
        d = Gate.check(site, "not_a_probe")
        assert isinstance(d, Deny), site
        assert d.reason
    d = Gate.check(full, "EXPLOIT_VERIFY")  # case-sensitive: still unknown
    assert isinstance(d, Deny)

    # fail-closed: malformed site (missing or invalid permission)
    for bad_site in (
        {"url": "https://x.test", "name": "x"},                    # missing
        {"url": "https://x.test", "name": "x", "permission": "yolo"},  # invalid
        {"url": "https://x.test", "name": "x", "permission": None},
        None,
        "just-a-string",
    ):
        d = Gate.check(bad_site, "recon")
        assert isinstance(d, Deny), bad_site
        assert d.reason
    d = Gate.check({"permission": "yolo"}, "exploit_verify")
    assert isinstance(d, Deny)


def test_audit_rows(home, cli):
    assert cli("sites", "add", "https://a.test", "--name", "a",
               "--permission", "safe").returncode == 0
    assert cli("sites", "list").returncode == 0
    assert cli("sites", "remove", "a").returncode == 0

    dbfile = home / "data" / "hunter.db"
    assert dbfile.exists(), "data/hunter.db must be initialized"

    conn = sqlite3.connect(str(dbfile))
    tables = {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"sites", "findings", "audit_log"} <= tables

    rows = conn.execute("SELECT action, target, result FROM audit_log ORDER BY id").fetchall()
    conn.close()
    actions = [r[0] for r in rows]
    assert "sites_add" in actions
    assert "sites_list" in actions
    assert "sites_remove" in actions

    add_row = next(r for r in rows if r[0] == "sites_add")
    assert add_row[1] == "https://a.test" and add_row[2] == "OK"
    remove_row = next(r for r in rows if r[0] == "sites_remove")
    assert remove_row[1] == "https://a.test" and remove_row[2] == "OK"

    # the audit CLI lists them, newest first
    r = cli("audit", "--last", "10")
    assert r.returncode == 0, r.stderr
    assert "sites_add" in r.stdout
    assert "sites_list" in r.stdout
    assert "sites_remove" in r.stdout
    assert r.stdout.index("sites_remove") < r.stdout.index("sites_list") < r.stdout.index("sites_add")


def test_gate_check_cli(home, cli):
    assert cli("sites", "add", "https://s.test", "--name", "s",
               "--permission", "safe").returncode == 0
    assert cli("sites", "add", "https://f.test", "--name", "f",
               "--permission", "full").returncode == 0

    # safe site: exploit_verify -> exit 2 + DENY line
    r = cli("gate-check", "s", "--probe", "exploit_verify")
    assert r.returncode == 2
    assert r.stdout.startswith("DENY exploit_verify:")
    assert "Traceback" not in r.stderr

    # full site: exploit_verify -> exit 0 + ALLOW line
    r = cli("gate-check", "f", "--probe", "exploit_verify")
    assert r.returncode == 0
    assert r.stdout.strip() == "ALLOW exploit_verify"

    # recon is allowed on safe sites
    r = cli("gate-check", "s", "--probe", "recon")
    assert r.returncode == 0
    assert r.stdout.strip() == "ALLOW recon"

    # unknown probe -> fail-closed DENY, exit 2
    r = cli("gate-check", "f", "--probe", "not_a_probe")
    assert r.returncode == 2
    assert r.stdout.startswith("DENY not_a_probe:")

    # unknown site -> usage error, exit 1
    r = cli("gate-check", "ghost", "--probe", "recon")
    assert r.returncode == 1
    assert "Traceback" not in r.stderr
