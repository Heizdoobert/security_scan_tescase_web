"""A18 D1 — official-CVSS calibration: invariant + per-row pins
(contracts/s18.md D1; authority over tasks/plan-a18-calibration.md).

After a full re-assessment of the three A18 target sites (127.0.0.1:8091
``vulntarget``, :8092 ``vulntarget-auth``, :8093 ``vulntarget-bad``), every
assess finding row of the pinned site keys in the run the test just created
must satisfy Rule D1:

- ``cvss_score IS NULL`` iff ``cvss_vector IN ('', NULL)`` (Informational
  rows carry no fabricated CVSS and render as ``severity='Info'``);
- otherwise ``cvss_score`` equals the official CVSS 3.1 base score of the
  row's own ``cvss_vector`` (±0.05), computed with the
  official-certified ``bounty._cvss31_score``.

Plus the per-row value pins **only for rows that materialize on these three
sites** (contract D1 pin list): xss-login 8.2 / xss-user 8.2, sqli-login
9.8, jsonsqli 9.1, jsonxss 8.2, lfi 8.2, ssrf 8.2, oredirect 6.1,
sqli-admin 9.8; config: missing-csp 4.3, clickjacking 4.3,
missing-referrer-policy 5.3, missing-x-content-type-options 4.3, no-tls
(Info/None/""), server-header-disclosure (Info/None/""). The cookie-*
config rows materialize only on the dvwa site (not on 8091/8092/8093) —
they are pinned by the D1 derivation in code, NOT by this test.

The invariant is scoped to the batch the test just created (the shared
``assess_runs`` table also holds stale rows from other sites, e.g. 'dvwa' —
excluded) and the test is re-runnable and idempotent: a fresh re-assess
into the same (isolated) DB. No dependency on other test files' state;
no internet.
"""
from __future__ import annotations

import pytest

from cve_hunter import assess
from cve_hunter import bounty
from cve_hunter import db
from cve_hunter import sites

#: the pinned site keys of the three A18 target sites (the 8093 site
#: 'vulntarget-bad' fails closed on its bob profile (A15 pin) and stores
#: NO findings — its key is therefore not in the pinned set).
PINNED_SITE_KEYS = (
    "vulntarget",
    "vulntarget-auth",
    "vulntarget-auth" + assess.AUTHED_RUN_SUFFIX,
)

#: per-row pins for the rows that materialize on these three sites
#: (contract D1 pin list; match = check_id prefix, deterministic ids).
D1_PINS = {
    # xss-login 8.2 + xss-user 8.2 — the login form's two parameters
    "xss-login": 8.2,
    "sqli-login": 9.8,
    "sqli-admin": 9.8,
    "jsonsqli-api-login-user": 9.1,
    "jsonxss-api-comment-body": 8.2,
    "lfi-view.php-page": 8.2,
    "ssrf-fetch.php-url": 8.2,
    "oredir-redirect.php-url": 6.1,
    # config rows present on the A18 targets
    "missing-csp": 4.3,
    "clickjacking": 4.3,
    "missing-referrer-policy": 5.3,
    "missing-x-content-type-options": 4.3,
}

#: Informational rows: severity 'Info', score NULL, vector '' (Rule D1).
D1_INFO_ROWS = ("no-tls", "server-header-disclosure")

ALICE_PW = "alice123"
BOB_PW = "bob123"


def _profile(user: str, pw: str) -> dict:
    return {
        "login_url": "/auth_login.php",
        "user_field": "user_name",
        "pass_field": "password",
        "csrf_field": "_token",
        "user": user,
        "pass": pw,
    }


def _max_row_id() -> int:
    conn = db.connect()
    try:
        return conn.execute(
            "SELECT COALESCE(MAX(id), 0) FROM assess_runs").fetchone()[0]
    finally:
        conn.close()


@pytest.fixture()
def d1_batch(home):
    """Full re-assess of the three A18 target sites into the isolated home;
    yields the (site, category, check_id, severity, cvss_score,
    cvss_vector) rows of the batch just created, scoped to the pinned site
    keys (stale rows from other sites excluded)."""
    s8091 = sites.add_site(
        "http://127.0.0.1:8091/", "vulntarget", "full", "a18 d1")
    s8092 = sites.add_site(
        "http://127.0.0.1:8092/", "vulntarget-auth", "full", "a18 d1")
    s8092 = sites.auth_add(
        "http://127.0.0.1:8092/", "vulntarget-auth", "/auth_login.php",
        "user_name", "password", "_token", "alice", ALICE_PW,
        profile="alice")
    s8092 = sites.auth_add(
        "http://127.0.0.1:8092/", "vulntarget-auth", "/auth_login.php",
        "user_name", "password", "_token", "bob", BOB_PW, profile="bob")
    # the A15 fail-closed site: bob's profile password does not match the
    # app -> login failed, exit 1, NO findings stored (A15 pin).
    s8093 = sites.add_site(
        "http://127.0.0.1:8093/", "vulntarget-bad", "full", "a18 d1")
    s8093 = sites.auth_add(
        "http://127.0.0.1:8093/", "vulntarget-bad", "/auth_login.php",
        "user_name", "password", "_token", "alice", ALICE_PW,
        profile="alice")
    s8093 = sites.auth_add(
        "http://127.0.0.1:8093/", "vulntarget-bad", "/auth_login.php",
        "user_name", "password", "_token", "bob", "wrongpass-a15",
        profile="bob")

    pre_max = _max_row_id()
    rc1 = assess.run_assess(s8091, idor=True)
    rc2 = assess.run_assess(s8092, idor=True)
    rc3 = assess.run_assess(s8093, idor=True)
    assert rc1 == 0, "8091 re-assess must exit 0 (assessment stored)"
    assert rc2 == 0, "8092 re-assess must exit 0 (assessment stored)"
    assert rc3 == 1, ("8093 re-assess must exit 1 (A15 fail-closed: "
                      "bob profile login failed, no findings stored)")

    conn = db.connect()
    conn.row_factory = db.sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT site, category, check_id, severity, cvss_score, "
            "cvss_vector FROM assess_runs WHERE id > ? AND site IN (?, ?, ?)",
            (pre_max, *PINNED_SITE_KEYS)).fetchall()
    finally:
        conn.close()
    return rows


def test_d1_invariant_every_row(d1_batch):
    """Rule D1 over EVERY row of the pinned site keys in the batch:
    score NULL iff vector empty; otherwise stored score == official score
    of the row's own vector (±0.05)."""
    rows = d1_batch
    assert rows, ("fresh re-assess produced no rows for the pinned site "
                  "keys — the A18 targets (8091/8092) must be up")
    for r in rows:
        cid = r["check_id"]
        sev = r["severity"]
        score = r["cvss_score"]
        vector = r["cvss_vector"]
        score_null = score is None
        vector_empty = vector in (None, "")
        assert score_null == vector_empty, (
            f"{cid}: 'cvss_score IS NULL iff cvss_vector IN (\\'\\', NULL)' "
            f"violated (score={score!r}, vector={vector!r})")
        if score_null:
            assert sev == "Info", (
                f"{cid}: an Informational row carries severity 'Info' "
                f"(got {sev!r})")
            continue
        official = bounty._cvss31_score(vector)
        assert abs(official - score) <= 0.05, (
            f"{cid}: stored score {score} != official CVSS 3.1 score "
            f"{official} of its own vector {vector}")


def test_d1_per_row_pins(d1_batch):
    """The contract's per-row pins for the rows that materialize on the
    three A18 target sites (bounty findings + the config rows present on
    the target; the cookie-* rows are dvwa-only and pinned in code)."""
    rows = d1_batch
    for key, expected in D1_PINS.items():
        matched = [r for r in rows if str(r["check_id"]).startswith(key)]
        assert matched, (
            f"D1 pin {key}: no row materialized on the A18 targets")
        for r in matched:
            assert r["cvss_score"] is not None, r["check_id"]
            assert abs(r["cvss_score"] - expected) <= 0.05, (
                f"{r['check_id']}: stored {r['cvss_score']} != pinned "
                f"{expected}")
    for key in D1_INFO_ROWS:
        matched = [r for r in rows if r["check_id"] == key]
        assert matched, (
            f"D1 Info pin {key}: no row materialized on the A18 targets")
        for r in matched:
            assert r["severity"] == "Info", r["check_id"]
            assert r["cvss_score"] is None, r["check_id"]
            assert r["cvss_vector"] in (None, ""), r["check_id"]
