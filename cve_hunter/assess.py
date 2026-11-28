"""``cve-hunter assess`` — run the "cover more" checks and store the findings.

Orchestrates the two S12 check families against a site:

- **config** (security-configuration baseline) — passive/safe, runs under the
  ``recon`` probe class (safe + full).
- **injection** (detection-only SQLi/XSS/cmd-inj) — active, runs only when the
  gate allows ``exploit_verify`` (permission ``full``); under ``safe`` it is
  skipped with zero requests.

The combined findings replace the site's current assessment in ``assess_runs``
(the latest run is authoritative), one audit row is written, and a compact
summary is printed. No tracebacks on any failure path (spec F15).

A14 (contracts/s14.md Scope 4): when the site carries an auth profile, the
assess run FIRST logs in through the site's session (``session.Session``) and
then EVERY subsequent request (form discovery, config checks, injection
probes) flows through that session — carrying the stored ``Cookie`` header.
**FAIL-CLOSED**: login failure -> assess exits 1 with ``login failed:
<reason>``, no traceback, and ZERO findings stored (no silent unauthed run).
``--no-auth`` skips the profile entirely (plain stateless assess semantics).
"""
from __future__ import annotations

from . import db, gate
from .sites import utc_now_iso


#: A14: the site's LAST AUTHENTICATED assess batch is additionally preserved
#: under ``<site>:authed`` (assess_runs) — role: after a ``--no-auth``
#: contrast run replaces the site's current assessment (contract A6),
#: ``bounty --check`` (contract A7) must still be able to render the authed
#: finding, INCLUDING its session-cookie PoC, from the preserved authed
#: batch. A test asserts this (tests/test_s14.py).
AUTHED_RUN_SUFFIX = ":authed"


def _login_failed(site: dict, name: str, profile: dict, reason: str) -> int:
    """Fail-closed login failure (A14): exit 1, no findings, clean audit rows.

    ``reason`` is the session's fixed-vocabulary phrase — it never contains
    credential values (Scope 7), so it is safe to print and to audit.
    """
    print(f"login failed: {reason}", flush=True)
    db.log_action(
        "auth_login",
        target=name,
        result="failed",
        detail=f"login_url={profile.get('login_url')} reason={reason}",
    )
    db.log_action(
        "assess",
        target=name,
        result="login_failed",
        detail=f"login failed: {reason} (fail-closed; no findings stored)",
    )
    return 1


def run_assess(site: dict, no_auth: bool = False) -> int:
    """Run config + injection checks for ``site`` and persist the findings.

    Exit 0 assessment stored (even if zero findings), 1 no url / hard failure
    / **login failure (A14 fail-closed)**, 2 gate DENY. Exactly one
    ``action='assess'`` audit row (plus the ``auth_login`` row when a profile
    is used). The injection family is self-gated to ``full`` (zero requests
    under ``safe``). With ``no_auth`` the profile (if any) is skipped.
    """
    from . import checks, injection, session as sessionmod

    name = str(site.get("name") or "")
    url = str(site.get("url") or "")
    if not url:
        print(f"NO URL for {name}", flush=True)
        db.log_action("assess", target=name, result="no_url", detail="")
        return 1

    decision = gate.Gate.check(site, "recon")
    if isinstance(decision, gate.Deny):
        print(f"DENY assess (config): {decision.reason}", flush=True)
        db.log_action("assess", target=name, result="denied",
                      detail=f"config; {decision.reason}")
        return 2

    # --- A14: authenticate BEFORE any probe/check (fail-closed) -----------
    profile = None if no_auth else (site.get("auth") or None)
    sess = None
    auth_note = "plain"
    if profile:
        sess = sessionmod.Session(site)
        ok, reason = sess.login(profile)
        if not ok:
            return _login_failed(site, name, profile, reason)
        db.log_action(
            "auth_login",
            target=name,
            result="ok",
            detail=f"login_url={profile.get('login_url')} cookies={len(sess.cookies)}",
        )
        auth_note = "ok"

    findings: list[dict] = []
    requests = 0

    # --- config (safe + full) — through the session when authenticated -----
    n_req, cfg_findings, cfg_note = checks.run_checks(site, session=sess)
    requests += n_req
    findings.extend(cfg_findings)

    # --- injection (full only; self-gated inside run_injection) ------------
    inj_decision = gate.Gate.check(site, "exploit_verify")
    inj_note = "skipped (safe permission)" if isinstance(inj_decision, gate.Deny) \
        else "ran"
    if not isinstance(inj_decision, gate.Deny):
        n_req2, inj_findings, inj_note = injection.run_injection(site, session=sess)
        requests += n_req2
        findings.extend(inj_findings)

    created = utc_now_iso()
    conn = db.connect()
    try:
        stored = db.replace_assess(conn, name, findings, created)
        if sess is not None:
            # A14: keep the last authed batch retrievable for `bounty --check`
            # even after a later --no-auth run replaces the current batch.
            db.replace_assess(conn, name + AUTHED_RUN_SUFFIX, findings, created)
    finally:
        conn.close()

    found = sum(1 for f in findings if f.get("status") == "found")
    na = sum(1 for f in findings if f.get("status") != "found")
    print(
        f"ASSESS {name}: findings={stored} (found={found} n/a={na}) "
        f"requests={requests} config={cfg_note}; injection={inj_note} auth={auth_note}",
        flush=True,
    )
    db.log_action(
        "assess", target=name, result="stored",
        detail=(f"stored={stored} found={found} requests={requests} "
                f"config={cfg_note}; injection={inj_note} auth={auth_note}"),
    )
    return 0


__all__ = ["run_assess"]
