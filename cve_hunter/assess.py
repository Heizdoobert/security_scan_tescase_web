"""``cve-hunter assess`` — run the "cover more" checks and store the findings.

Orchestrates the S12 check families, the A15 IDOR family and the A16
server-side families against a site:

- **config** (security-configuration baseline) — passive/safe, runs under the
  ``recon`` probe class (safe + full).
- **injection** (detection-only SQLi/XSS/cmd-inj) — active, runs only when the
  gate allows ``exploit_verify`` (permission ``full``); under ``safe`` it is
  skipped with zero requests.
- **lfi / ssrf / oredirect** (A16, contracts/s16.md Scope 4) — the three
  server-side probe families (CWE-22 / CWE-918 / CWE-601). They ALWAYS run
  STATELESS (no session cookie sent, PoC carries no Cookie header) regardless
  of attached profiles — their endpoints are public; they run under
  permission ``full`` (like injection) and are SKIPPED with a one-line note
  under ``safe``. Full deterministic order:
  config -> injection -> lfi -> ssrf -> oredirect -> jsonapi -> idor
  (idor last, only when --idor eligible).
- **jsonapi** (A17, contracts/s17.md Scope 1) — SQLi/XSS through JSON
  request-body fields on discovered JSON endpoints (categories
  ``jsonsqli`` / ``jsonxss``). It ALWAYS runs STATELESS (no session cookie
  sent, PoC carries no Cookie header — the JSON API area is public); it
  runs under permission ``full`` (like the A16 families) and is SKIPPED
  with a one-line note under ``safe``; its per-site probe budget is its OWN
  constant (32; ``injection.MAX_PROBES`` = 24 stays untouched).
- **idor** (A15, contracts/s15.md Scope 3+4) — dual-session IDOR/BOLA,
  opt-in via ``--idor``: runs ONLY when the flag is set, ``>=2`` profiles are
  attached, permission is ``full`` and ``--no-auth`` is NOT set. All profiles
  log in BEFORE any probe (fail-closed); the family stores one finding per
  vulnerable endpoint. Without those conditions the family is SKIPPED with a
  one-line note, exit 0, zero idor-* findings — A14 behaviour byte-identical.

The combined findings replace the site's current assessment in ``assess_runs``
(the latest run is authoritative); an authenticated run additionally
preserves its batch under ``<site>:authed`` (A14 A5/A6/A7 mechanism —
contract A7 relies on it for ``bounty --check idor-...`` after an A6
``--no-auth`` contrast run). One ``assess`` audit row per run, one
``auth_login`` row per profile (``result='ok'/'failed'``, ``detail`` carries
``profile=<name>`` and never a credential value), one
``lfi_run``/``ssrf_run``/``oredir_run`` row per A16 family
(``result='ok'`` with probe/finding counts — ``detail='candidates=0'`` when
a family found no candidates — or ``result='skipped'`` under ``safe``
permission), and — only on a SUCCESSFUL IDOR run — one ``idor_run`` row
(``result='ok'``). Fail-closed login failure writes NO ``idor_run`` row: the
IDOR family never ran (contract A8).
No tracebacks on any failure path (spec F15).
"""
from __future__ import annotations

from . import db, gate
from .sites import profile_map, utc_now_iso


#: A14: the site's LAST AUTHENTICATED assess batch is additionally preserved
#: under ``<site>:authed`` (assess_runs) — role: after a ``--no-auth``
#: contrast run replaces the site's current assessment (contract A6),
#: ``bounty --check`` (contract A7) must still be able to render the authed
#: finding (A15: including ``idor-*`` findings, with both sessions' PoC)
#: from the preserved authed batch. A test asserts this (tests/test_s14.py,
#: tests/test_s15.py).
AUTHED_RUN_SUFFIX = ":authed"


def _profile_reason(pname: str, reason: str) -> str:
    """The pinned fail-closed message: ``login failed: <profile>: <reason>``
    (A15 Scope 3). ``reason`` is the session's fixed-vocabulary phrase — it
    never contains credential values (Scope 7), so it is safe to print and
    to audit. A14 single-profile runs keep the exact phrase shape
    (profile name = 'primary')."""
    return f"login failed: {pname}: {reason}"


def run_assess(site: dict, no_auth: bool = False, idor: bool = False) -> int:
    """Run config + injection + A16 families (+ IDOR when eligible).

    Exit 0 assessment stored (even if zero findings), 1 no url / hard
    failure / **login failure (fail-closed)**, 2 gate DENY. Audit rows:
    exactly one ``action='assess```` row plus one ``auth_login`` row per
    profile used, one ``lfi_run``/``ssrf_run``/``oredir_run`` row per A16
    family (result 'ok' with counts, or 'skipped' under safe permission),
    and one ``idor_run`` row ONLY when the IDOR family
    actually ran successfully. ``no_auth`` skips all profiles (plain
    stateless semantics — the IDOR family's pinned skip path; the A16
    families are stateless regardless). ``idor`` opts the IDOR family in
    (it is skipped, with a one-line note, when <2 profiles, permission !=
    full, or --no-auth).
    """
    from . import checks, injection, jsonapi, session as sessionmod
    from .idor import run_idor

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

    # --- profiles (A14 flat shape AND A15 multi-profile shape) ----------
    sessionmod.clear_sessions()  # one assess run = one fresh session store
    profiles: dict[str, dict] = {} if no_auth else profile_map(site)

    # --- IDOR eligibility (A15 Scope 3): opt-in, >=2 profiles, full -----
    idor_gate = gate.Gate.check(site, "exploit_verify")
    idor_eligible = (
        idor
        and not no_auth
        and len(profiles) >= 2
        and isinstance(idor_gate, gate.Allow)
    )
    idor_skip = ""
    if idor and not idor_eligible:
        if no_auth:
            idor_skip = "skipped (--no-auth: plain stateless run, no login)"
        elif len(profiles) < 2:
            idor_skip = "skipped (needs >=2 profiles)"
        elif isinstance(idor_gate, gate.Deny):
            idor_skip = f"skipped (gate: {idor_gate.reason})"
        else:
            idor_skip = "skipped"

    # --- authenticate ALL profiles BEFORE any probe (fail-closed) -------
    sessions: dict[str, object] = {}
    auth_note = "plain"
    if profiles:
        for pname, prof in profiles.items():
            sess = sessionmod.get_session(site, pname)
            ok, reason = sess.login(prof)
            if not ok:
                # A15 Scope 3: exit 1, NO findings stored, NO idor_run row.
                msg = _profile_reason(pname, reason)
                print(msg, flush=True)
                db.log_action(
                    "auth_login", target=name, result="failed",
                    detail=(f"profile={pname} "
                            f"login_url={prof.get('login_url')} reason={reason}"),
                )
                db.log_action(
                    "assess", target=name, result="login_failed",
                    detail=f"{msg} (fail-closed; no findings stored)",
                )
                return 1
            db.log_action(
                "auth_login", target=name, result="ok",
                detail=(f"profile={pname} login_url={prof.get('login_url')} "
                        f"cookies={len(sess.cookies)}"),
            )
            sessions[pname] = sess
        auth_note = "ok" if len(sessions) == 1 else f"ok ({len(sessions)} profiles)"

    # config + injection run through the FIRST profile's session (A14: the
    # site's one session; A15: member A's session — deterministic).
    sess = next(iter(sessions.values()), None)

    findings: list[dict] = []
    requests = 0

    # --- config (safe + full) — through the session when authenticated ---
    n_req, cfg_findings, cfg_note = checks.run_checks(site, session=sess)
    requests += n_req
    findings.extend(cfg_findings)

    # --- injection (full only; self-gated inside run_injection) ---------
    inj_decision = gate.Gate.check(site, "exploit_verify")
    inj_note = "skipped (safe permission)" if isinstance(inj_decision, gate.Deny) \
        else "ran"
    if not isinstance(inj_decision, gate.Deny):
        n_req2, inj_findings, inj_note = injection.run_injection(site, session=sess)
        requests += n_req2
        findings.extend(inj_findings)

    # --- A16 server-side families (Scope 4) — ALWAYS STATELESS -----------
    # Deterministic order (config -> injection -> lfi -> ssrf -> oredirect
    # -> idor): the three families run after injection and before idor,
    # stateless (no session cookie — their endpoints are public), under
    # permission `full` only. Each family logs its own run audit row.
    from . import lfi as lfi_mod
    from . import oredirect as oredir_mod
    from . import ssrf as ssrf_mod

    a16_decision = gate.Gate.check(site, "exploit_verify")
    a16_notes: list[str] = []
    for tag, runner in (
        ("lfi", lfi_mod.run_lfi),
        ("ssrf", ssrf_mod.run_ssrf),
        ("oredir", oredir_mod.run_oredirect),
    ):
        if isinstance(a16_decision, gate.Deny):
            a16_notes.append(f"{tag}=skipped (safe permission)")
            db.log_action(f"{tag}_run", target=name, result="skipped",
                          detail="gate: safe permission")
            continue
        n_req4, a16_findings, a16_note, a16_cands = runner(site)
        requests += n_req4
        findings.extend(a16_findings)
        a16_notes.append(f"{tag}={a16_note}")
        if a16_cands == 0:
            a16_detail = "candidates=0"
        else:
            a16_detail = (f"candidates={a16_cands} probes={n_req4} "
                          f"findings={len(a16_findings)}")
        db.log_action(f"{tag}_run", target=name, result="ok", detail=a16_detail)

    # --- A17 jsonapi family (contracts/s17.md Scope 1) — ALWAYS STATELESS --
    # Deterministic order: config -> injection -> lfi -> ssrf -> oredirect
    # -> jsonapi -> idor. Runs under permission `full` only (skipped with a
    # one-line note under `safe`), stateless (no session cookie — the JSON
    # API area is public), with its OWN probe budget (32). Logs its own
    # `json_run` audit row.
    json_decision = gate.Gate.check(site, "exploit_verify")
    if isinstance(json_decision, gate.Deny):
        db.log_action("json_run", target=name, result="skipped",
                      detail="gate: safe permission")
        jsonapi_note = "skipped (safe permission)"
    else:
        japi_reqs, japi_findings, jsonapi_note, japi_meta = \
            jsonapi.run_jsonapi(site)
        requests += japi_reqs
        findings.extend(japi_findings)
        japi_detail = (f"endpoints={japi_meta['endpoints']} "
                       f"candidates={japi_meta['candidates']} "
                       f"probes={japi_reqs} findings={len(japi_findings)}")
        db.log_action("json_run", target=name, result="ok",
                      detail=japi_detail)

    # --- idor (A15 Scope 3+4) — dual-session, only when eligible --------
    idor_note = ""
    if idor_eligible and len(sessions) >= 2:
        members = [
            (pname, profiles[pname], sessions[pname]) for pname in profiles
        ]
        n_req3, idor_findings, idor_note = run_idor(site, members)
        requests += n_req3
        findings.extend(idor_findings)
        db.log_action(
            "idor_run", target=name, result="ok",
            detail=(f"profiles={len(members)} requests={n_req3} "
                    f"findings={len(idor_findings)}"),
        )

    created = utc_now_iso()
    conn = db.connect()
    try:
        stored = db.replace_assess(conn, name, findings, created)
        if sess is not None:
            # A14: keep the last authed batch retrievable for `bounty --check`
            # even after a later --no-auth run replaces the current batch
            # (A15: the same preserved batch carries idor-* findings).
            db.replace_assess(conn, name + AUTHED_RUN_SUFFIX, findings, created)
    finally:
        conn.close()

    found = sum(1 for f in findings if f.get("status") == "found")
    na = sum(1 for f in findings if f.get("status") != "found")
    idor_part = ""
    if idor:  # --idor requested -> one-line note (ran or skipped); A14 line
        idor_part = f" idor={idor_note if idor_eligible else idor_skip}"
    a16_part = " " + " ".join(a16_notes) if a16_notes else ""
    # A17: the jsonapi note in the same per-site line (deterministic order:
    # config -> injection -> lfi -> ssrf -> oredirect -> jsonapi -> idor)
    if jsonapi_note == "skipped (safe permission)":
        json_part = " json=skipped (safe permission)"
    else:
        json_part = (f" json=ran (endpoints={japi_meta['endpoints']} "
                     f"candidates={japi_meta['candidates']} "
                     f"probes={japi_reqs} findings={len(japi_findings)})")
    print(
        f"ASSESS {name}: findings={stored} (found={found} n/a={na}) "
        f"requests={requests} config={cfg_note}; injection={inj_note}"
        f"{a16_part}{json_part} auth={auth_note}{idor_part}",
        flush=True,
    )
    db.log_action(
        "assess", target=name, result="stored",
        detail=(f"stored={stored} found={found} requests={requests} "
                f"config={cfg_note}; injection={inj_note}"
                + (f"; {'; '.join(a16_notes)}" if a16_notes else "")
                + f"; json={jsonapi_note}"
                + f"; auth={auth_note}"
                + (f"; idor={idor_note if idor_eligible else idor_skip}"
                   if idor else "")),
    )
    return 0


__all__ = ["run_assess", "AUTHED_RUN_SUFFIX"]
