"""cve-hunter CLI (S1: sites, gate, audit; S2: sync; S3: recon + fingerprinting;
S4: CVE matching + triage; S5: agent core / hunt; S6: safe PoC / evidence;
S7: full-permission verification; S9: report history + diff;
S10: init, scan, scan-all, digest).

Pinned exit codes: 0 success, 1 validation/usage/no-fingerprints, 2 gate DENY,
3 LLM failure (hunt only) or scan stage failure (S10); scan-all: 2 when any
site failed (batch completed). No tracebacks on user errors; output is
deterministic.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import NoReturn

from . import __version__, db, gate
from .sites import SiteError, find_site, load_sites


# ------------------------------------------------------------------- helpers

def _out(msg: str = "") -> None:
    print(msg, flush=True)


def _fail(msg: str) -> NoReturn:
    print(f"error: {msg}", file=sys.stderr, flush=True)
    raise SystemExit(1)


class _Parser(argparse.ArgumentParser):
    """argparse whose usage errors exit 1 (pinned), not argparse's default 2."""

    def error(self, message: str) -> NoReturn:  # type: ignore[override]
        self.print_usage(sys.stderr)
        _fail(message)


def build_parser() -> _Parser:
    p = _Parser(
        prog="cve-hunter",
        description="CVE Hunter — daily website vulnerability scanner",
    )
    p.add_argument("--version", action="version", version=f"cve-hunter {__version__}")
    sub = p.add_subparsers(dest="command")

    sp_sites = sub.add_parser("sites", help="manage the target site list")
    sp_sites_sub = sp_sites.add_subparsers(dest="sites_command")

    ap = sp_sites_sub.add_parser("add", help="add a site to sites.json")
    ap.add_argument("url", help="target url (http/https)")
    ap.add_argument("--name", required=True, help="single-token site name")
    ap.add_argument("--permission", required=True, help="safe | full")
    ap.add_argument("--notes", default="", help="optional notes")

    rp = sp_sites_sub.add_parser("remove", help="remove a site (by url or name)")
    rp.add_argument("ref", help="url or name")

    sp_sites_sub.add_parser("list", help="list all sites")

    hp = sp_sites_sub.add_parser("show", help="show one site as JSON (by url or name)")
    hp.add_argument("ref", help="url or name")

    gp = sub.add_parser("gate-check", help="ask the permission gate about a probe")
    gp.add_argument("ref", help="site url or name")
    gp.add_argument("--probe", required=True,
                    help="recon | poc_safe | exploit_verify")

    sp_sync = sub.add_parser("sync", help="refresh the CVE cache from the 5 pinned sources")
    sp_sync.add_argument("--status", action="store_true",
                         help="show per-source sync status and the STALE warning")

    sp_recon = sub.add_parser("recon", help="safe recon: probe + fingerprint a site (F4)")
    sp_recon.add_argument("ref", help="site url or name")
    sp_recon.add_argument("--extra-paths", action="append", default=None,
                          help="extra paths to probe (comma-separated, repeatable)")

    sp_match = sub.add_parser("match",
                              help="match the site's fingerprints against the CVE cache + triage (F5, F6)")
    sp_match.add_argument("ref", help="site url or name")

    hp = sub.add_parser("hunt", help="AI hunt: agent triage of the site's findings (F9)")
    hp.add_argument("ref", help="site url or name")

    sp_poc = sub.add_parser("poc",
                           help="safe PoC: pinned read-only probes + evidence capture (F7)")
    sp_poc.add_argument("ref", help="site url or name")

    sp_verify = sub.add_parser(
        "verify",
        help="full-permission verification: bounded signature oracles, full sites only (F8)")
    sp_verify.add_argument("ref", help="site url or name")

    sp_report = sub.add_parser(
        "report",
        help="write the day report: reports/<day>/<site>.md + stable-schema .json (F10, F11)")
    sp_report.add_argument("ref", help="site url or name")

    sp_diff = sub.add_parser(
        "diff",
        help="diff the site's current kept findings vs its previous snapshot batch (F12)")
    sp_diff.add_argument("ref", help="site url or name")

    sp_assess = sub.add_parser(
        "assess",
        help="run the 'cover more' checks (security-config + detection-only injection) "
             "and store the findings (S12; A14: logs in first when the site "
             "has an auth profile)")
    sp_assess.add_argument("ref", help="site url or name")
    sp_assess.add_argument(
        "--no-auth", action="store_true", default=False,
        help="skip the site's auth profile (plain stateless assess; A14)")
    sp_assess.add_argument(
        "--idor", action="store_true", default=False,
        help="run the IDOR/BOLA family: dual-session probes (needs >=2 "
             "profiles + full permission; A15)")

    sp_auth = sub.add_parser(
        "auth", help="manage per-site auth profiles (A14)")
    sp_auth_sub = sp_auth.add_subparsers(dest="auth_command")

    aa = sp_auth_sub.add_parser(
        "add", help="attach an auth profile to an EXISTING registered site")
    aa.add_argument("url", help="target url (or the site's registered url)")
    aa.add_argument("--name", required=True, help="site name to attach to")
    aa.add_argument("--profile", default=None,
                    help="profile name (default: 'primary'; A15 multi-profile)")
    aa.add_argument("--login-url", required=True,
                    help="login page/endpoint (relative path or absolute url)")
    aa.add_argument("--user-field", required=True, help="form field holding the user name")
    aa.add_argument("--pass-field", required=True, help="form field holding the password")
    aa.add_argument("--csrf-field", default=None,
                    help="optional hidden CSRF token field name")
    aa.add_argument("--user", required=True, help="user name (stored locally only)")
    aa.add_argument("--pass", required=True, dest="password",
                    help="password (stored locally only, never echoed)")

    ashow = sp_auth_sub.add_parser(
        "show", help="show a site's auth profile(s) (user+pass MASKED)")
    ashow.add_argument("ref", help="site url or name")
    ashow.add_argument("--profile", default=None,
                       help="one profile by name (default: all profiles)")

    ar = sp_auth_sub.add_parser(
        "remove", help="detach a site's auth profile(s)")
    ar.add_argument("ref", help="site url or name")
    ar.add_argument("--profile", default=None,
                    help="one profile by name (default: ALL profiles; A14)")

    sp_proreport = sub.add_parser(
        "proreport",
        help="write the professional assessment report: <slug>_pro.md + <slug>_pro.html (S12)")
    sp_proreport.add_argument("ref", help="site url or name")

    sp_bounty = sub.add_parser(
        "bounty",
        help="render the top injection finding as a bounty submission: "
             "<slug>_bounty_<check>.md + .html (A13)")
    sp_bounty.add_argument("ref", help="site url or name")
    sp_bounty.add_argument("--check", default=None,
                           help="specific check_id (default: highest-severity injection finding)")

    sub.add_parser(
        "summary",
        help="write the engagement-level executive summary: "
             "ASSESSMENT_SUMMARY.md + .html (A21 D4)")

    up = sub.add_parser("audit", help="print audit_log rows (newest first)")
    up.add_argument("--last", type=int, default=20, help="max rows (default 20)")

    sub.add_parser(
        "init",
        help="first-run setup: config.json + sample sites.json + DB (idempotent)")

    sp_scan = sub.add_parser(
        "scan",
        help="full pipeline (recon -> match -> poc -> verify -> report) for one site")
    sp_scan.add_argument("--site", required=True, help="site url or name")

    sub.add_parser(
        "scan-all",
        help="scan every configured site (per-site isolation; a failure never aborts)")

    sp_digest = sub.add_parser(
        "digest",
        help="compact per-site digest for the day (offline, files only)")
    sp_digest.add_argument("--day", default=None,
                           help="day YYYY-MM-DD (default: today)")
    return p


def _print_table(header: tuple[str, ...], rows: list[tuple[str, ...]]) -> None:
    if not rows:
        return
    widths = [
        max(len(header[i]), max(len(r[i]) for r in rows))
        for i in range(len(header))
    ]
    _out("  ".join(h.ljust(widths[i]) for i, h in enumerate(header)).rstrip())
    for r in rows:
        _out("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())


def _resolve_site(ref: str) -> dict:
    site = find_site(load_sites(), ref)
    if site is None:
        raise SiteError(f"no site matches {ref!r} (match by url or name)")
    return site


def _masked_site(site: dict) -> dict:
    """A copy of ``site`` with the auth profile password(s) masked (A14
    Scope 7 / A15 Scope 6: credentials never on stdout). Sites without a
    profile are unchanged; BOTH the A14 flat shape and the A15
    ``{'profiles': {...}}`` shape are masked."""
    s = dict(site)
    prof = s.get("auth")
    if isinstance(prof, dict) and isinstance(prof.get("profiles"), dict):
        s["auth"] = {"profiles": {
            n: ({**{k: v for k, v in (p or {}).items() if k != "pass"},
                "pass": "***"})
            for n, p in prof["profiles"].items()
        }}
    elif prof:
        masked = {k: v for k, v in prof.items() if k != "pass"}
        masked["pass"] = "***"
        s["auth"] = masked
    return s


# ----------------------------------------------------------------- commands

def cmd_sites_add(args: argparse.Namespace) -> int:
    from .sites import add_site

    try:
        entry = add_site(args.url, args.name, args.permission, args.notes)
    except SiteError as e:
        db.log_action("sites_add", target=str(args.url), result="REJECTED", detail=str(e))
        _fail(str(e))
    db.log_action(
        "sites_add",
        target=entry["url"],
        result="OK",
        detail=f"name={entry['name']} permission={entry['permission']}",
    )
    _out(f"added {entry['name']} ({entry['url']}) permission={entry['permission']}")
    return 0


def cmd_sites_remove(args: argparse.Namespace) -> int:
    from .sites import remove_site

    try:
        site = remove_site(args.ref)
    except SiteError as e:
        db.log_action("sites_remove", target=str(args.ref), result="REJECTED", detail=str(e))
        _fail(str(e))
    db.log_action(
        "sites_remove",
        target=site.get("url", ""),
        result="OK",
        detail=f"name={site.get('name')}",
    )
    _out(f"removed {site.get('name')} ({site.get('url')})")
    return 0


def cmd_sites_list(args: argparse.Namespace) -> int:
    sites = load_sites()  # may raise SiteError -> caught in main
    ordered = sorted(sites, key=lambda s: (str(s.get("added_at", "")), str(s.get("name", ""))))
    if not ordered:
        db.log_action("sites_list", result="OK", detail="0 sites")
        _out("no sites (add one: cve-hunter sites add <url> --name <n> --permission safe|full)")
        return 0
    rows = [
        (str(s.get("name", "")), str(s.get("url", "")), str(s.get("permission", "")), str(s.get("added_at", "")))
        for s in ordered
    ]
    _print_table(("name", "url", "permission", "added_at"), rows)
    db.log_action("sites_list", result="OK", detail=f"{len(rows)} sites")
    return 0


def cmd_sites_show(args: argparse.Namespace) -> int:
    site = _resolve_site(args.ref)
    _out(json.dumps(_masked_site(site), indent=2, sort_keys=True))
    db.log_action("sites_show", target=site.get("url", ""), result="OK",
                  detail=f"name={site.get('name')}")
    return 0


def cmd_gate_check(args: argparse.Namespace) -> int:
    try:
        site = _resolve_site(args.ref)
        decision = gate.Gate.check(site, args.probe)
    except SiteError as e:
        db.log_action("gate_check", target=str(args.ref), result="ERROR", detail=str(e))
        _fail(str(e))
    if isinstance(decision, gate.Allow):
        db.log_action("gate_check", target=str(site.get("url", "")),
                      result="ALLOW", detail=f"probe={args.probe}")
        _out(f"ALLOW {args.probe}")
        return 0
    db.log_action("gate_check", target=str(site.get("url", "")),
                  result="DENY", detail=f"probe={args.probe}; {decision.reason}")
    _out(f"DENY {args.probe}: {decision.reason}")
    return 2


def cmd_audit(args: argparse.Namespace) -> int:
    if args.last < 0:
        raise SiteError("--last must be >= 0")
    rows = db.tail_audit(args.last)
    if not rows:
        _out("audit log is empty")
    else:
        _print_table(
            ("ts", "action", "target", "result", "detail"),
            [tuple(r) for r in rows],
        )
    db.log_action("audit", result="OK", detail=f"last={args.last}")
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    from . import sync

    if getattr(args, "status", False):
        return sync.run_status()
    return sync.run_sync()


def _parse_extra_paths(chunks: list[str] | None) -> list[str]:
    """Each --extra-paths value is a comma list; repeatable. Order + dupes kept."""
    paths: list[str] = []
    for chunk in chunks or []:
        for piece in str(chunk).split(","):
            piece = piece.strip()
            if piece:
                paths.append(piece)
    return paths


def cmd_recon(args: argparse.Namespace) -> int:
    """Safe recon (F4): gate (fail-closed), then probe + fingerprint + audit."""
    from . import recon

    site = _resolve_site(args.ref)  # unknown site -> SiteError -> exit 1
    decision = gate.Gate.check(site, "recon")
    if isinstance(decision, gate.Deny):
        # fail-closed: one summary audit row, ZERO http requests (pinned)
        db.log_action("recon", target=site["name"], result="denied", detail="requests=0")
        print(f"DENY recon: {decision.reason}", file=sys.stderr, flush=True)
        return 2
    return recon.run_recon(site, _parse_extra_paths(args.extra_paths))


def cmd_match(args: argparse.Namespace) -> int:
    """``match`` (F5/F6): fingerprints vs CVE cache, triage, findings upsert.

    Unknown site -> SiteError -> exit 1 (CLI). No fingerprints -> exit 1 with
    the pinned line; 0 candidates is a success (exit 0).
    """
    from . import match

    site = _resolve_site(args.ref)  # unknown site -> SiteError -> exit 1
    return match.run_match(site)


def cmd_hunt(args: argparse.Namespace) -> int:
    """``hunt`` (F9): the agent triage call — the pinned seam lives in agent.py.

    Unknown site -> pinned line ``UNKNOWN SITE: <input>`` + exit 1. Gate DENY
    (exit 2), no fingerprints (exit 1) and LLM failure (exit 3) are handled
    inside ``agent.run_hunt``; no tracebacks (F15).
    """
    from . import agent

    sites = load_sites()  # corrupt sites.json -> SiteError -> exit 1 in main
    site = find_site(sites, args.ref)
    if site is None:
        print(f"UNKNOWN SITE: {args.ref}", flush=True)
        db.log_action("hunt", target=str(args.ref), result="unknown_site", detail="")
        return 1
    return agent.run_hunt(site)


def cmd_poc(args: argparse.Namespace) -> int:
    """``poc`` (F7): safe PoC verification — pinned read-only probes + evidence.

    Unknown site -> pinned line ``UNKNOWN SITE: <input>`` + exit 1. Gate DENY
    (exit 2, ``GATE DENY <site>``, one audit denied row, zero requests),
    no kept findings (exit 1) and the probe execution are handled inside
    ``poc.run_poc``; no tracebacks (F15).
    """
    from . import poc

    sites = load_sites()  # corrupt sites.json -> SiteError -> exit 1 in main
    site = find_site(sites, args.ref)
    if site is None:
        print(f"UNKNOWN SITE: {args.ref}", flush=True)
        return 1
    return poc.run_poc(site)


def cmd_verify(args: argparse.Namespace) -> int:
    """``verify`` (F8): full-permission verification — the gate is the product.

    Unknown site -> pinned line ``UNKNOWN SITE: <input>`` + exit 1. Gate DENY
    (exit 2, ``GATE DENY <site>``, ONE audit denied row, zero requests, zero
    verify_runs rows), no kept findings (exit 1) and the oracle execution
    are handled inside ``verify.run_verify``; no tracebacks (F15).
    """
    from . import verify

    sites = load_sites()  # corrupt sites.json -> SiteError -> exit 1 in main
    site = find_site(sites, args.ref)
    if site is None:
        print(f"UNKNOWN SITE: {args.ref}", flush=True)
        return 1
    return verify.run_verify(site)


def cmd_report(args: argparse.Namespace) -> int:
    """``report`` (F10/F11): day report writer — pinned MD + stable-schema JSON.

    Unknown site -> pinned line ``UNKNOWN SITE: <input>`` + exit 1 (with the
    pinned ``unknown_site`` audit row). No fingerprints (exit 1,
    ``NO FINGERPRINTS for <site>``) and the pinned exactly-one-audit-row
    side effects are handled inside ``report.run_report``; no tracebacks
    (F15).
    """
    from . import report

    sites = load_sites()  # corrupt sites.json -> SiteError -> exit 1 in main
    site = find_site(sites, args.ref)
    if site is None:
        print(f"UNKNOWN SITE: {args.ref}", flush=True)
        db.log_action(
            "report", target=str(args.ref), result="unknown_site",
            detail=f"input={args.ref}",
        )
        return 1
    return report.run_report(site)


def cmd_diff(args: argparse.Namespace) -> int:
    """``diff`` (F12): read-only new/fixed/unchanged vs the previous batch.

    Unknown site -> pinned line ``UNKNOWN SITE: <input>`` + exit 1 (with the
    pinned ``unknown_site`` audit row). No previous snapshot (exit 1,
    ``NO PREVIOUS RUN for <site>``) and the pinned exactly-one-audit-row
    side effects are handled inside ``diff.run_diff``; no tracebacks (F15).
    """
    from . import diff as diffmod

    sites = load_sites()  # corrupt sites.json -> SiteError -> exit 1 in main
    site = find_site(sites, args.ref)
    if site is None:
        print(f"UNKNOWN SITE: {args.ref}", flush=True)
        db.log_action(
            "diff", target=str(args.ref), result="unknown_site",
            detail=f"input={args.ref}",
        )
        return 1
    return diffmod.run_diff(site)


def cmd_assess(args: argparse.Namespace) -> int:
    """``assess`` (S12): run the "cover more" checks and store the findings.

    Unknown site -> pinned ``UNKNOWN SITE: <ref>`` + exit 1 + the pinned
    ``unknown_site`` audit row. Gate DENY (exit 2), no-url (exit 1) and the
    check execution are handled inside ``assess.run_assess``; no tracebacks
    (F15).
    """
    from . import assess as assessmod

    sites = load_sites()
    site = find_site(sites, args.ref)
    if site is None:
        print(f"UNKNOWN SITE: {args.ref}", flush=True)
        db.log_action("assess", target=str(args.ref), result="unknown_site",
                      detail=f"input={args.ref}")
        return 1
    return assessmod.run_assess(
        site, no_auth=getattr(args, "no_auth", False),
        idor=getattr(args, "idor", False))


def cmd_auth_add(args: argparse.Namespace) -> int:
    """``auth add`` (A14+A15): attach a profile to an EXISTING site (exit 1
    for 'no site' / 'duplicate'; credentials never echoed — Scope 7).
    ``--profile`` names the profile (default 'primary' = A14 semantics)."""
    from .sites import auth_add

    try:
        site = auth_add(
            args.url, args.name, args.login_url, args.user_field,
            args.pass_field, args.csrf_field, args.user, args.password,
            profile=args.profile,
        )
    except SiteError as e:
        db.log_action("auth_add", target=str(args.name), result="failed",
                      detail=str(e))
        _fail(str(e))
    prof_name = (args.profile.strip() if args.profile and args.profile.strip()
                 else "primary")
    db.log_action(
        "auth_add", target=site["name"], result="ok",
        detail=(f"profile={prof_name} login_url={args.login_url} "
                f"user_field={args.user_field} pass_field={args.pass_field}"
                + (f" csrf_field={args.csrf_field}" if args.csrf_field else "")),
    )
    _out(f"auth profile '{prof_name}' attached to {site['name']} ({site['url']})")
    return 0


def _masked_profile_lines(profile: dict) -> list[str]:
    """The pinned masked profile block (A14 output, per-profile).

    The password is ALWAYS '***' and the username keeps only its first char
    (A14-R2 mask style) — credential values never reach stdout (Scope 7).
    """
    lines = []
    for key in ("login_url", "user_field", "pass_field", "csrf_field"):
        if profile.get(key):
            lines.append(f"  {key}={profile[key]}")
    user = str(profile.get("user") or "")
    lines.append(f"  user={user[:1]}***" if user else "  user=")
    lines.append("  pass=***")  # pinned mask (A4); never the real value
    return lines


def cmd_auth_show(args: argparse.Namespace) -> int:
    """``auth show`` (A14+A15): print the profile(s) with user+pass MASKED.

    One profile (A14 shape, or a ``--profile`` selection) -> the exact A14
    block. Multiple profiles without ``--profile`` -> every profile, each
    masked (A15 Scope 1). No profile -> exit 1 'no profile'.
    """
    from .sites import auth_show

    try:
        site, profiles = auth_show(args.ref, getattr(args, "profile", None))
    except SiteError as e:
        db.log_action("auth_show", target=str(args.ref), result="failed",
                      detail=str(e))
        _fail(str(e))
    db.log_action(
        "auth_show", target=site["name"], result="ok",
        detail=(f"profiles={','.join(n for n, _ in profiles)} masked"
                if len(profiles) > 1 else "password masked"),
    )
    if len(profiles) == 1:
        lines = [f"auth profile for {site['name']} ({site['url']}):"]
        lines += _masked_profile_lines(profiles[0][1])
    else:
        lines = [f"auth profiles for {site['name']} ({site['url']}):"]
        for pname, prof in profiles:
            lines.append(f"  profile {pname}:")
            lines += ["  " + ln for ln in _masked_profile_lines(prof)]
    _out("\n".join(lines))
    return 0


def cmd_auth_remove(args: argparse.Namespace) -> int:
    """``auth remove`` (A14+A15): detach ONE profile (``--profile <name>``)
    or ALL profiles (A14 semantics, exit 1 'no profile' / 'no site')."""
    from .sites import auth_remove

    try:
        site = auth_remove(args.ref, getattr(args, "profile", None))
    except SiteError as e:
        db.log_action("auth_remove", target=str(args.ref), result="failed",
                      detail=str(e))
        _fail(str(e))
    db.log_action("auth_remove", target=site["name"], result="ok", detail="")
    _out(f"auth profile removed from {site['name']}")
    return 0


def cmd_proreport(args: argparse.Namespace) -> int:
    """``proreport`` (S12): the professional assessment report (MD + HTML).

    Unknown site -> pinned ``UNKNOWN SITE: <ref>`` + exit 1. No fingerprints
    (exit 1) and the exactly-one-audit-row side effect are handled inside
    ``proreport.run_proreport``; no tracebacks (F15).
    """
    from . import proreport

    sites = load_sites()
    site = find_site(sites, args.ref)
    if site is None:
        print(f"UNKNOWN SITE: {args.ref}", flush=True)
        db.log_action("proreport", target=str(args.ref), result="unknown_site",
                      detail=f"input={args.ref}")
        return 1
    return proreport.run_proreport(site)


def cmd_bounty(args: argparse.Namespace) -> int:
    """``bounty`` (A13): render the top injection finding as a bounty
    submission (MD + HTML).

    Unknown site -> pinned ``UNKNOWN SITE: <ref>`` + exit 1. The
    no-finding / unknown-check paths (exit 1/2) and the exactly-one-audit-row
    side effect are handled inside ``bounty.run_bounty``; no tracebacks (F15).
    """
    from . import bounty

    sites = load_sites()
    site = find_site(sites, args.ref)
    if site is None:
        print(f"UNKNOWN SITE: {args.ref}", flush=True)
        db.log_action("bounty", target=str(args.ref), result="unknown_site",
                      detail=f"input={args.ref}")
        return 1
    return bounty.run_bounty(site, check_id=getattr(args, "check", None))


def cmd_summary(args: argparse.Namespace) -> int:
    """``summary`` (A21 D4): the engagement-level executive summary — a
    VIEW OVER THE DELIVERED PACKAGE (parsed from the rendered day
    directory; zero store reads, zero re-derivation — ADJ-11).

    Exit 0 written (``ASSESSMENT_SUMMARY.md`` + ``.html`` + exactly ONE
    ``action='summary'`` audit row), 1 no finding reports in the day dir.
    No tracebacks (F15).
    """
    from . import bounty

    return bounty.run_summary()


# ------------------------------------------------------------------- S10: init / scan / scan-all / digest

def cmd_init(args: argparse.Namespace) -> int:
    """``init`` (S10): first-run artifacts — config.json, sample sites.json
    (only if absent), the DB. Idempotent; exit 0 / 1 (``INIT FAILED:
    <reason>``, no traceback)."""
    from . import init as initmod

    return initmod.run_init()


def cmd_scan(args: argparse.Namespace) -> int:
    """``scan --site <ref>`` (S10): the 5-stage pipeline for one site.

    Unknown site -> pinned ``UNKNOWN SITE: <ref>`` + exit 1 + the pinned
    ``unknown_site`` audit row (no stage runs). First failed stage ->
    ``SCAN <site>: FAILED at <stage>`` + exit 3. All ok ->
    ``SCAN <site>: OK (stages=5)`` + exit 0. Exactly ONE
    ``action='scan'`` audit row per invocation (pinned result/detail).
    """
    from . import scan as scanmod

    sites = load_sites()  # corrupt sites.json -> SiteError -> exit 1 in main
    site = find_site(sites, args.site)
    if site is None:
        print(f"UNKNOWN SITE: {args.site}", flush=True)
        db.log_action(
            "scan", target=str(args.site), result="unknown_site",
            detail=f"input={args.site}",
        )
        return 1
    return scanmod.run_scan(site)


def cmd_scan_all(args: argparse.Namespace) -> int:
    """``scan-all`` (S10): ALL configured sites name-sorted; per-site
    isolation — any stage failure of one site is caught and the batch
    CONTINUES; exit 0 (no failures) / 2 (>=1 failed site, batch completed).
    """
    from . import scan as scanmod

    sites = load_sites()  # corrupt sites.json -> SiteError -> exit 1 in main
    return scanmod.run_scan_all(sites)


def cmd_digest(args: argparse.Namespace) -> int:
    """``digest`` (S10): the compact day digest — offline, files only
    (never the DB, no audit row). Exit 0 digest produced / 1 NO REPORTS
    (zero configured sites, file not written)."""
    from . import digest as digestmod

    return digestmod.run_digest(getattr(args, "day", None))


# ---------------------------------------------------------------------- main

_HANDLERS = {
    ("sites", "add"): cmd_sites_add,
    ("sites", "remove"): cmd_sites_remove,
    ("sites", "list"): cmd_sites_list,
    ("sites", "show"): cmd_sites_show,
}

_AUTH_HANDLERS = {
    ("auth", "add"): cmd_auth_add,
    ("auth", "show"): cmd_auth_show,
    ("auth", "remove"): cmd_auth_remove,
}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "sites":
            handler = _HANDLERS.get(("sites", args.sites_command))
            if handler is None:
                _fail("sites subcommand required: add, remove, list, show")
            return handler(args)
        if args.command == "gate-check":
            return cmd_gate_check(args)
        if args.command == "sync":
            return cmd_sync(args)
        if args.command == "recon":
            return cmd_recon(args)
        if args.command == "match":
            return cmd_match(args)
        if args.command == "hunt":
            return cmd_hunt(args)
        if args.command == "poc":
            return cmd_poc(args)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "report":
            return cmd_report(args)
        if args.command == "diff":
            return cmd_diff(args)
        if args.command == "assess":
            return cmd_assess(args)
        if args.command == "auth":
            handler = _AUTH_HANDLERS.get(("auth", args.auth_command))
            if handler is None:
                _fail("auth subcommand required: add, show, remove")
            return handler(args)
        if args.command == "proreport":
            return cmd_proreport(args)
        if args.command == "bounty":
            return cmd_bounty(args)
        if args.command == "summary":
            return cmd_summary(args)
        if args.command == "audit":
            return cmd_audit(args)
        if args.command == "init":
            return cmd_init(args)
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "scan-all":
            return cmd_scan_all(args)
        if args.command == "digest":
            return cmd_digest(args)
        parser.print_help()
        return 1
    except SiteError as e:
        _fail(str(e))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr, flush=True)
        return 1
    except Exception as e:  # spec F15: never leak a traceback to the user
        _fail(f"internal error: {type(e).__name__}: {e}")


if __name__ == "__main__":
    # s21 D4 entry pin: `python -m cve_hunter.cli summary` must execute
    # (mirrors cve_hunter/__main__.py for the package entry).
    sys.exit(main())
