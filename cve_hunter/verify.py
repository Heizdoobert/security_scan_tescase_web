"""``cve-hunter verify`` — full-permission verification (S7, spec F8).

Pinned by contracts/s7.md:
- bounded signature-oracle verification of a site's KEPT findings on
  ``full``-permission sites ONLY. The gate is the product: the SAME finding
  on a site whose permission is not exactly ``full`` (``safe`` or malformed)
  is DENIED — ``GATE DENY <site>``, ONE audit summary row
  (``action='verify' result='denied'``, zero detail), exit 2, ZERO requests,
  ZERO verify_runs rows;
- HTTP via the S3 safe-by-construction transport base (``recon._fetch``,
  REUSED not re-invented): GET only, never follows redirects, host-locked,
  no cookie jar, pinned literal ``User-Agent: cve-hunter/0.3 (verify)``
  (never from ``__version__``), 0.5 s min interval between request starts,
  1 MiB body cap, 8 s per-request timeout;
- boundedness (pinned): at most 3 requests per finding (the v1 registry's
  pinned procedures are each exactly ONE GET, so the per-finding bound is
  never reached in v1) and at most ``VERIFY_CAP`` = 12 requests per run;
  any attempt beyond the cap is NOT sent (final line carries `` (cap)``);
- **storm (pinned, S3 semantics):** status >= 500 increments the 5xx streak;
  ANY other outcome (non-5xx status, transport failure) resets it to 0;
  streak 5 -> stop the run, print ``VERIFY STOPPED: 5xx storm`` (final line
  carries `` (storm)``, summary ``stopped_storm``);
- verdicts (pinned): ``verified`` | ``not_reproducible`` | ``inconclusive``.
  Status 200 + body contains the pinned token -> ``verified``; status 200
  without the token -> ``not_reproducible``; ANY other status or a transport
  failure -> ``inconclusive`` (a transport-failed attempt is logged with
  ``status`` NULL + non-empty ``error``, per the pinned detection rules);
- one ``verify_runs`` INSERT + one ``verify_request`` audit row per attempt
  (``result`` = status or ``ERROR``, ``detail`` = ``GET <path>``); one
  summary ``verify`` audit row per run (``result`` in
  completed|denied|stopped_cap|stopped_storm, detail
  ``verified=<a> not_reproducible=<b> inconclusive=<c>``);
- exit codes: 0 run completed; 1 no kept findings
  (``NO KEPT FINDINGS for <site>``, zero requests); 2 gate DENY.
  Unknown site (``UNKNOWN SITE: <input>``, exit 1) is handled by the CLI;
- no LLM calls in this sprint; no tracebacks (F15) — transport failures
  become one-line reasons, never stack traces;
- findings run in the S4 pinned rank order.
"""
from __future__ import annotations

import hashlib
import time
import urllib.parse

from . import db, gate, match
from .recon import _fetch  # S3 safe-by-construction transport, reused
from .sites import utc_now_iso

# ------------------------------------------------------------------- pinned
VERIFY_BODY_CAP = 1024 * 1024          # 1 MiB
VERIFY_MIN_INTERVAL = 0.5              # seconds between request starts
# small margin on top of the 0.5 s minimum so the guarantee holds even under
# sleep granularity (same pattern as S3/S6); the pinned minimum stays 0.5 s.
_RATE_MARGIN = 0.05
VERIFY_TIMEOUT = 8                     # per-request seconds
USER_AGENT = "cve-hunter/0.3 (verify)"  # pinned literal, never __version__
VERIFY_CAP = 12                        # requests per run (pinned)
STOP_STREAK = 5                        # consecutive 5xx that stops the run

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()  # transport-failed body hash

#: v1 verification registry (pinned signature oracles, read-only): one pinned
#: procedure per finding class; each procedure is ONE GET whose response body
#: is checked against the detection token.
PROCEDURES = {
    "express-prototype": {
        "path": "/?cve_hunter_verify=1",
        "token": "CVE-VERIFIED express-proto",
    },
    "generic-header": {
        "path": "/",
        "token": "CVE-VERIFIED generic",
    },
}


# ------------------------------------------------------------------- registry
def procedure_for(f: dict) -> str:
    """Pinned v1 registry: one procedure per finding.

    Pinned routing rule: ANY finding whose ``matched_tech`` is ``'express'``
    (case-insensitive) routes to ``express-prototype`` — which covers both
    the ``lower(ecosystem)='npm' AND lower(affected_pkg)='express'`` version
    findings and the package-less keyword findings (S4 rule 2 stores
    ``ecosystem=''`` on those rows) whose matched tech is ``express``. Every
    OTHER kept finding uses the ``generic-header`` fallback.
    """
    eco = str(f.get("ecosystem") or "").lower()
    pkg = str(f.get("affected_pkg") or "").lower()
    tech = str(f.get("matched_tech") or "").lower()
    if (eco == "npm" and pkg == "express") or tech == "express":
        return "express-prototype"
    return "generic-header"


def verdict_for(status: int, body: bytes, token: str) -> str:
    """Pinned detection rules: token in body on 200 -> verified; 200 without
    the token -> not_reproducible; ANY other status -> inconclusive."""
    if status != 200:
        return "inconclusive"
    if token.encode("ascii") in body:
        return "verified"
    return "not_reproducible"


def _load_kept_findings(conn, site: str) -> list[dict]:
    """The site's kept findings (status='kept') in the S4 pinned rank order."""
    rows = conn.execute(
        "SELECT cve_id, matched_tech, matched_version, ecosystem, "
        "affected_pkg, severity, cvss_score, kev, confidence "
        "FROM findings WHERE site = ? AND status = 'kept'",
        (site,),
    ).fetchall()
    findings = [
        {
            "cve_id": cve_id,
            "matched_tech": matched_tech,
            "matched_version": matched_version,
            "ecosystem": ecosystem,
            "affected_pkg": affected_pkg,
            "severity": severity,
            "cvss_score": cvss_score,
            "kev": int(kev or 0),
            "confidence": confidence,
        }
        for cve_id, matched_tech, matched_version, ecosystem, affected_pkg,
        severity, cvss_score, kev, confidence in rows
    ]
    findings.sort(key=match.sort_key)
    return findings


# ----------------------------------------------------------------------- the run
def run_verify(site: dict) -> int:
    """``cve-hunter verify <url-or-name>`` core (S7, spec F8).

    Pinned exit codes: 0 run completed (cap and storm stops are completed
    runs); 1 no kept findings (zero requests); 2 gate DENY (permission not
    exactly ``full`` — ONE ``audit_log`` denied row, zero requests, zero
    verify_runs rows). No tracebacks (F15).
    """
    name = str(site.get("name") or "")

    # GATE (fail-closed, pinned): verification runs ONLY on 'full' sites.
    decision = gate.Gate.check(site, "exploit_verify")
    if isinstance(decision, gate.Deny):
        print(f"GATE DENY {name}", flush=True)
        db.log_action(
            "verify", target=name, result="denied",
            detail="verified=0 not_reproducible=0 inconclusive=0",
        )
        return 2

    conn = db.connect()
    try:
        findings = _load_kept_findings(conn, name)
        if not findings:
            print(f"NO KEPT FINDINGS for {name}", flush=True)
            return 1

        base_url = str(site["url"])
        counts = {"verified": 0, "not_reproducible": 0, "inconclusive": 0}
        attempts = 0
        streak = 0
        stop = ""  # "" | "cap" | "storm"
        last_start = None

        for f in findings:
            if stop:
                break
            # Boundedness (pinned): the run cap counts ATTEMPTS; any attempt
            # beyond VERIFY_CAP is NOT sent (final line carries " (cap)").
            # The v1 pinned procedures are each exactly ONE GET, so the
            # per-finding bound (1 attempt) is met by construction.
            if attempts >= VERIFY_CAP:
                stop = "cap"
                break
            proc = procedure_for(f)
            spec = PROCEDURES[proc]
            path = spec["path"]
            cve_id = f["cve_id"]

            # rate limit: at most one request per VERIFY_MIN_INTERVAL
            # (measured on the previous request START, + timing margin)
            if last_start is not None:
                target_t = last_start + VERIFY_MIN_INTERVAL + _RATE_MARGIN
                now = time.monotonic()
                if now < target_t:
                    time.sleep(target_t - now)
            last_start = time.monotonic()

            url = urllib.parse.urljoin(base_url.rstrip("/") + "/", path)
            result = _fetch(url, USER_AGENT, VERIFY_TIMEOUT, VERIFY_BODY_CAP)
            attempts += 1
            request_at = utc_now_iso()

            if result["kind"] == "transport_error":
                # Pinned: a transport-failed attempt is 'inconclusive'
                # (status NULL + error set, still logged, still counted).
                status = None
                err = result["reason"]
                body = b""
                verdict = "inconclusive"
            else:
                status = result["status"]
                err = None
                body = result["body"]
                verdict = verdict_for(status, body, spec["token"])

            body_bytes = len(body)
            sha = hashlib.sha256(body).hexdigest()
            db.record_verify_attempt(
                conn, name, cve_id, proc, "GET", path,
                status, verdict, body_bytes, sha, request_at, err,
            )
            conn.commit()
            db.log_action(
                "verify_request", target=name,
                result=str(status) if status is not None else "ERROR",
                detail=f"GET {path}",
            )
            shown = "ERROR" if status is None else str(status)
            print(f"VERIFY {cve_id} {proc} {shown} -> {verdict}", flush=True)
            counts[verdict] += 1

            if status is not None and status >= 500:
                streak += 1
                if streak >= STOP_STREAK:
                    stop = "storm"
                    break
            else:
                streak = 0  # ANY other outcome resets the streak (pinned)
    finally:
        conn.close()

    if stop == "storm":
        print("VERIFY STOPPED: 5xx storm", flush=True)
        suffix, result_name = " (storm)", "stopped_storm"
    elif stop:
        suffix, result_name = " (cap)", "stopped_cap"
    else:
        suffix, result_name = "", "completed"
    detail = (
        f"verified={counts['verified']} "
        f"not_reproducible={counts['not_reproducible']} "
        f"inconclusive={counts['inconclusive']}"
    )
    print(f"VERIFY {name}: {detail}{suffix}", flush=True)
    db.log_action("verify", target=name, result=result_name, detail=detail)
    return 0
