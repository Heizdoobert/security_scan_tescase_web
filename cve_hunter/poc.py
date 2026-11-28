"""``cve-hunter poc`` — safe PoC verification (S6, spec F7).

Pinned by contracts/s6.md:
- READ-ONLY by construction: 3 pinned probe classes, each ONE GET to the
  site's own host, allowed for BOTH ``safe`` and ``full`` sites (F7/F8 split);
- HTTP via ``urllib`` with the S3 safe-by-construction rules REUSED from
  ``recon`` (the no-redirect opener + header normalization), with the pinned
  poc User-Agent ``cve-hunter/0.3 (poc)`` (literal, never from
  ``__version__``); body capture capped at ``POC_BODY_CAP`` = 1 MiB
  (captured bytes noted), min interval 0.5 s between request starts,
  per-request timeout 8 s;
- probe order: the site's latest ``agent_runs`` row ``next_probe`` (S5) runs
  FIRST when it is one of the 3 classes; otherwise the pinned order
  ``version_probe, header_probe, path_probe``; for EACH kept finding of the
  site the full ordered list runs (3 attempts per finding);
- **cap (pinned):** the 10-attempt cap counts ATTEMPTS (each logged
  ``poc_runs`` row, success or failure); the run stops AFTER the 10th,
  attempts 11+ are skipped and NOT logged (final line `` (cap)``);
- **storm (pinned, S3 semantics):** status >= 500 increments the streak; ANY
  other outcome (non-5xx status, timeout, DNS/TLS/connection failure — a
  failed capture) resets it to 0; streak 5 -> stop, print
  ``POC STOPPED: 5xx storm`` (final line `` (storm)``);
- one ``poc_runs`` INSERT per attempt (success AND failure alike); failed
  capture: ``status`` NULL + non-empty ``error``, ``response_headers='[]'``,
  ``body_bytes=0``, ``body_sha256`` = sha256 of the empty string;
- audit: one ``poc_request`` row per attempt (``result`` = status or
  ``ERROR``, ``detail`` = ``GET <path>``) + one summary ``poc`` row
  (``result`` in completed|denied|stopped_cap|stopped_storm,
  ``detail='captured=<n> failed=<m>'``); DENY = the single ``denied`` row
  only (zero requests);
- exit codes: 0 run completed (0 captures is a success); 1 no kept findings
  (``NO KEPT FINDINGS for <site>``); 2 gate DENY (``GATE DENY <site>``);
- no LLM calls (the S5 agent decision is already recorded); no tracebacks
  (F15) — transport failures become one-line reasons, never stack traces.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.parse

from . import db, gate, match
from .recon import _fetch  # S3 safe-by-construction transport, reused (not re-invented)
from .sites import utc_now_iso

# ------------------------------------------------------------------- pinned
POC_BODY_CAP = 1024 * 1024           # 1 MiB
POC_MIN_INTERVAL = 0.5               # seconds between request starts
# small margin on top of the 0.5 s minimum so the guarantee holds even under
# sleep granularity (same pattern as S3); the pinned minimum itself stays 0.5 s.
_RATE_MARGIN = 0.05
POC_TIMEOUT = 8                      # per-request seconds
USER_AGENT = "cve-hunter/0.3 (poc)"  # pinned literal, never from __version__
POC_CAP = 10                         # ATTEMPTS per run (each logged row counts)
STOP_STREAK = 5                      # consecutive 5xx that stops the run

#: pinned probe classes in their pinned order, and the path each one GETs.
PROBE_CLASSES = ("version_probe", "header_probe", "path_probe")
PROBE_PATHS = {
    "version_probe": "/",        # evidence = the full captured header set
    "header_probe": "/",         # evidence = the 4 security headers
    "path_probe": "/robots.txt",  # evidence = status + body
}

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()  # failed-capture body hash


# ------------------------------------------------------------------- transport
def _do_request(url: str) -> dict:
    """One GET (pinned: ``User-Agent: cve-hunter/0.3 (poc)``).

    The S3 safe-by-construction transport (``recon._fetch``: never follows a
    redirect, host-locked, no cookie jar, body capped, broad
    transport-failure net) with the pinned poc parameters. Pinned S7
    (S6-nit fix): the HTTPError-body read is INSIDE the transport-failure
    net — a mid-body disconnect on an error status (declared Content-Length
    cut short by the peer) is a failed capture, never an exception leak.
    Returns ``{"kind": "http", ...}`` or ``{"kind": "transport_error", ...}``;
    never raises (F15).
    """
    return _fetch(url, USER_AGENT, POC_TIMEOUT, POC_BODY_CAP)


# ------------------------------------------------------------------- probe plan
def probe_plan(next_probe: str) -> tuple[str, ...]:
    """Pinned ordering: the agent's ``next_probe`` runs FIRST when it is one
    of the 3 classes; the remaining two follow in pinned order; ``none`` or
    anything else -> the pinned order (deduped by construction)."""
    if next_probe in PROBE_CLASSES:
        return (next_probe,) + tuple(p for p in PROBE_CLASSES if p != next_probe)
    return PROBE_CLASSES


def _latest_next_probe(conn, site: str) -> str:
    """The site's latest ``agent_runs`` row ``next_probe`` ('' when no row)."""
    row = conn.execute(
        "SELECT next_probe FROM agent_runs WHERE site = ? ORDER BY rowid DESC LIMIT 1",
        (site,),
    ).fetchone()
    return str(row[0]) if row else ""


def _load_kept_findings(conn, site: str) -> list[dict]:
    """The site's kept findings (status='kept') in the S4 pinned rank order."""
    rows = conn.execute(
        "SELECT cve_id, matched_tech, matched_version, severity, cvss_score, "
        "kev, confidence FROM findings WHERE site = ? AND status = 'kept'",
        (site,),
    ).fetchall()
    findings = [
        {
            "cve_id": cve_id,
            "matched_tech": matched_tech,
            "matched_version": matched_version,
            "severity": severity,
            "cvss_score": cvss_score,
            "kev": int(kev or 0),
            "confidence": confidence,
        }
        for cve_id, matched_tech, matched_version, severity,
        cvss_score, kev, confidence in rows
    ]
    findings.sort(key=match.sort_key)
    return findings


# ----------------------------------------------------------------------- the run
def run_poc(site: dict) -> int:
    """``cve-hunter poc <url-or-name>`` core (S6, spec F7).

    Pinned exit codes: 0 run completed (0 captures is a success; cap and
    storm stops are completed runs); 1 no kept findings; 2 gate DENY
    (permission not in {safe, full} — one ``audit_log`` denied row, zero
    requests, zero captures). No tracebacks (F15).
    """
    name = str(site.get("name") or "")

    # Gate (fail-closed, pinned): poc_safe needs permission in {safe, full}.
    decision = gate.Gate.check(site, "poc_safe")
    if isinstance(decision, gate.Deny):
        print(f"GATE DENY {name}", flush=True)
        # Pinned S7 (S6-nit fix): the DENY summary row carries the pinned
        # summary detail format 'captured=<n> failed=<m>' — zero of each.
        db.log_action("poc", target=name, result="denied",
                      detail="captured=0 failed=0")
        return 2

    conn = db.connect()
    try:
        findings = _load_kept_findings(conn, name)
        if not findings:
            print(f"NO KEPT FINDINGS for {name}", flush=True)
            return 1

        plan = probe_plan(_latest_next_probe(conn, name))
        base_url = str(site["url"])
        captured = 0
        failed = 0
        attempts = 0
        streak = 0
        stop = ""  # "" | "cap" | "storm"
        last_start = None

        for f in findings:
            if stop:
                break
            cve_id = f["cve_id"]
            for probe_class in plan:
                if attempts >= POC_CAP:
                    stop = stop or "cap"
                    break
                # rate limit: at most one request per POC_MIN_INTERVAL
                # (measured on the previous request START, + timing margin)
                if last_start is not None:
                    target_t = last_start + POC_MIN_INTERVAL + _RATE_MARGIN
                    now = time.monotonic()
                    if now < target_t:
                        time.sleep(target_t - now)
                last_start = time.monotonic()

                path = PROBE_PATHS[probe_class]
                url = urllib.parse.urljoin(base_url.rstrip("/") + "/", path)
                result = _do_request(url)
                attempts += 1
                request_at = utc_now_iso()

                if result["kind"] == "transport_error":
                    # failed capture: still logged, still counted (pinned)
                    err = result["reason"]
                    db.record_poc_attempt(
                        conn, name, cve_id, probe_class, "GET", path,
                        None, "[]", 0, EMPTY_SHA256, request_at, err,
                    )
                    conn.commit()
                    db.log_action("poc_request", target=name, result="ERROR",
                                  detail=f"GET {path}")
                    print(
                        f"POC {cve_id} {probe_class} ERROR 0B "
                        f"sha256={EMPTY_SHA256[:12]}",
                        flush=True,
                    )
                    failed += 1
                    streak = 0  # ANY non-5xx outcome resets the streak (pinned)
                else:
                    status = result["status"]
                    body = result["body"]
                    hdrs = [
                        {"name": k, "value": v}
                        for k, v in sorted(result["headers"], key=lambda kv: kv[0])
                    ]
                    sha = hashlib.sha256(body).hexdigest()
                    db.record_poc_attempt(
                        conn, name, cve_id, probe_class, "GET", path,
                        status, json.dumps(hdrs), len(body), sha, request_at,
                    )
                    conn.commit()
                    db.log_action("poc_request", target=name, result=str(status),
                                  detail=f"GET {path}")
                    print(
                        f"POC {cve_id} {probe_class} {status} {len(body)}B "
                        f"sha256={sha[:12]}",
                        flush=True,
                    )
                    captured += 1
                    if status >= 500:
                        streak += 1
                        if streak >= STOP_STREAK:
                            stop = "storm"
                            break
                    else:
                        streak = 0
    finally:
        conn.close()

    if stop == "storm":
        print("POC STOPPED: 5xx storm", flush=True)
        suffix, result_name = " (storm)", "stopped_storm"
    elif stop:
        suffix, result_name = " (cap)", "stopped_cap"
    else:
        suffix, result_name = "", "completed"
    print(f"POC {name}: captured={captured} failed={failed}{suffix}", flush=True)
    db.log_action("poc", target=name, result=result_name,
                  detail=f"captured={captured} failed={failed}")
    return 0
