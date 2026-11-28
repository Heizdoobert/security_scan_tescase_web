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
"""
from __future__ import annotations

from . import db, gate
from .sites import utc_now_iso


def run_assess(site: dict) -> int:
    """Run config + injection checks for ``site`` and persist the findings.

    Exit 0 assessment stored (even if zero findings), 1 no url / hard failure.
    Exactly one ``action='assess'`` audit row. The injection family is
    self-gated to ``full`` (zero requests under ``safe``).
    """
    from . import checks, injection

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

    findings: list[dict] = []
    requests = 0

    # --- config (safe + full) ---------------------------------------------
    n_req, cfg_findings, cfg_note = checks.run_checks(site)
    requests += n_req
    findings.extend(cfg_findings)

    # --- injection (full only; self-gated inside run_injection) ------------
    inj_decision = gate.Gate.check(site, "exploit_verify")
    inj_note = "skipped (safe permission)" if isinstance(inj_decision, gate.Deny) \
        else "ran"
    if not isinstance(inj_decision, gate.Deny):
        n_req2, inj_findings, inj_note = injection.run_injection(site)
        requests += n_req2
        findings.extend(inj_findings)

    created = utc_now_iso()
    conn = db.connect()
    try:
        stored = db.replace_assess(conn, name, findings, created)
    finally:
        conn.close()

    found = sum(1 for f in findings if f.get("status") == "found")
    na = sum(1 for f in findings if f.get("status") != "found")
    print(
        f"ASSESS {name}: findings={stored} (found={found} n/a={na}) "
        f"requests={requests} config={cfg_note}; injection={inj_note}",
        flush=True,
    )
    db.log_action(
        "assess", target=name, result="stored",
        detail=(f"stored={stored} found={found} requests={requests} "
                f"config={cfg_note}; injection={inj_note}"),
    )
    return 0


__all__ = ["run_assess"]
