"""``cve-hunter scan`` / ``cve-hunter scan-all`` — the 5-stage pipeline (S10).

Pinned by contracts/s10.md:
- :data:`STAGES` (module level, the ONLY sanctioned test seam): the 5 stage
  callables in the pinned order ``("recon", ...), ("match", ...),
  ("poc", ...), ("verify", ...), ("report", ...)``; each is the existing
  ``run_*`` entry adapted to the uniform signature ``fn(site: dict) -> int``
  (``recon`` = ``recon.run_recon`` with ``extra_paths=[]``, behind the same
  fail-closed gate check the CLI ``recon`` command performs);
- a stage is FAILED iff its callable raises or returns non-zero; the FIRST
  failed stage stops the site — exactly one added line
  ``SCAN <site>: FAILED at <stage>`` — exit 3; later stages are NOT called;
- all stages return 0 → exactly one line ``SCAN <site>: OK (stages=5)``,
  exit 0;
- exactly ONE ``audit_log`` row with ``action='scan'`` per invocation
  (the stages write their own rows as usual): ok →
  ``result='ok'``, ``detail='stage=report'``; failed → ``result='failed'``,
  ``detail='stage=<failed stage>'``;
- ``scan-all``: ALL configured sites name-sorted (case-insensitive); ANY
  stage failure of one site is caught and the batch CONTINUES (per-site
  isolation — a site failure never aborts the batch); exactly one final
  line ``SCAN-ALL: ok=<n> failed=<m>``; exit 0 when m=0, exit 2 when m>=1;
  zero configured sites → ``SCAN-ALL: ok=0 failed=0``, exit 0.
- no tracebacks on any failure path (F15).
"""
from __future__ import annotations

import sys

from . import db, gate, recon
from .match import run_match
from .poc import run_poc
from .report import run_report
from .verify import run_verify


def _stage_recon(site: dict) -> int:
    """The ``recon`` stage: the same fail-closed gate check as the CLI
    ``recon`` command (``run_recon`` expects the gate to have passed),
    then ``recon.run_recon(site, extra_paths=[])``."""
    decision = gate.Gate.check(site, "recon")
    if isinstance(decision, gate.Deny):
        # pinned CLI recon DENY behavior: one audit row, zero requests
        db.log_action(
            "recon", target=str(site.get("name") or ""), result="denied",
            detail="requests=0",
        )
        print(f"DENY recon: {decision.reason}", file=sys.stderr, flush=True)
        return 2
    return recon.run_recon(site, [])


#: The 5 stage callables in pinned order (the ONLY sanctioned test seam —
#: tests monkeypatch this module attribute with fakes).
STAGES: tuple[tuple[str, object], ...] = (
    ("recon", _stage_recon),
    ("match", run_match),
    ("poc", run_poc),
    ("verify", run_verify),
    ("report", run_report),
)


def run_scan(site: dict) -> int:
    """Run the 5 pinned stages for one site; return the CLI exit code.

    Exit 0 all stages ok (``SCAN <site>: OK (stages=5)``); exit 3 first
    failed stage (``SCAN <site>: FAILED at <stage>``). Exactly ONE
    ``action='scan'`` audit row (pinned result/detail).
    """
    name = str(site.get("name") or "")
    for stage_name, fn in STAGES:
        try:
            rc = fn(site)
        except Exception:  # a stage raising = failure; F15: no traceback
            rc = 1
        if rc:
            print(f"SCAN {name}: FAILED at {stage_name}", flush=True)
            db.log_action(
                "scan", target=name, result="failed",
                detail=f"stage={stage_name}",
            )
            return 3
    print(f"SCAN {name}: OK (stages=5)", flush=True)
    db.log_action("scan", target=name, result="ok", detail="stage=report")
    return 0


def run_scan_all(sites: list[dict]) -> int:
    """``scan-all``: every configured site, name-sorted (case-insensitive).

    Per-site isolation (pinned): any stage failure of one site is caught
    and the loop CONTINUES; a site failure never aborts the batch. Exactly
    one final line ``SCAN-ALL: ok=<n> failed=<m>``; exit 0 when m=0,
    exit 2 when m>=1 (batch completed).
    """
    ordered = sorted(sites, key=lambda s: str(s.get("name") or "").lower())
    ok = failed = 0
    for site in ordered:
        try:
            rc = run_scan(site)
        except Exception:  # isolation backstop: the batch never aborts
            rc = 3
        if rc == 0:
            ok += 1
        else:
            failed += 1
    print(f"SCAN-ALL: ok={ok} failed={failed}", flush=True)
    return 0 if failed == 0 else 2
