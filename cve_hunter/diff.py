"""``cve-hunter diff`` — new/fixed/unchanged vs the previous snapshot (S9, F12).

Pinned by contracts/s9.md:
- read-only w.r.t. ``run_snapshots`` (no snapshot writes); the single
  ``audit_log`` row is the ONLY side effect;
- exit codes: 0 diff computed; 1 no previous snapshot
  (``NO PREVIOUS RUN for <site>``). Unknown site is the CLI's
  (``UNKNOWN SITE: <input>``, exit 1, pinned ``unknown_site`` audit row);
- diff domain = the site's KEPT cve ids (a dropped/absent kept finding
  counts as fixed; NO 4th category); ``report``/``diff`` never re-derive
  findings status (acceptance-flip rule);
- output (pinned): exactly ``DIFF <site>: new=<n> fixed=<m> unchanged=<k>``
  followed by — only non-empty groups, in this order — ``+ <cve_id>`` one
  per new, ``- <cve_id>`` one per fixed, ``= <cve_id>`` one per unchanged,
  each group sorted case-insensitively by cve id;
- no tracebacks on any failure path (spec F15).
"""
from __future__ import annotations

from . import db


def run_diff(site: dict) -> int:
    """``cve-hunter diff <url-or-name>`` core (S9, spec F12).

    Previous = the site's latest EXISTING batch at diff time (read-only,
    no snapshot writes). Exactly ONE ``audit_log`` row per invocation:
    exit 0 ``action='diff'`` ``target=<site>`` ``result='computed'``
    ``detail='new=<n> fixed=<m> unchanged=<k>'``; exit 1 ``result=
    'no_previous'`` ``detail='site=<site>'``. No tracebacks (F15).
    """
    name = str(site.get("name") or "")
    conn = db.connect()
    try:
        prev = db.latest_snapshot(conn, name)
        if prev is None:
            print(f"NO PREVIOUS RUN for {name}", flush=True)
            db.log_action(
                "diff", target=name, result="no_previous", detail=f"site={name}",
            )
            return 1

        kept_ids = [
            r[0]
            for r in conn.execute(
                "SELECT cve_id FROM findings WHERE site = ? AND status = 'kept'",
                (name,),
            ).fetchall()
        ]
        new, fixed, unchanged = db.diff_kept(kept_ids, set(prev))
        print(
            f"DIFF {name}: new={len(new)} fixed={len(fixed)} "
            f"unchanged={len(unchanged)}",
            flush=True,
        )
        # only non-empty groups, in the pinned order: new (+), fixed (-),
        # unchanged (=); each group sorted case-insensitively (diff_kept)
        for cve_id in new:
            print(f"+ {cve_id}", flush=True)
        for cve_id in fixed:
            print(f"- {cve_id}", flush=True)
        for cve_id in unchanged:
            print(f"= {cve_id}", flush=True)
        db.log_action(
            "diff",
            target=name,
            result="computed",
            detail=f"new={len(new)} fixed={len(fixed)} unchanged={len(unchanged)}",
        )
        return 0
    finally:
        conn.close()
