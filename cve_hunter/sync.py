"""``cve-hunter sync`` orchestration + ``sync --status`` (contract S2).

Pinned behavior:
- 5 sources attempted in order nvd, osv, github, cisa_kev, nuclei;
- one ``sync_runs`` row and one audit row (action="sync") per attempted
  source; output lines exactly ``SOURCE <name>: OK rows=<n>`` /
  ``SOURCE <name>: FAILED <reason>``;
- quorum: >=3 of the 4 REQUIRED sources must succeed, else exit 1.
  Nuclei is best-effort and never sinks the sync;
- no tracebacks: every failure is a one-line reason.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone

from . import db, sources
from .sites import utc_now_iso

STALE_HOURS = 36.0
QUORUM = 3  # at least this many of the 4 REQUIRED sources must be OK


def _attempt(name: str, conn) -> tuple[bool, int, str]:
    """Run one source end-to-end; never raises. Returns (ok, rows, reason)."""
    started = utc_now_iso()
    try:
        fetched = sources.FETCHERS[name]()
        if name == "cisa_kev":
            # MERGE-ONLY: success = payload fetched+parsed; rows = matched.
            with conn:
                matched = db.kev_merge(conn, fetched.kev_ids)
            return True, matched, ""
        if not fetched.rows:
            raise sources.SourceError("no rows normalized from payload")
        with conn:
            for row in fetched.rows:
                db.upsert_cve(conn, row, name)
            if fetched.aliases:
                db.upsert_aliases(conn, fetched.aliases)
        return True, len(fetched.rows), ""
    except sources.SourceError as e:
        return False, 0, str(e)
    except Exception as e:  # spec F15: never a traceback, always a reason
        return False, 0, f"internal error: {type(e).__name__}"


def run_sync() -> int:
    conn = db.connect()
    try:
        results: list[tuple[str, bool, int]] = []
        for name in sources.SOURCE_ORDER:
            ok, rows, reason = _attempt(name, conn)
            status = "OK" if ok else "FAILED"
            db.record_run(conn, name, utc_now_iso(), utc_now_iso(), status, rows)
            conn.commit()
            db.log_action(
                "sync",
                target=name,
                result=status,
                detail=f"rows={rows}",
            )
            if ok:
                print(f"SOURCE {name}: OK rows={rows}", flush=True)
            else:
                print(f"SOURCE {name}: FAILED {reason}", flush=True)
            results.append((name, ok, rows))
        required_ok = sum(
            1 for name, ok, _ in results if name in sources.REQUIRED_SOURCES and ok
        )
        if required_ok < QUORUM:
            print(
                f"SYNC FAILED: only {required_ok}/4 required sources OK "
                f"(quorum is {QUORUM})",
                file=sys.stderr,
                flush=True,
            )
            return 1
        return 0
    finally:
        conn.close()


def run_status() -> int:
    """Per-source table (as-of, rows, status) + STALE line iff the newest
    ``sync_runs`` row with status='OK' is older than 36 h (UTC)."""
    conn = db.connect()
    try:
        latest = conn.execute(
            """
            SELECT source, status, rows, finished FROM sync_runs
            WHERE id IN (SELECT MAX(id) FROM sync_runs GROUP BY source)
            """
        ).fetchall()
        newest_ok = conn.execute(
            "SELECT MAX(finished) FROM sync_runs WHERE status = 'OK'"
        ).fetchone()[0]
    finally:
        conn.close()

    if not latest:
        print("no sync runs recorded yet (run: cve-hunter sync)")
        return 0

    order = {name: i for i, name in enumerate(sources.SOURCE_ORDER)}
    latest.sort(key=lambda r: (order.get(r[0], 99),))
    header = ("source", "status", "rows", "as_of (UTC)")
    widths = [
        max(len(header[i]), max(len(str(r[i])) for r in latest))
        for i in range(4)
    ]
    print("  ".join(h.ljust(widths[i]) for i, h in enumerate(header)).rstrip())
    for row in latest:
        print("  ".join(str(c).ljust(w) for c, w in zip(row, widths)).rstrip())

    if newest_ok:
        try:
            ts = datetime.strptime(newest_ok, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
            age_hours = (datetime.now(timezone.utc) - ts).total_seconds() / 3600.0
        except ValueError:
            age_hours = None
        if age_hours is not None and age_hours > STALE_HOURS:
            print(
                f"STALE: newest OK sync run is {age_hours:.1f}h old "
                f"(limit {STALE_HOURS:.0f}h) — data may be stale"
            )
    return 0
