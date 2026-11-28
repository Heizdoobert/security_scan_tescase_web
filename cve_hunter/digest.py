"""``cve-hunter digest`` — the compact per-site day digest (S10).

Pinned by contracts/s10.md:
- offline, FILES ONLY: never opens the DB, zero side effects on the DB and
  no audit row;
- day source = ``cve_hunter.report.today`` (the pinned S8 source) called
  through the report module global so monkeypatching
  ``cve_hunter.report.today`` works;
- site list = the CONFIGURED sites (names from sites.json), name-sorted
  case-insensitively; report files of removed sites are NOT listed;
- per site exactly one of:
  * report exists and ``history.new>0`` or ``history.fixed>0`` →
    ``<site>: <new> new, <fixed> fixed, <unchanged> unchanged`` + UP TO 3
    finding lines ``  - [<SEVERITY>] <cve_id> — <reason>`` (kept entries of
    the report's findings array, ordered by S4 severity rank then
    case-insensitive cve id; severity uppercased; reason verbatim);
  * report exists and ``history == {"first_run": true}`` →
    ``<site>: first run (no history yet)``;
  * report exists and new=0 fixed=0 → ``<site>: nothing new``;
  * report does NOT exist for the day → ``<site>: SCAN FAILED``;
- first line (always): ``CVE HUNTER DIGEST — <day>``;
- output is printed to stdout AND written byte-identical (single trailing
  newline) to ``data/digest/<day>.txt`` (directory created if missing);
- zero configured sites → exit 1, exactly one line
  ``DIGEST <day>: NO REPORTS``, file NOT written.
"""
from __future__ import annotations

import json
import sys

from . import match, paths, report, sites


def _finding_order(f: dict) -> tuple:
    """Pinned digest finding order: S4 severity rank desc, then cve id
    case-insensitive asc."""
    return (-match.sev_rank(f.get("severity")), str(f.get("cve_id") or "").lower())


def _site_lines(site: dict, day: str) -> list[str]:
    """The pinned per-site digest block (exactly one of the four outcomes)."""
    name = str(site.get("name") or "")
    path = paths.home_dir() / "reports" / day / f"{report.slugify(name)}.json"
    if not path.exists():
        return [f"{name}: SCAN FAILED"]
    obj = json.loads(path.read_text(encoding="utf-8"))
    history = obj.get("history") or {}
    if history == {"first_run": True}:
        return [f"{name}: first run (no history yet)"]
    new = int(history.get("new") or 0)
    fixed = int(history.get("fixed") or 0)
    unchanged = int(history.get("unchanged") or 0)
    if new == 0 and fixed == 0:
        return [f"{name}: nothing new"]
    lines = [f"{name}: {new} new, {fixed} fixed, {unchanged} unchanged"]
    kept = [f for f in (obj.get("findings") or []) if f.get("status") == "kept"]
    kept.sort(key=_finding_order)
    for f in kept[:3]:
        sev = str(f.get("severity") or "").strip().upper()
        lines.append(
            f"  - [{sev}] {f.get('cve_id') or ''} — {f.get('reason') or ''}"
        )
    return lines


def run_digest(day: str | None = None) -> int:
    """``cve-hunter digest`` core. Exit 0 digest produced / 1 NO REPORTS."""
    if day is None:
        day = report.today()  # through the module global (pinned monkeypatch seam)
    configured = sites.load_sites()  # files only — never the DB
    if not configured:
        print(f"DIGEST {day}: NO REPORTS", flush=True)
        return 1
    ordered = sorted(configured, key=lambda s: str(s.get("name") or "").lower())
    lines = [f"CVE HUNTER DIGEST — {day}"]
    for site in ordered:
        lines.extend(_site_lines(site, day))
    text = "\n".join(lines) + "\n"  # single trailing newline
    out = paths.home_dir() / "data" / "digest" / f"{day}.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    sys.stdout.write(text)  # byte-identical to the file
    sys.stdout.flush()
    return 0
