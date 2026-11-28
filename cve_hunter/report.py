"""``cve-hunter report`` — day report writer + JSON export (S8, spec F10/F11).

Pinned by contracts/s8.md:
- **Time sources (pinned):** :func:`today` is the ONLY day source (local
  calendar date, ``%Y-%m-%d`` via ``datetime.now().astimezone()``) and
  ``utc_now_iso`` is imported from :mod:`.sites` into THIS module's own
  namespace. Every time-dependent byte (the day folder, ``generated``) is
  derived exclusively from those two module globals — so monkeypatching
  ``cve_hunter.report.today`` / ``cve_hunter.report.utc_now_iso`` rebinds
  all of them (pinned testability seam);
- content is drawn ONLY from the local DB (sites, fingerprints, findings,
  poc_runs, verify_runs, agent_runs, cves) — NO network, NO LLM calls;
- output (pinned): on success the command prints exactly
  ``REPORT <site>: day=<YYYY-MM-DD> md=<slug>.md json=<slug>.json`` —
  the day token is the machine-readable day folder;
- exit codes: 0 report written; 1 no fingerprints
  (``NO FINGERPRINTS for <site>``). Unknown site is the CLI's
  (``UNKNOWN SITE: <input>``, exit 1, pinned audit row);
- DB side effects (pinned): read-only w.r.t. sites/fingerprints/findings/
  poc_runs/verify_runs/agent_runs; exactly ONE ``audit_log`` row per
  invocation — ``action='report'``, success ``result='written'`` with
  ``detail='day=<day> slug=<slug>'``, no-fingerprints
  ``result='no_fingerprints'`` with ``detail='fingerprints=0'``;
- MD (``reports/<day>/<slug>.md``): the pinned 5-section structure —
  title / Summary / Agent / Findings / History — with exactly ONE blank
  line between consecutive top-level sections and between consecutive
  finding blocks, NO other blank lines, single trailing newline;
- History slot (S9, spec F12; S8 first-run pin preserved): no previous
  snapshot -> exactly ``- (first run — no history yet)`` + JSON
  ``{"first_run": true}``; previous exists -> exactly the three pinned
  lines (``- new: <n> — <ids or (none)>`` / fixed / unchanged) and the
  exactly-7-key JSON object; ids sorted case-insensitively;
- S8 amendment (S9, verbatim): the sole additional write per report
  invocation is the ``run_snapshots`` batch insert — one row per CURRENT
  kept finding, taken AFTER the diff computation and the report write,
  ``snapshot_id`` = (site MAX or 0) + 1, ``taken_at`` = this run's
  ``utc_now_iso()``, via ``ON CONFLICT(site, cve_id, snapshot_id) DO
  NOTHING`` (a conflicting re-run is a silent no-op); the single audit
  row, the stdout line, the exit codes, and the six-table read-only list
  are unchanged.
- JSON (``reports/<day>/<slug>.json``): the pinned 10-key stable schema —
  ``site, url, permission, day, generated, agent, fingerprints, findings,
  counts, history``; findings entries carry exactly the 15 pinned keys;
  serialized with ``json.dumps(obj, indent=2, sort_keys=True) + "\\n"``;
- no tracebacks on any failure path (spec F15).
"""
from __future__ import annotations

import json
import re
from datetime import datetime

from . import db, match, paths
from .sites import utc_now_iso


# ------------------------------------------------------------- time + slug
def today() -> str:
    """Local calendar date ``%Y-%m-%d`` (pinned S8: the ONLY day source)."""
    return datetime.now().astimezone().strftime("%Y-%m-%d")


def slugify(name: str) -> str:
    """``<site>`` slug (pinned): lowercase, runs of non-``[a-z0-9]``
    collapsed to ``-``, leading/trailing ``-`` trimmed — ``demo7s`` ->
    ``demo7s``, ``My Site!!`` -> ``my-site``."""
    return re.sub(r"[^a-z0-9]+", "-", str(name).lower()).strip("-")


def _cvss_display(score) -> str:
    """Pinned MD cvss rendering: ``f"{0.0 if score is None else score:.2f}"``."""
    return f"{0.0 if score is None else score:.2f}"


def _cvss_number(score) -> float:
    """Pinned JSON cvss: number, stored NULL -> 0.0, never null."""
    return 0.0 if score is None else float(score)


def _what_to_do(f: dict, verify_verdict: str | None) -> str:
    """Pinned advice table (contracts/s8.md), keyed on (status, latest
    verification verdict); DROPPED rows are keyed on status only."""
    if f["status"] == "dropped":
        return f"No action; dropped by triage ({f['reason']})."
    if verify_verdict == "verified":
        return (
            f"Patch/upgrade {f['matched_tech']} and re-run the scan to "
            "confirm the signature is gone."
        )
    if verify_verdict == "not_reproducible":
        return (
            "Signature did not reproduce; keep the finding under watch and "
            "re-verify after any upgrade."
        )
    if verify_verdict == "inconclusive":
        return (
            "Re-run verification (cve-hunter verify) to decide exploitability "
            "before patching."
        )
    # KEPT + no verify_runs row (not run)
    return (
        "Run verification (cve-hunter verify) to decide exploitability "
        "before patching."
    )


# ---------------------------------------------------------------- data load
def _load(conn, name: str) -> dict:
    """Draw the report content ONLY from the local DB (pinned S8 scope).

    Findings are rendered in the S4 pinned total order (``match.sort_key``):
    the KEPT rows in that order, followed by the DROPPED rows in that same
    (restricted) order.
    """
    fps = conn.execute(
        "SELECT tech, version, evidence FROM fingerprints WHERE site = ? "
        "ORDER BY tech",
        (name,),
    ).fetchall()

    rows = conn.execute(
        "SELECT cve_id, matched_tech, matched_version, ecosystem, affected_pkg, "
        "range_min, range_max, severity, cvss_score, kev, confidence, status, "
        'reason, "references" FROM findings WHERE site = ?',
        (name,),
    ).fetchall()
    findings = [
        {
            "cve_id": r[0], "matched_tech": r[1], "matched_version": r[2],
            "ecosystem": r[3], "affected_pkg": r[4], "range_min": r[5],
            "range_max": r[6], "severity": r[7], "cvss_score": r[8],
            "kev": int(r[9] or 0), "confidence": r[10], "status": r[11],
            "reason": r[12], "references": r[13],
        }
        for r in rows
    ]
    ordered = sorted(findings, key=match.sort_key)
    kept = [f for f in ordered if f["status"] == "kept"]
    dropped = [f for f in ordered if f["status"] == "dropped"]

    # summary: join on ALL FIVE cves key columns (pinned; S2 upsert guarantees
    # at most one row — the 5-column UNIQUE key)
    def _summary(f: dict) -> str | None:
        row = conn.execute(
            "SELECT summary FROM cves WHERE id = ? AND ecosystem = ? "
            "AND affected_pkg = ? AND range_min = ? AND range_max = ?",
            (f["cve_id"], f["ecosystem"], f["affected_pkg"],
             f["range_min"], f["range_max"]),
        ).fetchone()
        return row[0] if row else None

    def _poc(f: dict) -> list[tuple]:
        return conn.execute(
            "SELECT probe_class, method, path, status, body_bytes, body_sha256 "
            "FROM poc_runs WHERE site = ? AND cve_id = ? ORDER BY rowid ASC",
            (name, f["cve_id"]),
        ).fetchall()

    def _verify(f: dict) -> tuple | None:
        return conn.execute(
            "SELECT procedure, status, verdict, body_bytes FROM verify_runs "
            "WHERE site = ? AND cve_id = ? ORDER BY rowid DESC LIMIT 1",
            (name, f["cve_id"]),
        ).fetchone()

    for f in kept + dropped:
        f["summary"] = _summary(f)
        f["poc"] = _poc(f)
        f["verification"] = _verify(f)

    agent = conn.execute(
        "SELECT verdict, confidence, next_probe, rationale, model "
        "FROM agent_runs WHERE site = ? ORDER BY rowid DESC LIMIT 1",
        (name,),
    ).fetchone()

    counts = {
        "kept": len(kept),
        "dropped": len(dropped),
        "verified": 0,
        "not_reproducible": 0,
        "inconclusive": 0,
    }
    # ALL verify attempts (not latest-per-finding), grouped by verdict
    for verdict, n in conn.execute(
        "SELECT verdict, COUNT(*) FROM verify_runs WHERE site = ? "
        "GROUP BY verdict",
        (name,),
    ).fetchall():
        if verdict in counts:
            counts[verdict] = n

    return {
        "fps": fps,
        "findings": kept + dropped,
        "agent": agent,
        "counts": counts,
    }


# --------------------------------------------------------------------- MD
def _finding_block(f: dict) -> list[str]:
    sev = match._sev_display(f["severity"])
    lines = [f"### {f['cve_id']} — {sev} ({f['status']})"]
    if f["summary"] is not None:
        lines.append(f"- summary: {f['summary']}")
    else:
        lines.append("- summary: (unavailable)")
    if f["ecosystem"] == "" and f["affected_pkg"] == "":
        # keyword finding (S4 rule 2) — the pinned keyword line
        lines.append(f"- affected: {f['matched_tech']} (keyword)")
    else:
        lines.append(
            f"- affected: {f['ecosystem']}/{f['affected_pkg']} "
            f"{match._range_display(f['range_min'], f['range_max'])} "
            f"(detected: {f['matched_tech']} {f['matched_version']})"
        )
    lines.append(
        f"- severity: {sev} (cvss {_cvss_display(f['cvss_score'])}, "
        f"kev {f['kev']})"
    )
    lines.append(f"- reason: {f['reason']}")
    if f["references"]:
        lines.append(f"- references: {f['references']}")
    else:
        lines.append("- references: none")
    if f["poc"]:
        lines.append(f"- poc: {len(f['poc'])} capture(s)")
        for probe_class, method, path, status, body_bytes, sha in f["poc"]:
            shown = "ERROR" if status is None else str(status)
            lines.append(
                f"  - {probe_class} {method} {path} {shown} "
                f"{body_bytes}B sha256={sha[:12]}"
            )
    else:
        lines.append("- poc: none")
    if f["verification"] is not None:
        lines.append(f"- verification: {f['verification'][2]}")
    else:
        lines.append("- verification: not run")
    verdict = f["verification"][2] if f["verification"] is not None else None
    lines.append(f"- what-to-do: {_what_to_do(f, verdict)}")
    return lines


def _render_md(site: dict, data: dict, generated: str, history_lines: list[str]) -> str:
    name, url, permission = site["name"], site["url"], site["permission"]
    lines: list[str] = [
        f"# CVE Hunter report — {name} ({url})",
        "",
        "## Summary",
        f"- permission: {permission}",
        f"- generated: {generated}",
    ]
    fps = data["fps"]
    if fps:
        parts = ", ".join(f"{tech}={version}" for tech, version, _e in fps)
        lines.append(f"- fingerprints: {len(fps)} ({parts})")
    else:
        lines.append("- fingerprints: 0")
    counts = data["counts"]
    lines.append(f"- findings: kept={counts['kept']} dropped={counts['dropped']}")
    lines.append(
        f"- verification: verified={counts['verified']} "
        f"not_reproducible={counts['not_reproducible']} "
        f"inconclusive={counts['inconclusive']}"
    )

    lines += ["", "## Agent"]
    if data["agent"] is not None:
        verdict, confidence, next_probe, rationale, model = data["agent"]
        lines += [
            f"- verdict: {verdict} (confidence {float(confidence):.2f})",
            f"- next_probe: {next_probe}",
            f"- rationale: {rationale}",
            f"- model: {model}",
        ]
    else:
        lines.append("- (no agent run)")

    lines += ["", "## Findings"]
    if not data["findings"]:
        lines.append("- (no findings)")
    else:
        for i, f in enumerate(data["findings"]):
            if i:
                lines.append("")
            lines.extend(_finding_block(f))

    # History (S9): the pinned slot content — the single S8 first-run line
    # or exactly the three new/fixed/unchanged lines (computed in run_report)
    lines += ["", "## History"]
    lines += history_lines
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------- JSON
def _render_json(site: dict, day: str, generated: str, data: dict, history: dict) -> str:
    agent = data["agent"]
    obj = {
        "site": site["name"],
        "url": site["url"],
        "permission": site["permission"],
        "day": day,
        "generated": generated,
        "agent": (
            None if agent is None
            else {
                "verdict": agent[0],
                "confidence": agent[1],
                "next_probe": agent[2],
                "rationale": agent[3],
                "model": agent[4],
            }
        ),
        "fingerprints": [
            {"tech": tech, "version": version or "", "marker": evidence or ""}
            for tech, version, evidence in data["fps"]
        ],
        "findings": [
            {
                "cve_id": f["cve_id"],
                "severity": f["severity"] or "",
                "cvss": _cvss_number(f["cvss_score"]),
                "kev": f["kev"],
                "status": f["status"],
                "reason": f["reason"] or "",
                "ecosystem": f["ecosystem"] or "",
                "affected_pkg": f["affected_pkg"] or "",
                "range_min": f["range_min"] or "",
                "range_max": f["range_max"] or "",
                "matched_tech": f["matched_tech"] or "",
                "matched_version": f["matched_version"] or "",
                "references": f["references"] or "",
                "poc": [
                    {
                        "probe_class": pc,
                        "method": method,
                        "path": path,
                        "status": status,
                        "body_bytes": body_bytes,
                        "body_sha256": sha,
                    }
                    for pc, method, path, status, body_bytes, sha in f["poc"]
                ],
                "verification": (
                    None if f["verification"] is None
                    else {
                        "procedure": f["verification"][0],
                        "status": f["verification"][1],
                        "verdict": f["verification"][2],
                        "body_bytes": f["verification"][3],
                    }
                ),
            }
            for f in data["findings"]
        ],
        "counts": data["counts"],
        "history": history,
    }
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


# ---------------------------------------------------------------------- run
def _history(kept_ids: list[str], prev: dict[str, str] | None) -> tuple[list[str], dict]:
    """The pinned S9 History slot: ``(md_lines, json_obj)``.

    ``prev`` None = no previous snapshot -> the S8 first-run pin (unchanged);
    otherwise exactly the three new/fixed/unchanged lines and the exactly-
    7-key JSON object; id lists sorted case-insensitively (pinned).
    """
    if prev is None:
        return ["- (first run — no history yet)"], {"first_run": True}
    new, fixed, unchanged = db.diff_kept(kept_ids, set(prev))

    def _lst(ids: list[str]) -> str:
        return ", ".join(ids) if ids else "(none)"

    lines = [
        f"- new: {len(new)} — {_lst(new)}",
        f"- fixed: {len(fixed)} — {_lst(fixed)}",
        f"- unchanged: {len(unchanged)} — {_lst(unchanged)}",
    ]
    obj = {
        "first_run": False,
        "new": len(new),
        "fixed": len(fixed),
        "unchanged": len(unchanged),
        "new_cves": new,
        "fixed_cves": fixed,
        "unchanged_cves": unchanged,
    }
    return lines, obj


def run_report(site: dict) -> int:
    """``cve-hunter report <url-or-name>`` core (S8 + S9, spec F10/F11/F12).

    Pinned exit codes: 0 report written (stdout exactly
    ``REPORT <site>: day=<YYYY-MM-DD> md=<slug>.md json=<slug>.json``);
    1 no fingerprints (``NO FINGERPRINTS for <site>``, no report file).
    Read-only w.r.t. all state tables; exactly ONE ``audit_log`` row
    (``action='report'``). The sole additional write (S9 amendment) is the
    ``run_snapshots`` batch insert AFTER the diff computation and the report
    write. Unknown site is the CLI's. No tracebacks (F15).
    """
    name = str(site.get("name") or "")
    conn = db.connect()
    try:
        data = _load(conn, name)
        if not data["fps"]:
            print(f"NO FINGERPRINTS for {name}", flush=True)
            db.log_action(
                "report", target=name, result="no_fingerprints",
                detail="fingerprints=0",
            )
            return 1

        # S9: history = the diff vs the site's latest EXISTING batch (before
        # this run's insert); comparison domain = the CURRENT kept findings.
        # report/diff never re-derive findings status (acceptance-flip rule).
        kept = [f for f in data["findings"] if f["status"] == "kept"]
        prev = db.latest_snapshot(conn, name)
        history_lines, history_obj = _history([f["cve_id"] for f in kept], prev)

        day = today()
        generated = utc_now_iso()  # ONE capture: MD and JSON bytes must match
        slug = slugify(name)
        out_dir = paths.home_dir() / "reports" / day
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{slug}.md").write_text(
            _render_md(site, data, generated, history_lines), encoding="utf-8")
        (out_dir / f"{slug}.json").write_text(
            _render_json(site, day, generated, data, history_obj), encoding="utf-8")
        print(f"REPORT {name}: day={day} md={slug}.md json={slug}.json", flush=True)
        # S9 snapshot moment (pinned): AFTER the diff + the report write —
        # one row per CURRENT kept finding, taken_at = this run's utc_now_iso.
        db.take_snapshot(conn, name,
                         [(f["cve_id"], f["severity"]) for f in kept], generated)
        db.log_action(
            "report", target=name, result="written", detail=f"day={day} slug={slug}",
        )
        return 0
    finally:
        conn.close()
