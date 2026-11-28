"""``cve-hunter match`` — CVE matching + triage (S4, spec F5/F6).

Pinned by contracts/s4.md:
- ``version_in_range``: dot-separated versions; segment-wise comparison —
  numeric where both segments are numeric, else string; an empty padding
  segment compares as 0 against a numeric segment, so ``1.2 == 1.2.0``;
  empty bound = no bound; bounds inclusive; a bound that is not a plain
  dot-separated version string (``*``, ``<4.18``, ``>= 2``) is treated as
  empty (no bound) — deterministic, no exceptions; an unparseable version
  argument is ``False``, never an exception;
- fingerprint tech -> (ecosystem, package) pinned mapping; an unknown tech
  never matches by version (the keyword rule may still apply to it);
- rule 1 (version): mapped tech with a non-empty version + a cves row in
  range (ecosystem/package compared case-insensitively) -> ``version``;
- rule 2 (keyword): package-less rows only (``ecosystem=''``), candidate iff
  ``kev=1`` AND the fingerprint tech name (lowercase) appears in the row's
  summary (case-insensitive substring) -> ``keyword``;
- suppression: exactly ONE findings row per ``(site, cve_id, matched_tech)``;
  a CVE matched by both rules keeps the ``version`` finding and the keyword
  candidate for the same (cve_id, tech) produces NO row;
- triage: ``cvss_score`` NULL -> 0 (ranking AND display); severity
  case-insensitive CRITICAL>HIGH>MEDIUM>LOW, ''/unknown -> none; total order
  (desc): sev rank, kev, confidence (version>keyword), cvss score, then
  (cve_id, matched_tech, matched_version) asc;
- triage floor: DROPPED iff sev rank < MEDIUM AND kev=0; anything else KEPT;
- pinned one-line reason templates for kept (version/keyword) and dropped;
- ``match`` exit codes: 0 run completed (0 candidates is a success),
  1 site missing / no fingerprints (line ``NO FINGERPRINTS for <site>``).

No network: matching reads the local SQLite cache. No LLM calls.
"""
from __future__ import annotations

import re

from . import db
from .sites import utc_now_iso

# ------------------------------------------------------------- version compare
#: A plain dot-separated version: non-empty alphanumeric segments
#: (``[0-9A-Za-z]+`` each) joined with ``.``. Anything else — ``*``, ``<4.18``,
#: ``>= 2``, surrounding whitespace, empty segments, empty string — is NOT a
#: plain version string and, in bound position, counts as "no bound".
_VER_RE = re.compile(r"^[0-9A-Za-z]+(\.[0-9A-Za-z]+)*$")


def _is_plain_version(value) -> bool:
    return isinstance(value, str) and _VER_RE.match(value) is not None


def _seg_cmp(a: str, b: str) -> int:
    """Compare one dot-segment (pinned semantics).

    Numeric where both are numeric; an empty padding segment counts as 0
    against a numeric segment (so ``1.2 == 1.2.0`` both ways); otherwise
    plain string order.
    """
    if a == b:
        return 0
    a_num = bool(a) and a.isdigit()
    b_num = bool(b) and b.isdigit()
    if a_num or b_num:
        if (a_num or a == "") and (b_num or b == ""):
            ai, bi = int(a or 0), int(b or 0)
            return (ai > bi) - (ai < bi)
    return (a > b) - (a < b)


def _version_cmp(va: str, vb: str) -> int:
    """Segment-wise version comparison; the shorter side is padded with ''."""
    sa, sb = va.split("."), vb.split(".")
    for i in range(max(len(sa), len(sb))):
        a = sa[i] if i < len(sa) else ""
        b = sb[i] if i < len(sb) else ""
        c = _seg_cmp(a, b)
        if c != 0:
            return c
    return 0


def version_in_range(version: str, range_min: str, range_max: str) -> bool:
    """Pinned S4 range check (module docstring). Never raises.

    ``range_min``/``range_max`` that are empty OR not a plain dot-separated
    version string (e.g. ``*``, ``<4.18``, ``>= 2``) count as no bound;
    bounds are inclusive; a garbage ``version`` is ``False``.
    """
    if not _is_plain_version(version):
        return False
    lo = range_min if _is_plain_version(range_min) else ""
    hi = range_max if _is_plain_version(range_max) else ""
    if lo and _version_cmp(version, lo) < 0:
        return False
    if hi and _version_cmp(version, hi) > 0:
        return False
    return True


# ------------------------------------------------------------ fingerprint map
#: fingerprint tech -> (ecosystem, affected package). Pinned S4 table; a tech
#: missing here never matches by version (unknown tech = no package match).
TECH_TO_PACKAGE = {
    "express": ("npm", "express"),
    "react": ("npm", "react"),
    "vue": ("npm", "vue"),
    "angular": ("npm", "@angular/core"),
    "django": ("pypi", "django"),
    "flask": ("pypi", "flask"),
    "requests": ("pypi", "requests"),
    "lodash": ("npm", "lodash"),
}

# ------------------------------------------------------------------- triage
_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_CONF_RANK = {"version": 1, "keyword": 0}
_FLOOR = _SEV_RANK["MEDIUM"]


def sev_rank(severity) -> int:
    """Severity -> rank (case-insensitive); ''/unknown -> 0 (none)."""
    return _SEV_RANK.get(str(severity or "").strip().upper(), 0)


def _sev_display(severity) -> str:
    s = str(severity or "").strip().upper()
    return s or "none"


def _range_display(range_min: str, range_max: str) -> str:
    """``<range>`` rendered as ``<min>..<max>`` with ``*`` for an empty side."""
    return f"{range_min or '*'}..{range_max or '*'}"


def triage(f: dict) -> tuple[str, str]:
    """Apply the pinned floor + pinned reason templates; return (status, reason)."""
    rank = sev_rank(f["severity"])
    kev = int(f.get("kev") or 0)
    if rank < _FLOOR and kev == 0:
        return "dropped", "dropped: below triage floor (sev < MEDIUM, kev=0)"
    if f["confidence"] == "keyword":
        return (
            "kept",
            f"kept: keyword match for {f['matched_tech']} (KEV summary hit); "
            f"sev={_sev_display(f['severity'])}, kev=1",
        )
    return (
        "kept",
        f"kept: version match for {f['matched_tech']} {f['matched_version']} "
        f"in {_range_display(f['range_min'], f['range_max'])}; "
        f"sev={_sev_display(f['severity'])}, kev={kev}",
    )


def sort_key(f: dict) -> tuple:
    """Pinned S4 total order: sev rank, kev, confidence, cvss (all desc),
    then (cve_id, matched_tech, matched_version) ascending."""
    return (
        -sev_rank(f["severity"]),
        -int(f.get("kev") or 0),
        -_CONF_RANK.get(f["confidence"], 0),
        -float(f.get("cvss_score") or 0),
        str(f["cve_id"]),
        str(f["matched_tech"]),
        str(f["matched_version"]),
    )

# ------------------------------------------------------------------ matching
#: cves row column order used by build_candidates (id first, kev before refs).
_CVES_SELECT = (
    "SELECT id, ecosystem, affected_pkg, range_min, range_max, summary, "
    "severity, cvss_score, kev, \"references\" FROM cves ORDER BY id"
)


def _row_to_finding(row: tuple, tech: str, version: str, confidence: str) -> dict:
    (cve_id, ecosystem, affected_pkg, range_min, range_max, _summary,
     severity, cvss_score, kev, references) = row
    return {
        "cve_id": cve_id,
        "matched_tech": tech,
        "matched_version": version,
        "ecosystem": ecosystem,
        "affected_pkg": affected_pkg,
        "range_min": range_min,
        "range_max": range_max,
        "severity": severity,
        "cvss_score": cvss_score,
        "kev": int(kev or 0),
        "confidence": confidence,
        "references": references,
    }


def build_candidates(cves_rows: list[tuple], fingerprints: list[dict]) -> dict:
    """Apply the two pinned rules (in order) with pinned suppression.

    ``cves_rows``: cves table rows in ``_CVES_SELECT`` order (deterministic);
    ``fingerprints``: list of ``{"tech", "version"}`` dicts.
    Returns ``{(cve_id, tech): finding}`` — at most one finding per
    (cve_id, tech); the version rule wins over the keyword rule.
    """
    candidates: dict[tuple[str, str], dict] = {}

    # Rule 1: version match — mapped tech + non-empty version + in-range row.
    for fp in fingerprints:
        tech = str(fp.get("tech") or "").lower()
        version = str(fp.get("version") or "").strip()
        mapping = TECH_TO_PACKAGE.get(tech)
        if mapping is None or not version:
            continue
        eco, pkg = mapping
        for row in cves_rows:
            if row[1].lower() != eco or row[2].lower() != pkg:
                continue
            if not version_in_range(version, row[3], row[4]):
                continue
            key = (row[0], tech)
            if key not in candidates:
                candidates[key] = _row_to_finding(row, tech, version, "version")

    # Rule 2: keyword match — package-less (ecosystem='') KEV rows whose
    # summary contains the tech name; a (cve_id, tech) already matched by
    # rule 1 produces NO keyword row (pinned suppression).
    for fp in fingerprints:
        tech = str(fp.get("tech") or "").lower()
        version = str(fp.get("version") or "").strip()
        if not tech:
            continue
        for row in cves_rows:
            if row[1] != "" or not row[8]:
                continue
            if tech not in str(row[5]).lower():
                continue
            key = (row[0], tech)
            if key not in candidates:
                candidates[key] = _row_to_finding(row, tech, version, "keyword")

    return candidates

# ----------------------------------------------------------------------- run
def run_match(site: dict) -> int:
    """``cve-hunter match <url-or-name>`` (S4): matching + triage + upsert.

    Exit 0 when the run completed (0 candidates is a success); exit 1 with
    the pinned line ``NO FINGERPRINTS for <site>`` when the site has no
    fingerprints. Unknown sites are rejected by the CLI caller (exit 1).
    """
    name = site["name"]
    conn = db.connect()
    try:
        fps = [
            {"tech": tech, "version": version or ""}
            for tech, version in conn.execute(
                "SELECT tech, version FROM fingerprints WHERE site = ? "
                "ORDER BY tech",
                (name,),
            ).fetchall()
        ]
        if not fps:
            print(f"NO FINGERPRINTS for {name}", flush=True)
            db.log_action(
                "match", target=name, result="no_fingerprints", detail="candidates=0"
            )
            return 1

        cves_rows = conn.execute(_CVES_SELECT).fetchall()
        findings = []
        for f in build_candidates(cves_rows, fps).values():
            status, reason = triage(f)
            findings.append({**f, "status": status, "reason": reason})
        findings.sort(key=sort_key)
        kept = [f for f in findings if f["status"] == "kept"]
        dropped = [f for f in findings if f["status"] == "dropped"]

        detected_at = utc_now_iso()
        with conn:
            for f in findings:
                db.upsert_finding(conn, name, f, detected_at)

        # kept findings first (rank order), then dropped (same rank order)
        for f in kept + dropped:
            print(
                f"FINDING {f['status']} {f['cve_id']} {_sev_display(f['severity'])} "
                f"kev={f['kev']} {f['confidence']} — {f['reason']}",
                flush=True,
            )
        print(
            f"MATCH {name}: candidates={len(findings)} "
            f"kept={len(kept)} dropped={len(dropped)}",
            flush=True,
        )
        db.log_action(
            "match",
            target=name,
            result="OK",
            detail=f"candidates={len(findings)} kept={len(kept)} dropped={len(dropped)}",
        )
        return 0
    finally:
        conn.close()
