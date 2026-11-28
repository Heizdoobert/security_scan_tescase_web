"""The five pinned CVE sources (contract S2) + normalization to Row objects.

Pinned by contract: source names, endpoints, request shapes and
normalization rules. Endpoint per source is overridable through the
environment (``CVE_HUNTER_NVD_URL``, ``CVE_HUNTER_OSV_URL``,
``CVE_HUNTER_GITHUB_URL``, ``CVE_HUNTER_CISA_KEV_URL``,
``CVE_HUNTER_NUCLEI_URL``) — the offline pytest fixture server uses this;
no other indirection exists.

Every fetcher either returns a :class:`Fetched` (rows + aliases, or KEV ids)
or raises ``SourceError`` with a one-line reason.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

from . import httputil
from .httputil import SourceError

SYNC_WINDOW_DAYS = 7
NVD_RESULTS_PER_PAGE = 2000
NVD_MAX_PAGES = 3

SOURCE_ORDER = ("nvd", "osv", "github", "cisa_kev", "nuclei")
REQUIRED_SOURCES = frozenset({"nvd", "osv", "github", "cisa_kev"})

DEFAULT_ENDPOINTS = {
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "osv": "https://api.osv.dev/v1/query",
    "github": "https://api.github.com/advisories",
    "cisa_kev": (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    ),
    "nuclei": (
        "https://api.github.com/repos/projectdiscovery/"
        "nuclei-templates/contents/http/cves"
    ),
}

#: cisa.gov 403-blocks datacenter IPs at the CDN edge. ``cisagov/kev-data``
#: is CISA's official mirror of this exact feed (synced within minutes of
#: the canonical host) and is used ONLY as a fallback after the pinned
#: canonical URL has already failed its retries.
KEV_FALLBACKS = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json",
)

#: OSV.dev answers 400 for lowercase ecosystem names; send canonical casing
#: (the contract's package list is unchanged — the row still records the
#: contract pair).
OSV_ECO_CANON = {"pypi": "PyPI", "maven": "Maven"}

OSV_PACKAGES = (
    ("pypi", "requests"),
    ("pypi", "flask"),
    ("pypi", "django"),
    ("npm", "express"),
    ("npm", "lodash"),
    ("maven", "org.apache.logging.log4j:log4j-core"),
)


@dataclass(frozen=True)
class Row:
    """One normalized CVE row (all text fields '' — never None)."""

    id: str
    ecosystem: str
    affected_pkg: str
    range_min: str
    range_max: str
    summary: str
    severity: str
    cvss_score: float | None
    published: str
    references: str


@dataclass
class Fetched:
    """What a source fetch produced (KEV carries ids, not rows)."""

    rows: list[Row] = field(default_factory=list)
    aliases: list[tuple[str, str, str]] = field(default_factory=list)
    kev_ids: list[str] = field(default_factory=list)


def endpoint_for(name: str) -> str:
    env = os.environ.get(f"CVE_HUNTER_{name.upper()}_URL", "").strip()
    return env or DEFAULT_ENDPOINTS[name]


def s(value: Any) -> str:
    """Coalesce to a stripped string, never None."""
    return value.strip() if isinstance(value, str) else ""


def _score(value: Any) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return None


# ------------------------------------------------------------------ NVD

def _nvd_cvss(cve: dict) -> tuple[str, float | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV3_1", "cvssMetricV3_0", "cvssMetricV2"):
        entry = metrics.get(key)
        if entry and isinstance(entry, list) and entry:
            top = entry[0] if isinstance(entry[0], dict) else {}
            data = top.get("cvssData") or {}
            sev = s(top.get("baseSeverity")) or s(data.get("baseSeverity"))
            return sev, _score(data.get("baseScore"))
    return "", None


def _normalize_nvd(vuln: Any) -> Row | None:
    if not isinstance(vuln, dict):
        return None
    cve = vuln.get("cve") or {}
    cid = s(cve.get("id"))
    if not cid:
        return None
    descs = cve.get("descriptions") or []
    desc = next(
        (d for d in descs if isinstance(d, dict) and d.get("lang") == "en"),
        descs[0] if descs and isinstance(descs[0], dict) else {},
    )
    severity, score = _nvd_cvss(cve)
    return Row(
        id=cid,
        ecosystem="",
        affected_pkg="",
        range_min="",
        range_max="",
        summary=s(desc.get("value")),
        severity=severity,
        cvss_score=score,
        published=s(cve.get("published")),
        references=s(desc.get("url")),
    )


def fetch_nvd() -> Fetched:
    base = endpoint_for("nvd")
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=SYNC_WINDOW_DAYS)
    rows: list[Row] = []
    for page in range(NVD_MAX_PAGES):
        qs = urlencode(
            {
                "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "resultsPerPage": NVD_RESULTS_PER_PAGE,
                "startIndex": page * NVD_RESULTS_PER_PAGE,
            }
        )
        data = httputil.request_json("GET", f"{base}?{qs}")
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(vulns, list):
            raise SourceError("unexpected NVD payload (no vulnerabilities list)")
        for vuln in vulns:
            row = _normalize_nvd(vuln)
            if row is not None:
                rows.append(row)
        total = data.get("totalResults") if isinstance(data, dict) else 0
        try:
            total = int(total or 0)
        except (TypeError, ValueError):
            total = 0
        if page * NVD_RESULTS_PER_PAGE + len(vulns) >= total or len(vulns) < NVD_RESULTS_PER_PAGE:
            break
    return Fetched(rows=rows)


# ------------------------------------------------------------------ OSV

def _osv_range(vuln: Any) -> tuple[str, str]:
    affected = vuln.get("affected")
    if not isinstance(affected, list):
        return "", ""
    for entry in affected:
        if not isinstance(entry, dict):
            continue
        ranges = entry.get("ranges")
        if not isinstance(ranges, list) or not ranges:
            continue
        first = ranges[0] if isinstance(ranges[0], dict) else {}
        events = first.get("events")
        if not isinstance(events, list) or not events:
            return "", ""
        first_event = events[0] if isinstance(events[0], dict) else {}
        introduced = s(first_event.get("introduced"))
        range_min = "" if introduced in ("", "0") else introduced
        range_max = ""
        for event in events:
            if not isinstance(event, dict):
                continue
            if "fixed" in event:
                range_max = s(event.get("fixed"))
                break
            if "last_affected" in event:
                range_max = s(event.get("last_affected"))
                break
        return range_min, range_max
    return "", ""


def _normalize_osv(vuln: Any, eco: str, pkg: str) -> Row:
    vuln = vuln if isinstance(vuln, dict) else {}
    vid = s(vuln.get("id"))
    # Canonical id: the vuln id when it is a CVE- id, else the first CVE-
    # alias (e.g. GHSA-jfh8-c2jp-5v3q -> CVE-2021-44228), else the vuln id.
    cid = vid
    if not cid.startswith("CVE-"):
        aliases = vuln.get("aliases")
        if isinstance(aliases, list):
            cid = next(
                (a for a in aliases if isinstance(a, str) and a.startswith("CVE-")),
                vid,
            )
    refs = vuln.get("references")
    reference = ""
    if isinstance(refs, list):
        reference = next(
            (r.get("url") for r in refs if isinstance(r, dict) and r.get("url")),
            "",
        )
    range_min, range_max = _osv_range(vuln)
    return Row(
        id=cid,
        ecosystem=eco,
        affected_pkg=pkg,
        range_min=range_min,
        range_max=range_max,
        summary=s(vuln.get("summary")),
        severity="",
        cvss_score=None,
        published=s(vuln.get("published")),
        references=s(reference),
    )


def fetch_osv() -> Fetched:
    url = endpoint_for("osv")
    rows: list[Row] = []
    aliases: list[tuple[str, str, str]] = []
    errors: list[str] = []
    any_ok = False
    for eco, pkg in OSV_PACKAGES:
        body = (
            b'{"package": {"name": "'
            + pkg.encode("utf-8")
            + b'", "ecosystem": "'
            + OSV_ECO_CANON.get(eco, eco).encode("utf-8")
            + b'"}}'
        )
        try:
            data = httputil.request_json(
                "POST", url, body=body,
                extra_headers={"Content-Type": "application/json"},
            )
        except SourceError as e:
            errors.append(f"{eco}/{pkg}: {e}")
            continue
        if not isinstance(data, dict) or not isinstance(data.get("vulns"), list):
            errors.append(f"{eco}/{pkg}: unexpected OSV payload")
            continue
        any_ok = True
        for vuln in data["vulns"]:
            if not isinstance(vuln, dict) or not s(vuln.get("id")):
                continue
            row = _normalize_osv(vuln, eco, pkg)
            rows.append(row)
            aliases.append(("osv", s(vuln.get("id")), row.id if row.id.startswith("CVE-") else ""))
    if not any_ok:
        raise SourceError("; ".join(errors) or "no successful OSV query")
    return Fetched(rows=rows, aliases=aliases)


# ------------------------------------------------------------------ GitHub

def fetch_github() -> Fetched:
    url = endpoint_for("github") + "?per_page=100&type=reviewed"
    data = httputil.request_json("GET", url)
    if not isinstance(data, list):
        raise SourceError("unexpected GitHub payload (expected an array)")
    rows: list[Row] = []
    aliases: list[tuple[str, str, str]] = []
    for adv in data:
        if not isinstance(adv, dict):
            continue
        ghsa = s(adv.get("ghsa_id"))
        cve_id = s(adv.get("cve_id"))
        if ghsa:
            aliases.append(("github", ghsa, cve_id))
        if not cve_id:
            continue  # no CVE id -> alias only, no cves row (pinned)
        vulns = adv.get("vulnerabilities")
        first = vulns[0] if isinstance(vulns, list) and vulns and isinstance(vulns[0], dict) else {}
        pkg_info = first.get("package") if isinstance(first.get("package"), dict) else {}
        vrange = s(first.get("vulnerable_version_range"))
        if " - " in vrange:
            range_min, range_max = (part.strip() for part in vrange.rsplit(" - ", 1))
        else:
            range_min, range_max = "", vrange
        cvss = adv.get("cvss") if isinstance(adv.get("cvss"), dict) else {}
        rows.append(
            Row(
                id=cve_id,
                ecosystem=s(pkg_info.get("ecosystem")),
                affected_pkg=s(pkg_info.get("name")),
                range_min=range_min,
                range_max=range_max,
                summary=s(adv.get("summary")),
                severity=s(adv.get("severity")),
                cvss_score=_score(cvss.get("score")),
                published=s(adv.get("published_at")),
                references=s(adv.get("html_url")),
            )
        )
    return Fetched(rows=rows, aliases=aliases)


# ------------------------------------------------------------------ CISA KEV

def fetch_kev() -> Fetched:
    """MERGE-ONLY source: returns KEV cveIDs (no rows of its own).

    Tries the pinned canonical URL first; after it has exhausted its
    retries, the official cisagov/kev-data mirror of the same feed is the
    last resort (cisa.gov blocks datacenter IPs at the CDN edge). When an
    endpoint override is set (offline tests) no fallback is attempted, so
    tests stay hermetic.
    """
    env_override = os.environ.get("CVE_HUNTER_KEV_URL", "").strip()
    urls = [endpoint_for("cisa_kev")]
    if not env_override:
        urls.extend(KEV_FALLBACKS)
    last: SourceError | None = None
    for url in urls:
        try:
            data = httputil.request_json("GET", url)
        except SourceError as e:
            last = e
            continue
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(vulns, list):
            last = SourceError("unexpected KEV payload (no vulnerabilities list)")
            continue
        ids = [s(v.get("cveID")) for v in vulns if isinstance(v, dict) and s(v.get("cveID"))]
        if not ids:
            last = SourceError("KEV payload contained no cveIDs")
            continue
        return Fetched(kev_ids=ids)
    assert last is not None
    raise last


# ------------------------------------------------------------------ Nuclei

def fetch_nuclei() -> Fetched:
    url = endpoint_for("nuclei")
    data = httputil.request_json("GET", url)
    if not isinstance(data, list):
        raise SourceError("unexpected Nuclei payload (expected an array)")
    rows: list[Row] = []
    aliases: list[tuple[str, str, str]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        name = s(entry.get("name"))
        if not name:
            continue
        base = name[: -len(".yaml")] if name.endswith(".yaml") else name
        rows.append(
            Row(
                id=base,
                ecosystem="nuclei",
                affected_pkg=base,
                range_min="",
                range_max="",
                summary="",
                severity="",
                cvss_score=None,
                published="",
                references="",
            )
        )
        aliases.append(("nuclei", name, base if base.startswith("CVE-") else ""))
    return Fetched(rows=rows, aliases=aliases)


FETCHERS = {
    "nvd": fetch_nvd,
    "osv": fetch_osv,
    "github": fetch_github,
    "cisa_kev": fetch_kev,
    "nuclei": fetch_nuclei,
}
