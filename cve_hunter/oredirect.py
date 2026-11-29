"""Open-Redirect detection (A16, contracts/s16.md Scope 3).

CWE-601, OWASP A05. Header-only proof — the scanner NEVER follows redirects
and NEVER fetches ``evil.example``:

- **probe values** — the 2 PINNED external-origin values
  ``http://evil.example/`` and ``https://evil.example/x`` (sent as-is);
- **verdict per (endpoint, param)** — a finding iff the FIRST-HOP response
  is 3xx AND its ``Location`` header starts with ``http://evil.example`` or
  ``https://evil.example``. No redirect is followed (≤3 hops of header
  analysis = analysis of the single first-hop header only, zero extra
  requests); a relative Location never matches (precision pin);
- **candidates** — own bounded scan filtered to the PINNED param list
  ``url|redirect|next|return|dest|to|r`` (exact case-insensitive name match
  — ``r`` and ``to`` are intentional exact names, not substrings); capped at
  8 pairs; ≤2 probes per pair;
- **evidence** — the request + the EXACT ``Location`` header rendered
  verbatim (``Location: <value>``);
- **severity** — MEDIUM 6.1.

check_id reuses ``injection._ep`` + ``injection._slug``:
``oredir-<ep>-<param>`` (e.g. ``oredir-redirect.php-url``). Stateless;
self-gated to permission ``full`` — ZERO requests under ``safe``.
"""
from __future__ import annotations

from . import gate
from . import paramscan
from .bounty import _sev_band, derived_score
from .injection import _decode, _ep, _request, _slug

#: PINNED param list (Scope 3) — exact case-insensitive name match.
PARAMS = ("url", "redirect", "next", "return", "dest", "to", "r")
#: PINNED probe values (Scope 3, order pinned; never fetched by the scanner).
PROBE_VALUES = ("http://evil.example/", "https://evil.example/x")
#: pinned external-origin prefixes the Location must start with to verdict.
EXTERNAL_PREFIXES = ("http://evil.example", "https://evil.example")

CWE_OREDIR = "CWE-601"
OWASP_OREDIR = "A05:2021 Security Misconfiguration"


def location_of(resp: dict) -> str:
    """The response's first ``Location`` header value ("" if absent)."""
    return next((v for k, v in resp.get("headers", [])
                 if k.lower() == "location"), "") or ""


def evaluate(resp: dict) -> str | None:
    """The pinned verdict (pure; testable offline).

    Returns the EXACT ``Location`` header value when the first-hop response
    is 3xx and Location starts with a pinned external origin; ``None``
    otherwise (non-3xx, missing header, relative Location, any other
    origin — the precision pins).
    """
    if resp.get("kind") != "http":
        return None
    status = resp.get("status")
    if not isinstance(status, int) or not (300 <= status < 400):
        return None
    loc = location_of(resp)
    if loc.startswith(EXTERNAL_PREFIXES):
        return loc
    return None


def _probe(candidate: dict, value: str) -> tuple[dict, dict]:
    """One GET probe with the pinned probe value sent as-is."""
    url = candidate["url"]
    sep = "&" if "?" in url else "?"
    full = f"{url}{sep}{candidate['param']}={value}"
    return _request("GET", full)


def _finding(candidate: dict, meta: dict, resp: dict, value: str,
             location: str) -> dict:
    status = resp.get("status")
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    # A18 D1: 6.1 = the official score of the vector (unchanged).
    score = derived_score(vector)
    detection = (
        "first-hop 3xx response whose Location header is the pinned "
        "external origin verbatim — the redirect target is unvalidated "
        "(CWE-601); the header was analysed only, never followed"
    )
    evidence = "\n".join([
        f"param={candidate['param']}; probe={value}",
        f"REQUEST: {meta.get('method', 'GET')} {meta.get('url', '')}",
        "---",
        (f"RESPONSE: HTTP/1.1 {status} ({len(resp.get('body') or b'')} bytes)"
         if status is not None
         else "RESPONSE: (no response captured)"),  # A18 D3 (H1)
        f"Location: {location}",
        f"DETECTION: {detection}",
    ])
    return {
        "category": "oredir",
        "check_id": f"oredir-{_ep(candidate)}-{_slug(candidate['param'])}",
        "title": f"Open redirect on parameter '{candidate['param']}'",
        "severity": _sev_band(score).title(),
        "cvss_score": score,
        "cvss_vector": vector,
        "cwe": CWE_OREDIR,
        "owasp": OWASP_OREDIR,
        "description": (
            f"The parameter '{candidate['param']}' set the first-hop "
            f"Location header to the attacker-supplied external origin "
            f"verbatim (HTTP {status}; Location: {location}). The scanner "
            "analysed the header only: it never followed the redirect and "
            "never contacted the external origin."
        ),
        "impact": (
            "Victims are sent to an attacker-controlled origin while "
            "believing they stay on the trusted site: credential phishing "
            "on look-alike domains, OAuth authorization-code theft, and "
            "token smuggling at the redirect boundary."
        ),
        "evidence": evidence,
        "remediation": (
            "Redirect only to same-origin paths from a server-side "
            "allow-list; reject absolute URLs and protocol-relative/encoded "
            "variants:\n"
            "\n"
            "```python\n"
            "# before (vulnerable): the redirect target is the raw user value\n"
            "resp.headers[\"Location\"] = request.GET[\"url\"]\n"
            "\n"
            "# after (safe): same-origin paths only, nothing else\n"
            "def safe_redirect(target: str) -> str:\n"
            "    if target.startswith((\"http://\", \"https://\", \"//\")):\n"
            "        raise PermissionError(\"external redirect not allowed\")\n"
            "    if not target.startswith(\"/\") or target.startswith(\"//\"):\n"
            "        raise PermissionError(\"redirect not allowed\")\n"
            "    return target\n"
            "```\n"
            "\n"
            "Additionally: validate the parameter against a short "
            "allow-list of destination keys whenever possible (redirect "
            "token tables), and log redirects to non-allow-listed targets."
        ),
        "references": (
            "https://owasp.org/www-community/attacks/Open_Redirection; "
            "https://cwe.mitre.org/data/definitions/601.html"
        ),
        "status": "found",
    }


def run_oredirect(site: dict) -> tuple[int, list[dict], str, int]:
    """Run the Open-Redirect family (permission ``full`` only, stateless).

    Returns ``(requests, findings, note, candidates)``. ≤2 probes per
    (endpoint, param); the scanner never follows a redirect and never
    fetches the external origin. ZERO requests under ``safe``.
    """
    decision = gate.Gate.check(site, "exploit_verify")
    if isinstance(decision, gate.Deny):
        return 0, [], f"gate deny: {decision.reason}", 0

    candidates = paramscan.discover(site, PARAMS)
    if not candidates:
        return 0, [], "candidates=0", 0

    findings: list[dict] = []
    requests = 0
    for cand in candidates:
        for value in PROBE_VALUES:  # pinned: 2 probes max per pair
            try:
                resp, meta = _probe(cand, value)
            except Exception:
                requests += 1
                continue
            requests += 1
            if resp.get("kind") != "http":
                continue
            location = evaluate(resp)
            if location is not None:
                findings.append(_finding(cand, meta, resp, value, location))
                break  # one finding per (endpoint, param)

    if findings:
        note = f"{len(findings)} oredirect finding(s) in {requests} probes"
    else:
        note = f"no open-redirect verdicts in {requests} probes"
    return requests, findings, note, len(candidates)


__all__ = [
    "run_oredirect", "evaluate", "location_of", "PARAMS", "PROBE_VALUES",
    "EXTERNAL_PREFIXES", "CWE_OREDIR", "OWASP_OREDIR",
]
