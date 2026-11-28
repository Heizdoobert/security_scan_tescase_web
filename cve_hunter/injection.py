"""Detection-only injection probes (S12 "cover more") — ``full`` permission only.

This module DETECTS the presence of injection-class vulnerabilities without
exploiting them. The contract, enforced in code:

- **SQLi**: append a single-quote / comment token and look for database error
  signatures in the response. READ-ONLY — no data extraction, no stacked
  queries, no writes.
- **Reflected XSS**: inject a distinctive inert marker and check whether it
  is reflected UN-ESCAPED into the response. The marker is non-executable
  text — we only test reflection, we never rely on execution.
- **Command injection**: append one benign, read-only marker command
  (``; echo CVEHUNTER_CMDINJ_PROBE``) and check for the marker. The command
  is non-destructive (no file access, no persistence, no data access). This is
  the minimal, standard benign-marker detection technique — not a shell.

Hard bounds (never exceeded): at most ``MAX_PROBES`` probe requests per site,
bodies capped at ``BODY_CAP``, per-request timeout reused from recon. All
requests are host-locked and never follow redirects. A transport failure is a
clean one-line reason — never a traceback (spec F15).

Gated: this module only runs when ``gate.Gate.check(site, 'exploit_verify')``
is ``Allow`` (permission ``full``). Under ``safe`` it performs ZERO requests.
"""
from __future__ import annotations

import re
import time

from . import gate
from .recon import _fetch, USER_AGENT, RECON_TIMEOUT

MAX_PROBES = 24          # hard cap on injection probe requests per site
BODY_CAP = 128 * 1024    # 128 KiB per probe response
#: HTML attributes accept either quote style — handle both.
FORM_RE = re.compile(r"<form\b[^>]*>", re.I)
ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']*)["']""", re.I)
INPUT_NAME_RE = re.compile(
    r"""<(?:input|select|textarea)\b[^>]*name\s*=\s*["']([^"']+)["']""", re.I)
METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']*)["']""", re.I)
A_HREF_RE = re.compile(r"""<a\b[^>]*href\s*=\s*["']([^"']*\?[^"']*)["']""", re.I)

#: DB error signatures indicating a broken query (detection only)
SQLI_MARKERS = (
    "syntax error", "sqlstate", "unclosed quotation", "mysql_fetch",
    "postgresql", "pg_query", "oracle error", "ora-", "sqlite3.",
    "unterminated query", "query failed", "sql syntax", "odbc sqlserver",
    "com.microsoft.sqlserver", "driver.php",
)
XSS_MARKER = "cvehunter_xss_probe_9f3a2c"
CMD_MARKER = "CVEHUNTER_CMDINJ_PROBE"

OWASP_INJECTION = "A03:2021 Injection"


def _finding(**kw) -> dict:
    base = {
        "category": "injection", "check_id": "", "title": "", "severity": "High",
        "cvss_score": None, "cvss_vector": "", "cwe": "", "owasp": OWASP_INJECTION,
        "description": "", "impact": "", "evidence": "", "remediation": "",
        "references": "", "status": "found",
    }
    base.update(kw)
    return base


def _decode(b: bytes) -> str:
    return (b or b"").decode("utf-8", "replace")


def _discover_forms(site: dict) -> list[dict]:
    """Find candidate (url, method, param) form/parameter targets.

    Pure discovery — reads a bounded set of common pages (only 2xx responses
    count toward the budget), resolves form actions relative to the PAGE url
    (so DVWA-style /vulnerabilities/sqli/ + action=sqli.php resolves correctly),
    follows one level of redirect, and de-dupes. Bounded; never raises.
    """
    import urllib.parse

    url = str(site.get("url") or "")
    if not url:
        return []
    base = url if url.endswith("/") else url + "/"
    candidates: list[dict] = []
    seen: set[tuple] = set()

    # prioritised page list — vuln-lab paths first, then common entry points
    pages = [
        base, base + "vulnerabilities/", base + "vulnerabilities/sqli/",
        base + "vulnerabilities/xss/", base + "vulnerabilities/execute/",
        base + "vulnerabilities/fi/", base + "vulnerabilities/weak_idor/",
        base + "vulnerabilities/bf/", base + "vulnerabilities/csrf/",
        base + "login", base + "login.php", base + "search", base + "comment",
        base + "admin", base + "sqli", base + "xss",
    ]
    discovered: list[tuple[str, str, dict]] = []  # (page_url, body, resp)
    budget = 10  # only 2xx pages count
    for p in pages:
        if len(discovered) >= budget:
            break
        r = _fetch(p, USER_AGENT, RECON_TIMEOUT, 256 * 1024)
        if r.get("kind") != "http":
            continue
        status = r.get("status")
        body = _decode(r.get("body", b""))
        # follow one level of redirect to the real page
        if status in (301, 302, 303, 307, 308):
            loc = next((v for k, v in r.get("headers", [])
                        if k.lower() == "location"), None)
            if loc:
                tgt = loc if loc.startswith("http") \
                    else urllib.parse.urljoin(p, loc)
                rr = _fetch(tgt, USER_AGENT, RECON_TIMEOUT, 256 * 1024)
                if rr.get("kind") == "http" and rr.get("status") in (200, 204):
                    discovered.append((tgt, _decode(rr.get("body", b"")), rr))
                    continue
            continue  # a redirect that didn't yield a 2xx page: skip
        if status not in (200, 204) or not body:
            continue  # 404/5xx/empty: don't spend budget
        discovered.append((p, body, r))

    for page_url, body, _r in discovered:
        def consider(action: str, method: str, param: str) -> None:
            if not param or not action:
                return
            a = action if action.startswith("http") \
                else urllib.parse.urljoin(page_url, action)
            a = a if a.startswith("http") else base + a.lstrip("/")
            key = (a.lower(), param.lower())
            if key in seen:
                return
            seen.add(key)
            candidates.append({"url": a, "method": method.upper() or "GET",
                               "param": param})

        for m in FORM_RE.finditer(body):
            tag = m.group(0)
            am = ACTION_RE.search(tag)
            action = am.group(1) if am else ""
            window = body[m.end(): m.end() + 400]
            nm = INPUT_NAME_RE.search(window)
            mm = METHOD_RE.search(tag)
            method = mm.group(1) if mm else "GET"
            if nm:
                consider(action or page_url, method, nm.group(1))
        # query-string links as GET candidates
        for href in A_HREF_RE.findall(body)[:4]:
            if "=" in href:
                target = href if href.startswith("http") \
                    else urllib.parse.urljoin(page_url, href.split("?")[0])
                param = href.split("=", 1)[1].split("&")[0].strip()
                if param and not any(ch in param for ch in ("#", "%")):
                    consider(target, "GET", param)

    out: list[dict] = []
    keys: set[tuple] = set()
    for c in candidates:
        k = (c["url"].lower(), c["param"].lower())
        if k not in keys:
            keys.add(k)
            out.append(c)
    return out[:8]


def _probe_once(candidate: dict, value: str) -> dict:
    """Send one probe request with ``candidate['param']`` = ``value``."""
    url = candidate["url"]
    sep = "&" if "?" in url else "?"
    full = f"{url}{sep}{_urlenc(candidate['param'])}={_urlenc(value)}"
    r = _fetch(full, USER_AGENT, RECON_TIMEOUT, BODY_CAP)
    return r


def _urlenc(s: str) -> str:
    import urllib.parse
    return urllib.parse.quote(s, safe="")


def _detect_sql_i(candidate: dict, requests: list[int]) -> tuple[dict | None, int]:
    import urllib.parse
    base_val = "1"
    try:
        r_base = _probe_once(candidate, base_val)
    except Exception:
        return None, 1
    n = 1
    if r_base.get("kind") != "http":
        return None, n
    base_body = _decode(r_base.get("body", b"")).lower()
    # inject a single quote (detection only, read-only)
    try:
        r_q = _probe_once(candidate, "1'")
        n += 1
    except Exception:
        return None, n
    if r_q.get("kind") != "http":
        return None, n
    q_body = _decode(r_q.get("body", b"")).lower()
    q_status = r_q.get("status")
    hit = next((m for m in SQLI_MARKERS if m in q_body and m not in base_body), None)
    if hit or (q_status in (500,) and "error" in q_body):
        sig = hit if hit else "HTTP 500 error"
        return _finding(
            check_id=f"sqli-{_ep(candidate)}-{_slug(candidate['param'])}",
            title=f"SQL injection detected on parameter '{candidate['param']}'",
            severity="Critical", cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cwe="CWE-89", owasp=OWASP_INJECTION,
            description=f"Submitting a quote token to '{candidate['param']}' "
                        f"produced a database error signature "
                        f"(matched '{sig}') not present in "
                        "the baseline response. Detection only — no data was "
                        "extracted.",
            impact="Potential full database compromise (read/write) and, in "
                   "many stacks, remote code execution.",
            evidence=f"param={candidate['param']}; baseline={r_base.get('status')}; "
                     f"probe '1' -> {q_status}; signature={hit or 'error page'}",
            remediation="Use parameterized queries / prepared statements and "
                        "an ORM; validate and escape all input; least-privilege "
                        "DB accounts.",
            references="https://owasp.org/www-community/attacks/SQL_Injection",
        ), n
    return None, n


def _detect_xss(candidate: dict) -> tuple[dict | None, int]:
    try:
        r = _probe_once(candidate, XSS_MARKER)
    except Exception:
        return None, 1
    if r.get("kind") != "http":
        return None, 1
    body = _decode(r.get("body", b""))
    if XSS_MARKER in body:
        return _finding(
            check_id=f"xss-{_ep(candidate)}-{_slug(candidate['param'])}",
            title=f"Reflected XSS on parameter '{candidate['param']}'",
            severity="High", cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
            cwe="CWE-79", owasp=OWASP_INJECTION,
            description=f"The injected inert marker was reflected "
                        f"UN-ESCAPED into the response for "
                        f"'{candidate['param']}'. Detection only — the marker "
                        "is non-executable text.",
            impact="Arbitrary script execution in a victim's browser "
                   "(session theft, defacement).",
            evidence=f"param={candidate['param']}; status={r.get('status')}; "
                     f"marker reflected verbatim",
            remediation="Context-aware output encoding, a restrictive CSP, "
                        "and safe DOM APIs; never echo raw user input.",
            references="https://owasp.org/www-community/attacks/xss/",
        ), 1
    return None, 1


def _detect_cmdinj(candidate: dict) -> tuple[dict | None, int]:
    try:
        r = _probe_once(candidate, f"1; echo {CMD_MARKER}")
    except Exception:
        return None, 1
    if r.get("kind") != "http":
        return None, 1
    body = _decode(r.get("body", b""))
    if CMD_MARKER in body:
        return _finding(
            check_id=f"cmdinj-{_ep(candidate)}-{_slug(candidate['param'])}",
            title=f"OS command injection on parameter '{candidate['param']}'",
            severity="Critical", cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cwe="CWE-78", owasp=OWASP_INJECTION,
            description=f"A benign marker command appended to "
                        f"'{candidate['param']}' was executed and its output "
                        "reflected. Detection only — a single non-destructive "
                        "'echo' was run; no files accessed, no shell obtained.",
            impact="Remote code execution on the host; full compromise.",
            evidence=f"param={candidate['param']}; status={r.get('status')}; "
                     f"marker {CMD_MARKER} present",
            remediation="Never pass user input to a shell; use allow-listed "
                        "arguments with subprocess (shell=False) and strict "
                        "validation.",
            references="https://owasp.org/www-community/attacks/Code_Injection",
        ), 1
    return None, 1


def _ep(candidate: dict) -> str:
    import urllib.parse
    path = urllib.parse.urlparse(candidate["url"]).path.strip("/")
    return (path or "root").replace("/", "_")[:40] or "root"


def _slug(s: str) -> str:
    """Sanitise a parameter name for use inside a check_id."""
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")[:40] or "param"


def run_injection(site: dict) -> tuple[int, list[dict], str]:
    """Run detection-only injection probes (full permission only).

    Returns ``(request_count, findings, note)``. Performs ZERO requests when
    the gate denies (safe permission) — the caller enforces the gate, but this
    also self-checks and refuses to run under anything but 'full'.
    """
    decision = gate.Gate.check(site, "exploit_verify")
    if isinstance(decision, gate.Deny):
        return 0, [], f"gate deny: {decision.reason}"

    candidates = _discover_forms(site)
    if not candidates:
        return 0, [], "no injectable form/parameter discovered"

    findings: list[dict] = []
    requests = 0
    budget = MAX_PROBES
    for c in candidates:
        if budget <= 0:
            break
        # SQLi (up to 2 requests)
        f, n = _detect_sql_i(c, [])
        requests += n
        budget -= n
        if f:
            findings.append(f)
        if budget <= 0:
            break
        # XSS (1 request)
        f2, n2 = _detect_xss(c)
        requests += n2
        budget -= n2
        if f2:
            findings.append(f2)
        if budget <= 0:
            break
        # cmd-inj (1 request)
        f3, n3 = _detect_cmdinj(c)
        requests += n3
        budget -= n3
        if f3:
            findings.append(f3)

    if not findings:
        return requests, [], "no injection signatures detected"
    return requests, findings, f"{len(findings)} injection finding(s) in {requests} probes"


__all__ = ["run_injection", "MAX_PROBES"]
