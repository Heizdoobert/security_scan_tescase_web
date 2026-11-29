"""Security-config checks (S12 "cover more") — passive, safe-by-construction.

These checks only READ the site's HTTP responses (GET/HEAD) and reason about
headers, cookies, CORS, information disclosure, error handling, and (when the
target is HTTPS) TLS. They never send injection payloads and never change
server state, so they run under the ``recon`` probe class (safe + full).

Every finding is returned in the ``assess_runs`` shape (``category='config'``)
and carries the professional-report fields: title, severity, CVSS vector, CWE,
OWASP Top 10 2021 category, description, impact, evidence, remediation, and
references. Transport failures become clean one-line reasons — never a
traceback (spec F15).
"""
from __future__ import annotations

import ssl
import socket
import urllib.request
from datetime import datetime, timezone

from . import gate
from .bounty import _sev_band, derived_score
from .recon import _fetch, USER_AGENT, RECON_TIMEOUT

#: sensitive paths probed for information disclosure (read-only GET)
_SENSITIVE_PATHS = (
    "/.git/HEAD",
    "/.env",
    "/.DS_Store",
    "/.svn/entries",
    "/web.config",
    "/backup.sql",
    "/dump.sql",
    "/wp-config.php.bak",
    "/.aws/credentials",
    "/config.php.bak",
)

#: substrings that, on an error page, indicate a stack trace / framework leak
_ERROR_LEAK_MARKERS = (
    "traceback", "stack trace", "at 0x", "exception", "nullpointer",
    "typeerror", "syntaxerror", "undefined is not", "debug=", "version=",
    "django.", "laravel", "wordpress", "x-powered-by",
)

OWASP = {
    "injection": "A03:2021 Injection",
    "misconfig": "A05:2021 Security Misconfiguration",
    "crypto": "A02:2021 Cryptographic Failures",
    "access": "A01:2021 Broken Access Control",
    "design": "A04:2021 Insecure Design",
}


def _hdr(headers: list[tuple[str, str]], name: str) -> str | None:
    """First value of ``name`` (case-insensitive), else None."""
    for k, v in headers:
        if k.lower() == name.lower():
            return v
    return None


def _hdrs_named(headers: list[tuple[str, str]], name: str) -> list[str]:
    return [v for k, v in headers if k.lower() == name.lower()]


def _finding(**kw) -> dict:
    base = {
        "category": "config", "check_id": "", "title": "", "severity": "Info",
        "cvss_score": None, "cvss_vector": "", "cwe": "", "owasp": "",
        "description": "", "impact": "", "evidence": "", "remediation": "",
        "references": "", "status": "found",
    }
    base.update(kw)
    return base


def _check_headers(resp: dict) -> list[dict]:
    out: list[dict] = []
    if resp.get("kind") != "http":
        return out
    headers = resp.get("headers", [])
    scheme = "https"  # determined by caller via ctx; default conservative
    # We don't know the scheme here; the runner passes it via a marker header.
    return out  # replaced by _check_headers_ctx


def _cookies(resp: dict) -> list[str]:
    return _hdrs_named(resp.get("headers", []), "set-cookie")


def run_checks(site: dict, session=None) -> tuple[int, list[dict], str]:
    """Run the passive config checks against ``site``.

    Returns ``(request_count, findings, note)``. ``findings`` is the list of
    assess_runs dicts (both 'found' and 'not_applicable'). Failures are
    contained per-check; a transport error on the base fetch yields zero
    findings + a one-line note, never a traceback.

    A14: ``session`` (optional) — when given, every request flows through the
    site's authenticated session (stored ``Cookie`` header, ``Set-Cookie``
    captured); when ``None`` the plain stateless transport is used (Scope 4).
    """
    url = str(site.get("url") or "")
    if not url:
        return 0, [], "no url on site"
    base = url if url.endswith("/") else url + "/"
    scheme = "https" if url.lower().startswith("https") else "http"

    def fetch(fetch_url: str, cap: int) -> dict:
        """One GET through the session (when set) or the plain transport."""
        if session is not None:
            r, _meta = session.request("GET", fetch_url, body_cap=cap)
            return r
        return _fetch(fetch_url, USER_AGENT, RECON_TIMEOUT, cap)

    requests = 0
    findings: list[dict] = []

    # --- base response (shared by header/cookie/cors/disclosure checks) ----
    r = fetch(base, 512 * 1024)
    requests += 1
    if r.get("kind") != "http":
        return requests, [_finding(
            check_id="recon-transport", title="Target unreachable",
            severity="Info", status="not_applicable",
            description="The base URL did not return an HTTP response.",
            impact="No configuration checks could be evaluated.",
            evidence=f"transport: {r.get('reason', 'error')}",
            remediation="Verify the target URL and that the service is up.",
        )], f"transport error: {r.get('reason', 'error')}"

    headers = r.get("headers", [])
    status = r.get("status")
    body = r.get("body", b"")

    # ---- 1. security headers ----------------------------------------------
    has_cto = _hdr(headers, "x-content-type-options") is not None
    has_xfo = _hdr(headers, "x-frame-options") is not None
    csp = (_hdr(headers, "content-security-policy") or "").lower()
    has_frame_ancestors = "frame-ancestors" in csp
    has_csp = bool(csp)
    has_hsts = _hdr(headers, "strict-transport-security") is not None
    has_refpol = _hdr(headers, "referrer-policy") is not None

    if scheme == "https" and not has_hsts:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        score = derived_score(vector)  # A18 D1: official score of the vector (6.1)
        findings.append(_finding(
            check_id="missing-hsts", title="Missing Strict-Transport-Security (HSTS)",
            severity=_sev_band(score).title(), cvss_score=score,
            cvss_vector=vector,
            cwe="CWE-319", owasp=OWASP["misconfig"],
            description="The HTTPS response does not send the "
                        "Strict-Transport-Security header, so browsers are not "
                        "told to enforce HTTPS for this origin.",
            impact="Susceptible to SSL-stripping / protocol-downgrade "
                   "attacks on first contact.",
            evidence="Strict-Transport-Security: (absent) on " + base,
            remediation="Send 'Strict-Transport-Security: max-age=31536000; "
                        "includeSubDomains; preload' on all HTTPS responses.",
            references="https://owasp.org/www-project-secure-headers/#strict-transport-security",
        ))
    if not has_cto:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
        score = derived_score(vector)  # A18 D1: 4.3 (Medium band)
        findings.append(_finding(
            check_id="missing-x-content-type-options",
            title="Missing X-Content-Type-Options: nosniff",
            severity=_sev_band(score).title(), cvss_score=score,
            cvss_vector=vector,
            cwe="CWE-693", owasp=OWASP["misconfig"],
            description="X-Content-Type-Options is not set to 'nosniff', "
                        "allowing browsers to MIME-sniff responses away from "
                        "the declared Content-Type.",
            impact="MIME-confusion attacks that can turn served files into "
                   "executable content in some browsers.",
            evidence="X-Content-Type-Options: (absent) on " + base,
            remediation="Send 'X-Content-Type-Options: nosniff' on all "
                        "responses, and set correct Content-Type values.",
            references="https://owasp.org/www-project-secure-headers/",
        ))
    if not has_xfo and not has_frame_ancestors:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
        score = derived_score(vector)  # A18 D1: 4.3 (unchanged)
        findings.append(_finding(
            check_id="clickjacking", title="No clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
            severity=_sev_band(score).title(), cvss_score=score,
            cvss_vector=vector,
            cwe="CWE-1021", owasp=OWASP["misconfig"],
            description="Neither X-Frame-Options nor a Content-Security-Policy "
                        "'frame-ancestors' directive is present, so the page "
                        "can be embedded in a third-party <iframe>.",
            impact="UI redressing / clickjacking of authenticated flows.",
            evidence="X-Frame-Options: (absent); CSP frame-ancestors: (absent)",
            remediation="Send 'X-Frame-Options: DENY' (or SAMEORIGIN) and/or "
                        "CSP 'frame-ancestors \'self\''.",
            references="https://owasp.org/www-community/attacks/Clickjacking",
        ))
    if not has_csp:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
        score = derived_score(vector)  # A18 D1: 4.3 (unchanged)
        findings.append(_finding(
            check_id="missing-csp", title="Missing Content-Security-Policy",
            severity=_sev_band(score).title(), cvss_score=score,
            cvss_vector=vector,
            cwe="CWE-79", owasp=OWASP["misconfig"],
            description="No Content-Security-Policy header is sent. CSP is the "
                        "primary defence-in-depth control against XSS and "
                        "data-injection attacks.",
            impact="Weakens resistance to cross-site scripting and "
                   "supply-chain injection of scripts.",
            evidence="Content-Security-Policy: (absent) on " + base,
            remediation="Deploy a restrictive CSP (default-src 'self'; "
                        "object-src 'none'; script-src 'self') and "
                        "report-uri, then tighten.",
            references="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
        ))
    if not has_refpol:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        score = derived_score(vector)  # A18 D1: 5.3 (Medium band)
        findings.append(_finding(
            check_id="missing-referrer-policy", title="Missing Referrer-Policy",
            severity=_sev_band(score).title(), cvss_score=score,
            cvss_vector=vector,
            cwe="CWE-200", owasp=OWASP["misconfig"],
            description="No Referrer-Policy is set, so the full URL (which "
                        "may carry tokens or identifiers) is sent as "
                        "Referer to third parties by default.",
            impact="Leakage of sensitive URL fragments to external sites.",
            evidence="Referrer-Policy: (absent) on " + base,
            remediation="Send 'Referrer-Policy: strict-origin-when-cross-origin'.",
            references="https://owasp.org/www-project-secure-headers/",
        ))

    # ---- 2. cookie flags ---------------------------------------------------
    seen_cookies: set[str] = set()
    for cookie in _cookies(r):
        c = cookie.lower()
        cname = cookie.split(";", 1)[0].split("=", 1)[0].strip().lower()
        if not cname or cname in seen_cookies:
            continue  # dedupe repeated Set-Cookie for the same name
        seen_cookies.add(cname)
        if "httponly" not in c:
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
            score = derived_score(vector)  # A18 D1: official score (6.5)
            findings.append(_finding(
                check_id=f"cookie-no-httponly-{cname}",
                title=f"Cookie '{cname}' missing HttpOnly",
                severity=_sev_band(score).title(), cvss_score=score,
                cvss_vector=vector,
                cwe="CWE-1004", owasp=OWASP["misconfig"],
                description=f"Cookie '{cname}' is not flagged HttpOnly, so it "
                            "is readable by client-side JavaScript.",
                impact="Session or auth cookies can be stolen via XSS.",
                evidence=f"Set-Cookie: {cookie[:120]}",
                remediation="Set the HttpOnly flag on all session/auth cookies.",
                references="https://owasp.org/www-project-secure-headers/",
            ))
        if scheme == "https" and "secure" not in c:
            # A18 D1: vector adjusted to intent (C:L) — official 5.3.
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            score = derived_score(vector)
            findings.append(_finding(
                check_id=f"cookie-no-secure-{cname}",
                title=f"Cookie '{cname}' missing Secure",
                severity=_sev_band(score).title(), cvss_score=score,
                cvss_vector=vector,
                cwe="CWE-614", owasp=OWASP["misconfig"],
                description=f"Cookie '{cname}' is not flagged Secure, so it "
                            "may be transmitted over unencrypted HTTP.",
                impact="Cookie interception over plaintext channels.",
                evidence=f"Set-Cookie: {cookie[:120]}",
                remediation="Set the Secure flag on all cookies for an "
                            "HTTPS origin.",
                references="https://owasp.org/www-project-secure-headers/",
            ))
        if "samesite" not in c:
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
            score = derived_score(vector)  # A18 D1: 4.3 (Medium band)
            findings.append(_finding(
                check_id=f"cookie-no-samesite-{cname}",
                title=f"Cookie '{cname}' missing SameSite",
                severity=_sev_band(score).title(), cvss_score=score,
                cvss_vector=vector,
                cwe="CWE-1275", owasp=OWASP["misconfig"],
                description=f"Cookie '{cname}' does not declare a SameSite "
                            "attribute, weakening CSRF protections.",
                impact="Increased exposure to cross-site request forgery.",
                evidence=f"Set-Cookie: {cookie[:120]}",
                remediation="Set 'SameSite=Lax' (or 'Strict') on cookies.",
                references="https://owasp.org/www-project-secure-headers/",
            ))

    # ---- 3. CORS -----------------------------------------------------------
    acao = _hdr(headers, "access-control-allow-origin")
    acac = _hdr(headers, "access-control-allow-credentials")
    if acao and (acao == "*" or "http" in acao.lower()):
        if acac and acac.lower() == "true":
            sev, desc = "High", \
                "CORS reflects an origin while also allowing credentials " \
                "(Access-Control-Allow-Credentials: true)."
        else:
            sev, desc = "Medium", \
                "CORS allows a broad/reflective origin " \
                f"(Access-Control-Allow-Origin: {acao})."
        # A18 D1: the vector is authoritative — the score and band derive
        # from it (High branch 7.5 unchanged; Medium branch 5.3 -> 4.3).
        vector = ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                  if sev == "High" else
                  "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N")
        score = derived_score(vector)
        findings.append(_finding(
            check_id="cors-misconfig", title="CORS misconfiguration",
            severity=_sev_band(score).title(),
            cvss_score=score,
            cvss_vector=vector,
            cwe="CWE-942", owasp=OWASP["access"],
            description=desc,
            impact="Cross-origin read of sensitive API responses (and, when "
                   "credentials are allowed, authenticated data theft).",
            evidence=f"Access-Control-Allow-Origin: {acao}; "
                     f"Access-Control-Allow-Credentials: {acac or '(absent)'}",
            remediation="Restrict Access-Control-Allow-Origin to an explicit "
                        "allow-list and never combine '*' with credentials.",
            references="https://owasp.org/www-community/vulnerabilities/Cross_Site_Resource_Inclusion",
        ))

    # ---- 4. information disclosure (server / powered-by) -------------------
    server = _hdr(headers, "server")
    powered = _hdr(headers, "x-powered-by")
    if server or powered:
        # A18 D1: Informational row — no fabricated CVSS (severity Info,
        # score None, vector "").
        findings.append(_finding(
            check_id="server-header-disclosure",
            title="Server software / version disclosure",
            severity="Info", cvss_score=None, cvss_vector="",
            cwe="CWE-200", owasp=OWASP["misconfig"],
            description="The response reveals server technology and/or "
                        f"version (Server: {server or '(absent)'}; "
                        f"X-Powered-By: {powered or '(absent)'}).",
            impact="Aids attacker reconnaissance (targeted CVE selection).",
            evidence="; ".join(x for x in [
                f"Server: {server}" if server else None,
                f"X-Powered-By: {powered}" if powered else None] if x),
            remediation="Strip or generalize Server / X-Powered-By headers "
                        "at the edge (reverse proxy).",
            references="https://owasp.org/www-project-secure-headers/",
        ))

    # ---- 5. sensitive path disclosure --------------------------------------
    sensitive_found = 0
    for path in _SENSITIVE_PATHS:
        p = base + path.lstrip("/")
        pr = fetch(p, 64 * 1024)
        requests += 1
        if pr.get("kind") == "http" and pr.get("status") == 200 and pr.get("body"):
            sensitive_found += 1
            snippet = (pr.get("body", b"")[:120]).decode("utf-8", "replace")
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            score = derived_score(vector)  # A18 D1: official score (7.5)
            findings.append(_finding(
                check_id=f"sensitive-file-{path.strip('/').replace('/', '-')}",
                title=f"Sensitive file exposed: {path}",
                severity=_sev_band(score).title(), cvss_score=score,
                cvss_vector=vector,
                cwe="CWE-538", owasp=OWASP["access"],
                description=f"The path '{path}' returned HTTP 200 with "
                            "content, exposing sensitive repository / "
                            "configuration data.",
                impact="Source code, secrets, or credentials exposure; "
                       "potential full compromise.",
                evidence=f"GET {path} -> 200 ({len(pr.get('body', b''))}B); "
                         f"snippet: {snippet!r}",
                remediation="Remove the file/ directory from the web root "
                            "and block access at the web server.",
                references="https://owasp.org/www-community/vulnerabilities/Path_Traversal",
            ))

    # ---- 6. error handling / stack-trace leak ------------------------------
    err_path = base + "cve-hunter-probe-404-xyz"
    er = fetch(err_path, 128 * 1024)
    requests += 1
    if er.get("kind") == "http" and er.get("status") in (404, 500, 502, 503):
        ebody = (er.get("body", b"") or b"").decode("utf-8", "replace").lower()
        hit = next((m for m in _ERROR_LEAK_MARKERS if m in ebody), None)
        if hit:
            # A18 D1: vector adjusted to intent (C:L) — official 5.3.
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            score = derived_score(vector)
            findings.append(_finding(
                check_id="error-stack-leak", title="Verbose error page leaks stack trace / framework",
                severity=_sev_band(score).title(), cvss_score=score,
                cvss_vector=vector,
                cwe="CWE-209", owasp=OWASP["design"],
                description="An error response returned a verbose page "
                            f"containing internal details (matched "
                            f"'{hit}').",
                impact="Information disclosure of paths, framework, and "
                       "runtime — aids further attacks.",
                evidence=f"GET {err_path} -> {er.get('status')}; "
                         f"leak marker: {hit!r}",
                remediation="Serve a generic error page in production; "
                            "log details server-side only.",
                references="https://owasp.org/www-project-top-ten/owasp_top_10-2017-A5-misconfiguration",
            ))

    # ---- 7. TLS (https targets only) ---------------------------------------
    tls_note = ""
    if scheme == "https":
        host = url.split("://", 1)[1].split("/", 1)[0]
        host, _, port = host.partition(":")
        port = int(port) if port else 443
        tls_note = ""
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=RECON_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert()
                    san = tls.version()
                    notafter = cert.get("notAfter")
                    if notafter:
                        exp = datetime.strptime(notafter, "%b %d %H:%M:%S %Y %Z")
                        now = datetime.now(timezone.utc)
                        days = (exp - now).days
                        if days < 14:
                            # A18 D1: vector adjusted to intent (C:L) —
                            # official 5.3 (Medium).
                            vector = ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
                                      "C:L/I:N/A:N")
                            score = derived_score(vector)
                            findings.append(_finding(
                                check_id="tls-cert-expiring",
                                title="TLS certificate expires soon",
                                severity=_sev_band(score).title(),
                                cvss_score=score,
                                cvss_vector=vector,
                                cwe="CWE-295", owasp=OWASP["crypto"],
                                description=f"TLS certificate expires in "
                                            f"{days} day(s) "
                                            f"(notAfter={notafter}).",
                                impact="Imminent TLS validation failures / "
                                       "outage or forced downgrade.",
                                evidence=f"notAfter={notafter}; ssl={san}",
                                remediation="Renew the certificate and "
                                            "automate rotation.",
                                references="https://owasp.org/www-project-secure-headers/",
                            ))
                        else:
                            tls_note = f"tls ok (ssl={san}, exp in {days}d)"
        except (ssl.SSLError, socket.timeout, OSError, ValueError) as e:
            tls_note = f"tls error: {type(e).__name__}"
    else:
        # A18 D1: localhost/lab targets are Informational (no fabricated
        # CVSS); non-localhost plain HTTP is Medium 5.3 (vector adjusted
        # to intent).
        local = ("127.0.0.1" in url) or ("localhost" in url)
        if local:
            findings.append(_finding(
                check_id="no-tls", title="Site served over plain HTTP (no TLS)",
                severity="Info", cvss_score=None, cvss_vector="",
            ))
        else:
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            score = derived_score(vector)
            findings.append(_finding(
                check_id="no-tls", title="Site served over plain HTTP (no TLS)",
                severity=_sev_band(score).title(), cvss_score=score,
                cvss_vector=vector,
            ))
        # (shared row context, kept for the pinned description/impact)
        findings[-1].update({
            "cwe": "CWE-319", "owasp": OWASP["crypto"],
            "description": "The target is served over unencrypted HTTP. "
                           "(Informational for localhost/lab targets.)",
            "impact": "Credentials and data in transit are exposed on a "
                      "real network.",
            "evidence": "url scheme: http",
            "remediation": "Terminate TLS at the edge and redirect "
                           "HTTP -> HTTPS.",
            "references": "https://owasp.org/www-project-secure-headers/",
        })

    note = tls_note or "ok"
    return requests, findings, note


__all__ = ["run_checks", "OWASP"]
