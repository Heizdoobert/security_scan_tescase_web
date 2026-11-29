"""A20 (contracts/s20.md) — presentation calibration: sqli-admin CRITICAL
headline + idor-pattern rationale line (D1) and the xss-login TAG REFLECTION
evidence line (D2).

Acceptance A1 (i)–(viii): hermetic, seeded findings (the test_s17/test_s19
pattern) + one local echo target for the detection-time D2 tail. The pinned
literals are HARDCODED here (the A6 needles) — not imported.
"""
from __future__ import annotations

import threading
import urllib.parse
from html import escape as _html_escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cve_hunter import bounty, db, injection, report

# ------------------------------------------------------- pinned constants
XSS_MARKER = "cvehunter_xss_probe_9f3a2c"
XSS_HTML_PROBE = "cvehunter_xss_html_7c2d4e<b>x</b>"

#: D2 TAG REFLECTION line (byte-exact — the A6 needle).
TAG_REFLECTION = (
    "TAG REFLECTION: " + XSS_HTML_PROBE +
    " — served UNESCAPED in the response (live element, captured verbatim)")
ESCAPING_VERBATIM = (
    "ESCAPING CHECK: unescaped-verbatim (execution-capable) — demonstrated")
ESCAPING_ESCAPED = (
    "ESCAPING CHECK: escaped (reflected but not executable as-is) — "
    "demonstrate with a browser PoC before submitting")
D1_LINE = (
    'EXECUTION REPLAY PAYLOAD: <img src=x onerror="fetch('
    '\'http://127.0.0.1:18199/vh-xssbeacon_6d4e2a\')">'
    " — beacon listener 127.0.0.1:18199; a browser loading the "
    "reflected page fires it (replay in section 3.5)")

#: D1 sqli-admin headline + rationale (byte-exact — the A6 needles).
D1_HEADLINE = ("**CRITICAL — CVSS 8.8** "
               "(CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)")
D1_RATIONALE = (
    "Severity rationale: CRITICAL (business rating — SQLi on the "
    "privileged members table = full credential/PII exposure across "
    "all accounts) vs CVSS base 8.8 (HIGH, PR:L)")
#: the A17 line every NON-sqli-admin authed finding keeps (byte-exact).
A17_LINE = ("Scanner rating: CRITICAL (A14 batch rating — the "
            "technical base with PR:L is HIGH 8.8)")

PRN_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
PRL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"


# ----------------------------------------------------------------- target
def _home_page() -> str:
    """Pinned home page: the classic vulnerable login form."""
    return (
        "<!doctype html><html><head><title>A20 Target</title></head>"
        "<body><h2>Login</h2>"
        "<form action='/login.php' method='post'>"
        "  <label>User name <input type='text' name='user_name'></label>"
        "  <label>Password <input type='password' name='password'></label>"
        "  <button type='submit'>Sign in</button>"
        "</form></body></html>"
    )


class _A20Handler(BaseHTTPRequestHandler):
    """The pinned A13 target shape (the 8091 shape) on a local port.

    ``SQLI`` — 'vuln' (a single quote in any value -> 500 + SQL error
    signature); ``XSS_ECHO`` — 'raw' (verbatim echo: the C2
    unescaped-verbatim branch) or 'escaped' (the C2 escaped branch).
    """

    SQLI = "vuln"
    XSS_ECHO = "raw"

    def log_message(self, *a) -> None:  # quiet
        pass

    def _send(self, code: int, body: str,
              ctype: str = "text/html; charset=utf-8") -> None:
        b = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] == "/":
            self._send(200, _home_page())
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        raw = self._body()
        if self.path.split("?", 1)[0] != "/login.php":
            self._send(404, "not found", "text/plain")
            return
        qs = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
        vals = [v[0] for v in qs.values() if v]
        if type(self).SQLI == "vuln" and any("'" in v for v in vals):
            self._send(
                500, "<h3>Member error</h3><pre>SQL syntax error</pre>")
            return
        echo = (lambda s: s if type(self).XSS_ECHO == "raw"
                else _html_escape(s, quote=True))
        un = echo(qs.get("user_name", [""])[0])
        pw = echo(qs.get("password", [""])[0])
        self._send(200, f"<html><body>Welcome, {un} <div>{pw}</div>"
                        "</body></html>")


class _EscapedLoginHandler(_A20Handler):
    XSS_ECHO = "escaped"


def _server(handler: type = _A20Handler
            ) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/"


def _stop(srv: ThreadingHTTPServer) -> None:
    srv.shutdown()
    srv.server_close()


# ----------------------------------------------------------------- helpers
def _poc_evidence(url: str, body: str, cookie: str = "",
                  resp_status: str = "500",
                  resp_body: str = "<h3>Member error</h3><pre>SQL syntax</pre>",
                  detection: str = "sql error signature",
                  extra: str = "") -> str:
    """A13-shape PoC evidence block (the ``_parse_poc`` seam's input)."""
    lines = [f"REQUEST: POST {url}"]
    if cookie:
        lines.append(f"REQUEST_HEADER: Cookie: {cookie}")
    lines.append(f"REQUEST_BODY: {body}")
    lines.append("---")
    lines.append(f"RESPONSE: HTTP/1.1 {resp_status} (80 bytes)")
    lines.append("RESPONSE_BODY (first 1200 bytes):")
    lines.append(resp_body)
    lines.append("---")
    lines.append(f"DETECTION: {detection}")
    if extra:
        lines.append(extra)
    return "\n".join(lines)


def _seed(home, name: str, finding: dict) -> None:
    conn = db.connect()
    try:
        db.replace_assess(conn, name, [finding], "2026-01-01T00:00:00Z")
    finally:
        conn.close()


def _read_bounty(home, name: str, tag: str) -> tuple[str, str]:
    day = report.today()
    rd = home / "reports" / day
    return ((rd / f"{name}_bounty_{tag}.md").read_text(encoding="utf-8"),
            (rd / f"{name}_bounty_{tag}.html").read_text(encoding="utf-8"))


def _sqli_finding(check_id: str, title: str, url: str, body: str,
                  cookie: str) -> dict:
    return {
        "category": "injection",
        "check_id": check_id,
        "title": title,
        "severity": "Critical", "cvss_score": 9.8,
        "cvss_vector": PRN_VECTOR,
        "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "description": "Quote token produced a database error signature.",
        "impact": "Potential full database compromise (read/write).",
        "evidence": _poc_evidence(url, body, cookie=cookie),
        "remediation": "Use parameterised queries.",
        "references": "https://owasp.org/www-community/attacks/SQL_Injection",
        "status": "found",
    }


def _xss_finding(extra: str = "") -> dict:
    return {
        "category": "injection",
        "check_id": "xss-login.php-password",
        "title": "Reflected XSS on parameter 'password'",
        "severity": "High", "cvss_score": 8.2,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        "cwe": "CWE-79", "owasp": "A03:2021 Injection",
        "description": "The injected inert marker was reflected UN-ESCAPED.",
        "impact": "Arbitrary script execution in a victim's browser.",
        "evidence": _poc_evidence(
            "http://127.0.0.1:9999/login.php",
            f"password={XSS_MARKER}",
            resp_status="200",
            resp_body=f"<div>Welcome, {XSS_MARKER}</div>",
            detection="marker reflected unescaped in response",
            extra=extra),
        "remediation": "Escape output for the HTML context.",
        "references": "https://owasp.org/www-community/attacks/xss/",
        "status": "found",
    }


def _render(home, monkeypatch, name: str, f: dict, tag: str) -> tuple[str, str]:
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    _seed(home, name, f)
    assert bounty.run_bounty({"name": name, "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id=tag) == 0
    return _read_bounty(home, name, tag)


# --------------------------- A1(i): D1 sqli-admin CRITICAL headline + D1 line
def test_d1_sqli_admin_critical_headline_and_rationale(home, monkeypatch):
    """(i) D1: the seeded sqli-admin finding renders the EXACT pinned
    headline + the EXACT pinned rationale line (byte-exact); NO
    'A14 batch rating', NO 'Scanner rating:' in .md or .html; the
    rationale line occurs EXACTLY ONCE in the .md."""
    cookie = "sessi" + "on=member_session_value"
    md, html = _render(
        home, monkeypatch, "a20i1",
        _sqli_finding("sqli-admin.php-name",
                      "SQL injection detected on parameter 'name'",
                      "http://127.0.0.1:9999/admin.php", "name=1'", cookie),
        "sqli-admin.php-name")
    # the EXACT pinned headline (byte-exact in .md; the .html twin uses
    # <b>/<code> markup — the same text)
    assert D1_HEADLINE in md
    assert "<b>CRITICAL — CVSS 8.8</b>" in html
    assert "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" in html
    # the EXACT pinned rationale line (byte-exact — the A6 needle)
    assert D1_RATIONALE in md
    assert D1_RATIONALE in html
    assert md.count(D1_RATIONALE) == 1
    # NEITHER internal-reference token, in .md AND .html
    assert "A14 batch rating" not in md
    assert "Scanner rating:" not in md
    assert "A14 batch rating" not in html
    assert "Scanner rating:" not in html
    # the [CRITICAL] badge keeps the stored severity
    assert md.startswith("# [CRITICAL]")


# --------------------------- A1(ii): D1 score-derivation invariant
def test_d1_score_derived_never_pinned(home):
    """(ii) D1 invariant: the rendered 8.8 is the official
    ``_cvss31_score`` derivation of the PR:L vector (score always
    derived, never pinned) — only the LABEL moved to CRITICAL."""
    f = _sqli_finding("sqli-admin.php-name",
                      "SQL injection detected on parameter 'name'",
                      "http://127.0.0.1:9999/admin.php", "name=1'",
                      "sessi" + "on=member_session_value")
    line = bounty._c1_cvss_line(f, True)
    assert line is not None
    assert line["score"] == bounty._cvss31_score(PRL_VECTOR)
    assert line["label"] == "CRITICAL"
    assert line["vector"] == PRL_VECTOR
    # the rendered score text is the derived value (never a literal)
    assert f"CVSS {line['score']:.1f}" in D1_HEADLINE


# --------------------------- A1(iii): D1 negative control (non-sqli-admin)
def test_d1_non_sqli_admin_keeps_a17_line_byte_identical(home, monkeypatch):
    """(iii) D1 negative control: a seeded authed NON-sqli-admin finding
    renders the A17 line BYTE-IDENTICAL in .md AND .html, with
    'business case' absent and 'Severity rationale:' absent."""
    cookie = "sessi" + "on=member_session_value"
    md, html = _render(
        home, monkeypatch, "a20iii1",
        _sqli_finding("sqli-orders.php-id",
                      "SQL injection detected on parameter 'id'",
                      "http://127.0.0.1:9999/orders.php", "id=1'", cookie),
        "sqli-orders.php-id")
    assert A17_LINE in md
    assert A17_LINE in html
    assert "business case" not in md
    assert "business case" not in html
    assert "Severity rationale:" not in md
    assert "Severity rationale:" not in html
    # the headline keeps the band label (unchanged A17 shape)
    assert "**HIGH — CVSS 8.8**" in md


# --------------------------- A1(iv): D2 stored evidence three-line tail
def test_d2_stored_evidence_three_line_tail_and_controls(home):
    """(iv) D2: on the verbatim (8091) shape the stored XSS evidence
    ends with EXACTLY the three-line tail; the TAG REFLECTION line
    equals the byte-exact pinned literal (hardcoded); ABSENT on the
    escaped branch and ABSENT on the sqli finding of the same run."""
    # verbatim shape
    srv, base = _server()
    try:
        site = {"name": "a20iv1", "url": base, "permission": "full"}
        _req, findings, _note = injection.run_injection(site, session=None)
        xss = [f for f in findings if f["check_id"] == "xss-login.php-password"]
        assert len(xss) == 1
        # the EXACT three-line tail (the A20 order)
        assert xss[0]["evidence"].endswith(
            ESCAPING_VERBATIM + "\n" + TAG_REFLECTION + "\n"
            + "TAG REFLECTION BODY: <html><body>Welcome,  "
              "<div>cvehunter_xss_html_7c2d4e<b>x</b></div>"
              "</body></html>" + "\n" + D1_LINE)
        # the line equals the byte-exact pinned literal (hardcoded)
        assert TAG_REFLECTION in xss[0]["evidence"]
        assert injection.XSS_TAG_REFLECTION_LINE == TAG_REFLECTION
        # ABSENT on the sqli finding of the same run
        sqli = [f for f in findings if f["check_id"].startswith("sqli-")]
        assert sqli, "expected at least one sqli finding on the same run"
        for f in sqli:
            assert "TAG REFLECTION" not in f["evidence"]
    finally:
        _stop(srv)

    # escaped branch: the line is ABSENT (the escaped tail pin stays)
    srv2, base2 = _server(_EscapedLoginHandler)
    try:
        site2 = {"name": "a20iv2", "url": base2, "permission": "full"}
        _req2, findings2, _note2 = injection.run_injection(site2,
                                                           session=None)
        xss2 = [f for f in findings2
                if f["check_id"] == "xss-login.php-password"]
        assert len(xss2) == 1
        assert xss2[0]["evidence"].endswith(ESCAPING_ESCAPED)
        assert "TAG REFLECTION" not in xss2[0]["evidence"]
    finally:
        _stop(srv2)


# --------------------------- A1(v): D2 render order (md + escaped html)
def test_d2_render_order_md_and_escaped_html(home, monkeypatch):
    """(v) D2 render order: the seeded finding WITH the three-line
    evidence renders the md sequence ESCAPING -> TAG REFLECTION ->
    EXECUTION REPLAY PAYLOAD (index order); the .html carries the TAG
    REFLECTION line ESCAPED (NO raw '<b>x</b>'), the ESCAPING and
    REPLAY lines still present, ZERO literal triple-backticks."""
    md, html = _render(
        home, monkeypatch, "a20v1",
        _xss_finding(extra=ESCAPING_VERBATIM + "\n" + TAG_REFLECTION
                     + "\n" + D1_LINE),
        "xss-login.php-password")
    # the md index order (the pinned A20 three-line order)
    ml = md.split("\n")
    assert (ml.index(ESCAPING_VERBATIM) + 1
            == ml.index(TAG_REFLECTION)), \
        "TAG REFLECTION must follow the ESCAPING line"
    assert (ml.index(TAG_REFLECTION) + 1
            == ml.index(D1_LINE)), \
        "D1 line must follow the TAG REFLECTION line"
    # the .html carries the TAG REFLECTION line ESCAPED
    assert "cvehunter_xss_html_7c2d4e<b>x</b>" not in html
    assert "cvehunter_xss_html_7c2d4e&lt;b&gt;x&lt;/b&gt;" in html
    # the ESCAPING line still present; the REPLAY line present ESCAPED
    # (never a raw '<img src=x onerror=' tag in the .html)
    assert ESCAPING_VERBATIM in html
    assert "<img src=x onerror=" not in html
    assert ("&lt;img src=x onerror=\"fetch('http://127.0.0.1:18199/"
            "vh-xssbeacon_6d4e2a')\"&gt; — beacon listener 127.0.0.1:18199; "
            "a browser loading the reflected page fires it "
            "(replay in section 3.5)") in html
    # ZERO literal triple-backticks (the existing pin)
    assert "```" not in html


# --------------------------- A1(vi): D2 additive-scope control
def test_d2_additive_scope_control_zero_tag_reflection(home, monkeypatch):
    """(vi) D2 additive-scope control: seeded sqli (authed C1 shape),
    lfi, ssrf, oredirect, jsonsqli, idor findings each render ZERO
    'TAG REFLECTION' tokens in md AND html."""
    cookie = "sessi" + "on=member_session_value"
    cases = [
        ("sqli", "a20vi1",
         _sqli_finding("sqli-admin.php-name",
                       "SQL injection detected on parameter 'name'",
                       "http://127.0.0.1:9999/admin.php", "name=1'", cookie),
         "sqli-admin.php-name"),
        ("lfi", "a20vi2",
         {"category": "lfi", "check_id": "lfi-view.php-page",
          "title": "LFI on parameter 'page'", "severity": "High",
          "cvss_score": 8.2,
          "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
          "cwe": "CWE-22", "owasp": "A03:2021 Injection",
          "description": "Local file inclusion.", "impact": "PII read.",
          "evidence": ("REQUEST: GET http://127.0.0.1:9999/view.php?page=/etc/passwd\n"
                       "RESPONSE: HTTP/1.1 200 (60 bytes)\n"
                       "MARKER: root:x:0:0:root:/root:/bin/sh\n"
                       "DETECTION: marker line reflected verbatim"),
          "remediation": "Whitelist page values.",
          "references": "https://owasp.org/www-community/attacks/Local_File_Inclusion",
          "status": "found"},
         "lfi-view.php-page"),
        ("ssrf", "a20vi3",
         {"category": "ssrf", "check_id": "ssrf-fetch.php-url",
          "title": "SSRF on parameter 'url'", "severity": "High",
          "cvss_score": 8.2,
          "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
          "cwe": "CWE-918", "owasp": "A10:2021 SSRF",
          "description": "Server-side request forgery.",
          "impact": "Internal resource access.",
          "evidence": ("REQUEST: GET http://127.0.0.1:9999/fetch.php?url=http://127.0.0.1:1/vh-ssrf-canary\n"
                       "RESPONSE: HTTP/1.1 200 (60 bytes)\n"
                       "MARKER: vh_ssrf_canary_5e8a1c\n"
                       "DETECTION: canary hit"),
          "remediation": "Allowlist egress hosts.",
          "references": "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery",
          "status": "found"},
         "ssrf-fetch.php-url"),
        ("oredir", "a20vi4",
         {"category": "oredir", "check_id": "oredir-redirect.php-url",
          "title": "Open redirect on parameter 'url'",
          "severity": "Medium", "cvss_score": 6.1,
          "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
          "cwe": "CWE-601", "owasp": "A01:2021 Broken Access Control",
          "description": "Open redirect.", "impact": "Phishing vector.",
          "evidence": ("REQUEST: GET http://127.0.0.1:9999/redirect.php?url=https://evil.example\n"
                       "RESPONSE: HTTP/1.1 302 (0 bytes)\n"
                       "MARKER: Location: https://evil.example\n"
                       "DETECTION: location header reflects attacker URL"),
          "remediation": "Allowlist redirect targets.",
          "references": "https://owasp.org/www-community/attacks/Unvalidated_Redirects_and_Forwards",
          "status": "found"},
         "oredir-redirect.php-url"),
        ("jsonsqli", "a20vi5",
         {"category": "jsonsqli", "check_id": "jsonsqli-api-login-user",
          "title": "SQL injection in JSON API parameter 'user'",
          "severity": "Critical", "cvss_score": 9.1,
          "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
          "cwe": "CWE-89", "owasp": "A03:2021 Injection",
          "description": "JSON-body SQL injection.",
          "impact": "Credential exposure.",
          "evidence": ("REQUEST: POST http://127.0.0.1:9999/api/login\n"
                       "REQUEST_BODY: {\"user\": \"1' OR '1'='1\"}\n"
                       "RESPONSE: HTTP/1.1 200 (40 bytes)\n"
                       "MARKER: {\"ok\": true, \"user\": \"admin\"}\n"
                       "DETECTION: tautology accepted"),
          "remediation": "Use parameterised queries.",
          "references": "https://owasp.org/www-community/attacks/SQL_Injection",
          "status": "found"},
         "jsonsqli-api-login-user"),
        ("idor", "a20vi6",
         {"category": "idor", "check_id": "idor-invoices-user_id",
          "title": "IDOR on parameter 'user_id'", "severity": "Critical",
          "cvss_score": 8.1,
          "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
          "cwe": "CWE-639", "owasp": "A01:2021 Broken Access Control",
          "description": "Object-level access control failure.",
          "impact": "Cross-account data exposure.",
          "evidence": ("=== SESSION A (profile=alice) ===\n"
                       "REQUEST: GET http://127.0.0.1:9999/invoices.php?user_id=1001\n"
                       "RESPONSE: HTTP/1.1 200 (90 bytes)\n"
                       "MARKER: INV-1001 total 42.00\n"
                       "=== SESSION B (profile=bob) ===\n"
                       "REQUEST: GET http://127.0.0.1:9999/invoices.php?user_id=1001\n"
                       "RESPONSE: HTTP/1.1 200 (90 bytes)\n"
                       "MARKER: INV-1001 total 42.00"),
          "remediation": "Enforce object ownership.",
          "references": "https://owasp.org/www-community/attacks/IDOR",
          "status": "found"},
         "idor-invoices-user_id"),
    ]
    for kind, name, f, tag in cases:
        md, html = _render(home, monkeypatch, name, f, tag)
        assert "TAG REFLECTION" not in md, f"{kind}: TAG REFLECTION in md"
        assert "TAG REFLECTION" not in html, \
            f"{kind}: TAG REFLECTION in html"


# --------------------------- A1(vii): D2 determinism
def test_d2_determinism_two_renders_byte_identical(home, monkeypatch):
    """(vii) D2 determinism: two renders of the same seeded three-line
    finding are byte-identical modulo the '_Report generated' line."""
    f = _xss_finding(extra=ESCAPING_VERBATIM + "\n" + TAG_REFLECTION
                     + "\n" + D1_LINE)
    md1, _html1 = _render(home, monkeypatch, "a20vii1", f,
                          "xss-login.php-password")
    md2, _html2 = _render(home, monkeypatch, "a20vii1", f,
                          "xss-login.php-password")

    def _strip(md: str) -> list[str]:
        return [l for l in md.split("\n")
                if not l.startswith("_Report generated")]

    assert _strip(md1) == _strip(md2)


# --------------------------- A1(viii): D1/D2 coexistence
def test_d1_d2_coexistence_independent(home, monkeypatch):
    """(viii) D1/D2 coexistence: the same fresh sqli-admin report
    carries the D1 §1 shape AND the xss report carries the D2
    three-line tail — the two changes are independent (the
    sqli-admin report has ZERO 'TAG REFLECTION' tokens; the xss
    report's §1 is the unchanged '**HIGH — CVSS 8.2**' stored line)."""
    cookie = "sessi" + "on=member_session_value"
    sqli_md, _ = _render(
        home, monkeypatch, "a20viii1",
        _sqli_finding("sqli-admin.php-name",
                      "SQL injection detected on parameter 'name'",
                      "http://127.0.0.1:9999/admin.php", "name=1'", cookie),
        "sqli-admin.php-name")
    xss_md, _ = _render(
        home, monkeypatch, "a20viii2",
        _xss_finding(extra=ESCAPING_VERBATIM + "\n" + TAG_REFLECTION
                     + "\n" + D1_LINE),
        "xss-login.php-password")
    # D1 shape on the sqli-admin report; ZERO TAG REFLECTION tokens
    assert D1_HEADLINE in sqli_md
    assert D1_RATIONALE in sqli_md
    assert "TAG REFLECTION" not in sqli_md
    # D2 three-line tail on the xss report; §1 unchanged
    ml = xss_md.split("\n")
    assert (ml.index(ESCAPING_VERBATIM) + 1 == ml.index(TAG_REFLECTION))
    assert (ml.index(TAG_REFLECTION) + 1 == ml.index(D1_LINE))
    assert "**HIGH — CVSS 8.2**" in xss_md
