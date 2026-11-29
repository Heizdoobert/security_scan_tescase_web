"""A19 tests — XSS live-execution proof (browser beacon) + sqli-admin
business rating (contracts/s19.md, A1 items (i)–(xi)).

Hermetic by construction: a stdlib HTTP server on a local port
implements the pinned A13+A18 target shape (the unescaped-echoing
login form — both fields reflected verbatim, a single quote in any
value -> 500 + SQL error signature — plus the JSON ``/api/comment``
endpoint with the NO-PARAMETER companion view), and the seeded
rendering tests use the isolated ``home`` fixture (the bounty DB seam).
The listener test executes ``bounty._BEACON_LAUNCHER_CMD`` as a
subprocess on loopback. No dependency on 127.0.0.1:8091/8092/8093;
no internet; NO browser (the scanner is headless — the live-chrome
marquee is the evaluator's A3, not a test dependency).
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html import escape as _html_escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cve_hunter import bounty, db, injection, jsonapi, report

# ------------------------------------------------------- pinned constants
XSS_MARKER = "cvehunter_xss_probe_9f3a2c"
XSS_HTML_PROBE = "cvehunter_xss_html_7c2d4e<b>x</b>"

#: the byte-exact D1/D2 evidence lines — HARDCODED per A1(i)/(iii)
#: (the contract's pinned literals), NOT imported.
BEACON = ('<img src=x onerror="fetch('
          "'http://127.0.0.1:18199/vh-xssbeacon_6d4e2a')\">")
D1_LINE = (
    'EXECUTION REPLAY PAYLOAD: ' + BEACON +
    " — beacon listener 127.0.0.1:18199; a browser loading the "
    "reflected page fires it (replay in section 3.5)")
D2_LINE = (
    'EXECUTION REPLAY PAYLOAD: ' + BEACON +
    " — beacon listener 127.0.0.1:18199; a browser loading the "
    "companion view fires it (replay in section 3.6)")
ESCAPING_VERBATIM = (
    "ESCAPING CHECK: unescaped-verbatim (execution-capable) — demonstrated")
ESCAPING_ESCAPED = (
    "ESCAPING CHECK: escaped (reflected but not executable as-is) — "
    "demonstrate with a browser PoC before submitting")

#: A20 D2: the pinned TAG REFLECTION evidence line (byte-exact).
TAG_REFLECTION = (
    "TAG REFLECTION: " + XSS_HTML_PROBE +
    " — served UNESCAPED in the response (live element, captured verbatim)")

#: A19 pinned file names (the launcher's own — never derived).
PORT_FILE = "/tmp/vh_xssbeacon_6d4e2a_port"
HITS_FILE = "/tmp/vh_xssbeacon_6d4e2a_hits"


# ----------------------------------------------------------------- target
def _home_page() -> str:
    """Pinned home page: the /api/comment link (plain anchor — the
    discovery shape) + the classic vulnerable login form."""
    return (
        "<!doctype html><html><head><title>A19 Target</title></head>"
        "<body><h2>API</h2>"
        "<p><a href='/api/comment'>Comment</a></p>"
        "<form action='/login.php' method='post'>"
        "  <label>User name <input type='text' name='user_name'></label>"
        "  <label>Password <input type='password' name='password'></label>"
        "  <button type='submit'>Sign in</button>"
        "</form></body></html>"
    )


class _A19Handler(BaseHTTPRequestHandler):
    """The pinned A13+A18 target shape on a local port (deterministic).

    ``SQLI`` — 'vuln' (a single quote in any value -> 500 + SQL error
    signature) or 'none'; ``XSS_ECHO`` — 'raw' (verbatim echo: the C2
    unescaped-verbatim branch) or 'escaped' (HTML-escaped echo: the C2
    escaped branch); ``STORE`` — 'raw' (vulnerable JSON store: the A18
    verbatim rendering branch) or 'escaped' (safe store: the escaped
    rendering branch); ``HAS_VIEW`` — companion view present/absent
    (the A18 view-absent fallback). Every request (method, path, body)
    is recorded in ``request_log`` (the A1(ii) zero-traffic seam).
    """

    SQLI = "vuln"
    XSS_ECHO = "raw"
    STORE = "raw"
    HAS_VIEW = True
    request_log: list = []
    stored: list = []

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
        type(self).request_log.append(("GET", self.path, ""))
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, _home_page())
        elif path == "/api/comment/view":
            if type(self).HAS_VIEW:
                comments = "".join(
                    f'<div class="comment">{c}</div>' for c in type(self).stored)
                self._send(200,
                           "<html><head><title>Comments</title></head>"
                           f"<body>{comments}</body></html>")
            else:
                self._send(404, "not found", "text/plain")
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        raw = self._body()
        type(self).request_log.append(
            ("POST", self.path, raw.decode("utf-8", "replace")))
        path = self.path.split("?", 1)[0]
        if path == "/login.php":
            qs = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            vals = [v[0] for v in qs.values() if v]
            if type(self).SQLI == "vuln" and any("'" in v for v in vals):
                self._send(500,
                           "<h3>Member error</h3><pre>SQL syntax error</pre>")
                return
            echo = (lambda s: s if type(self).XSS_ECHO == "raw"
                    else _html_escape(s, quote=True))
            un = echo(qs.get("user_name", [""])[0])
            pw = echo(qs.get("password", [""])[0])
            self._send(200, f"<html><body>Welcome, {un} <div>{pw}</div>"
                            "</body></html>")
        elif path == "/api/comment":
            try:
                d = json.loads(raw.decode("utf-8", "replace") or "{}")
                if not isinstance(d, dict):
                    d = {}
            except ValueError:
                d = {}
            v = d.get("body")
            if v is None:
                self._send(200, json.dumps({"stored": None}),
                           "application/json")
            else:
                stored = v if type(self).STORE == "raw" else _html_escape(
                    v, quote=True)
                type(self).stored.append(stored)
                self._send(200, json.dumps({"stored": v}), "application/json")
        else:
            self._send(404, "not found", "text/plain")


class _EscapedLoginHandler(_A19Handler):
    XSS_ECHO = "escaped"


class _EscapedJsonHandler(_A19Handler):
    STORE = "escaped"


class _NoViewHandler(_A19Handler):
    HAS_VIEW = False


# ----------------------------------------------------------------- helpers
def _server(handler: type = _A19Handler) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/"


def _stop(srv: ThreadingHTTPServer) -> None:
    srv.shutdown()
    srv.server_close()


def _site(base: str, name: str, perm: str = "full") -> dict:
    """A raw site dict for direct family-level runs (gate + transport)."""
    return {"name": name, "url": base, "permission": perm}


def _poc_evidence(url: str, body: str, cookie: str = "",
                  resp_status: str = "200",
                  resp_body: str = "<div>Welcome</div>",
                  detection: str = "marker reflected unescaped in response",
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


def _bash_block(md: str, heading: str) -> str:
    """Extract the section's bash block EXACTLY as the A3 commands do
    (sed range: heading -> '## 4.', first ```bash fence -> ``` fence,
    fence lines stripped)."""
    seg = md.split(heading, 1)[1].split("\n## 4.", 1)[0]
    m = re.search(r"^```bash$(.*?)^```$", seg, re.M | re.S)
    assert m, f"no bash block under {heading!r}"
    return m.group(1)


# ------------------------------------------------- A1(i): D1 stored tail
def test_d1_unescaped_branch_two_line_tail_and_literal(home, monkeypatch):
    """(i) D1: on the unescaped shape the stored XSS evidence ends with
    EXACTLY the D1 two-line tail; the line equals the byte-exact literal
    (hardcoded); absent on the escaped branch and on the sqli finding of
    the same run."""
    monkeypatch.setattr(_A19Handler, "request_log", [])
    monkeypatch.setattr(_A19Handler, "stored", [])
    srv, base = _server()
    try:
        site = _site(base, "a19i1")
        _req, findings, _note = injection.run_injection(site, session=None)
        xss = [f for f in findings if f["check_id"] == "xss-login.php-password"]
        assert len(xss) == 1
        # the EXACT three-line tail (A1(i) → A20)
        assert xss[0]["evidence"].endswith(
            ESCAPING_VERBATIM + "\n" + TAG_REFLECTION + "\n"
            + "TAG REFLECTION BODY: <html><body>Welcome,  "
              "<div>cvehunter_xss_html_7c2d4e<b>x</b></div>"
              "</body></html>" + "\n" + D1_LINE)
        # the line equals the byte-exact pinned literal (hardcoded)
        assert D1_LINE in xss[0]["evidence"]
        # and the constant equals the same hardcoded literal
        assert injection.XSS_EXEC_REPLAY_LINE == D1_LINE
        # absent on the sqli finding of the same run
        sqli = [f for f in findings if f["check_id"].startswith("sqli-")]
        assert sqli, "expected at least one sqli finding on the same run"
        for f in sqli:
            assert "EXECUTION REPLAY PAYLOAD:" not in f["evidence"]
    finally:
        _stop(srv)

    # escaped branch: the line is ABSENT (the escaped tail pin stays)
    monkeypatch.setattr(_EscapedLoginHandler, "request_log", [])
    monkeypatch.setattr(_EscapedLoginHandler, "stored", [])
    srv2, base2 = _server(_EscapedLoginHandler)
    try:
        findings2, = [
            injection.run_injection(_site(base2, "a19i2"), session=None)[1]]
        xss2 = [f for f in findings2
                if f["check_id"] == "xss-login.php-password"]
        assert len(xss2) == 1
        assert xss2[0]["evidence"].endswith(ESCAPING_ESCAPED)
        assert "EXECUTION REPLAY PAYLOAD:" not in xss2[0]["evidence"]
    finally:
        _stop(srv2)


# ----------------------------------------------- A1(ii): zero beacon traffic
def test_d1_zero_beacon_traffic_in_request_log(home, monkeypatch):
    """(ii) D1 zero-traffic: NO request path/body sent by the scanner
    (injection + jsonapi families) contains the beacon token."""
    monkeypatch.setattr(_A19Handler, "request_log", [])
    monkeypatch.setattr(_A19Handler, "stored", [])
    srv, base = _server()
    try:
        site = _site(base, "a19ii")
        injection.run_injection(site, session=None)
        jsonapi.run_jsonapi(site)
        log = list(_A19Handler.request_log)
        assert log, "expected recorded requests"
        for method, path, body in log:
            assert "vh_xssbeacon" not in (path or "") + (body or ""), \
                f"beacon token in detection traffic: {method} {path}"
    finally:
        _stop(srv)


# --------------------------------------------------- A1(iii): D2 placement
def test_d2_line_between_rendering_context_and_view_snippet(home, monkeypatch):
    """(iii) D2: on the verbatim jsonxss shape the line sits AFTER the
    RENDERING CONTEXT line and BEFORE the VIEW SNIPPET line; absent on
    the escaped branch and on the view-absent fallback branch."""
    monkeypatch.setattr(_A19Handler, "request_log", [])
    monkeypatch.setattr(_A19Handler, "stored", [])
    srv, base = _server()
    try:
        _req, findings, _note, _meta = jsonapi.run_jsonapi(_site(base, "a19iii"))
        jx = [f for f in findings if f["check_id"] == "jsonxss-api-comment-body"]
        assert len(jx) == 1
        ev = jx[0]["evidence"]
        i_rc = ev.index("RENDERING CONTEXT: POST ")
        i_line = ev.index(D2_LINE)
        i_vs = ev.index("VIEW SNIPPET (first 1200 bytes):")
        assert i_rc < i_line < i_vs
        assert jsonapi.JSONXSS_EXEC_REPLAY_LINE == D2_LINE
    finally:
        _stop(srv)

    # escaped branch (safe store): NO line
    monkeypatch.setattr(_EscapedJsonHandler, "request_log", [])
    monkeypatch.setattr(_EscapedJsonHandler, "stored", [])
    srv2, base2 = _server(_EscapedJsonHandler)
    try:
        findings2 = jsonapi.run_jsonapi(_site(base2, "a19iiie"))[1]
        jx2 = [f for f in findings2
               if f["check_id"] == "jsonxss-api-comment-body"]
        assert len(jx2) == 1
        assert "EXECUTION REPLAY PAYLOAD:" not in jx2[0]["evidence"]
        assert "RENDERING CONTEXT: probe tag not served verbatim" \
            in jx2[0]["evidence"]
    finally:
        _stop(srv2)

    # view-absent fallback (404 view): NO line
    monkeypatch.setattr(_NoViewHandler, "request_log", [])
    monkeypatch.setattr(_NoViewHandler, "stored", [])
    srv3, base3 = _server(_NoViewHandler)
    try:
        findings3 = jsonapi.run_jsonapi(_site(base3, "a19iiiv"))[1]
        jx3 = [f for f in findings3
               if f["check_id"] == "jsonxss-api-comment-body"]
        assert len(jx3) == 1
        assert "EXECUTION REPLAY PAYLOAD:" not in jx3[0]["evidence"]
        assert "RENDERING CONTEXT: unavailable (no view endpoint)" \
            in jx3[0]["evidence"]
    finally:
        _stop(srv3)


# -------------------------------------------------------- A1(iv): constants
def test_constants_single_source_and_literals():
    """(iv) constants: jsonapi IMPORTS the injection constants (single
    source) and all three equal the contract's byte-exact literals."""
    assert jsonapi.BEACON_PORT == injection.BEACON_PORT == 18199
    assert (jsonapi.BEACON_TOKEN == injection.BEACON_TOKEN
            == "vh_xss...4e2a")
    assert (jsonapi.XSS_EXEC_BEACON == injection.XSS_EXEC_BEACON
            == BEACON)
    # and the derived lines carry the same beacon (single source)
    assert injection.XSS_EXEC_BEACON in injection.XSS_EXEC_REPLAY_LINE
    assert jsonapi.XSS_EXEC_BEACON in jsonapi.JSONXSS_EXEC_REPLAY_LINE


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
            resp_body=f"<div>Welcome, {XSS_MARKER}</div>",
            extra=extra),
        "remediation": "Escape output for the HTML context.",
        "references": "https://owasp.org/www-community/attacks/xss/",
        "status": "found",
    }


def _jsonxss_finding(line: str = D2_LINE, rc_line: str | None = None,
                     vs_line: str = "VIEW SNIPPET (first 1200 bytes):",
                     vs_body: str = '<div class="comment">cvehunter_xss_probe_9f3a2c</div>') -> dict:
    rc = (rc_line if rc_line is not None
          else "RENDERING CONTEXT: POST http://127.0.0.1:9999/api/comment -> 200; "
               "GET http://127.0.0.1:9999/api/comment/view -> 200; probe tag "
               "served verbatim-unescaped in HTML body context "
               "(executability demonstrated)")
    extra = (f"{rc}\n{line}\n{vs_line}\n{vs_body}" if line
             else f"{rc}")
    return {
        "category": "jsonxss",
        "check_id": "jsonxss-api-comment-body",
        "title": "Stored XSS in JSON field 'body'",
        "severity": "High", "cvss_score": 8.2,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        "cwe": "CWE-79", "owasp": "A03:2021 Injection",
        "description": "The inert marker was echoed verbatim in JSON.",
        "impact": "Stored script execution in the consuming client.",
        "evidence": _poc_evidence(
            "http://127.0.0.1:9999/api/comment",
            json.dumps({"body": XSS_MARKER}, separators=(",", ":")),
            resp_status="200",
            resp_body=json.dumps({"stored": XSS_MARKER}, separators=(",", ":")),
            detection="marker echoed verbatim in JSON response",
            extra=extra),
        "remediation": "Escape stored output for the HTML context.",
        "references": "https://owasp.org/www-community/attacks/xss/",
        "status": "found",
    }


# --------------------------------------------------- A1(v): D3 rendering
def test_d3_xss_section_and_evidence_line_md_and_html(home, monkeypatch):
    """(v) D3: the seeded finding WITH the replay line renders the D1
    evidence line (byte-exact in .md; escaped in .html) — immediately
    after the ESCAPING CHECK line — AND the 3.5 section with the pinned
    prose, the bash block (CHROME resolution line, python3 -c launcher,
    pinned port file names, chrome command line) and the expected-hit
    line; the html twin carries the ESCAPED line (NO raw
    '<img src=x onerror=' tag), the h3 heading and ZERO literal
    triple-backticks."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = _xss_finding(extra=ESCAPING_VERBATIM + "\n" + TAG_REFLECTION + "\n" + D1_LINE)
    _seed(home, "a19v1", f)
    assert bounty.run_bounty({"name": "a19v1", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="xss-login.php-password") == 0
    md, html = _read_bounty(home, "a19v1", "xss-login.php-password")
    # the byte-exact D1 line, IMMEDIATELY AFTER the ESCAPING CHECK line
    assert D1_LINE in md
    ml = md.split("\n")
    assert (ml.index(ESCAPING_VERBATIM) + 1
            == ml.index(TAG_REFLECTION)), "TAG REFLECTION must follow the ESCAPING line"
    assert (ml.index(TAG_REFLECTION) + 1
            == ml.index(D1_LINE)), "D1 line must follow the TAG REFLECTION line"
    # the 3.5 section with the pinned prose
    assert "### 3.5 EXECUTION REPLAY (live browser)" in md
    assert ("This replay uses a real headless browser; the scanner itself "
            "is headless and records the unescaped-sink evidence.") in md
    assert ("The beacon listener binds 127.0.0.1 on the pinned port 18199"
            in md)
    assert ("Run the block below EXACTLY AS PRINTED:" in md)
    # the bash block: the pinned machinery, all present
    blk = _bash_block(md, "### 3.5 EXECUTION REPLAY (live browser)")
    assert ("CHROME=$(command -v google-chrome || command -v "
            "google-chrome-stable || command -v chromium || command -v "
            "chromium-browser)" in blk)
    assert "python3 -c" in blk
    assert PORT_FILE in blk and HITS_FILE in blk
    assert ("timeout 60 \"$CHROME\" --headless=new --no-sandbox "
            "--disable-gpu --virtual-time-budget=8000 --dump-dom" in blk)
    assert "127.0.0.1:18199" in blk
    # the expected-hit line (fenced)
    assert "GET /vh-xssbeacon_6d4e2a <User-Agent of the headless browser>" \
        in md
    # the html twin: ESCAPED line, heading, zero fences, no raw tag
    assert f"ESCAPING CHECK: {_html_escape(ESCAPING_VERBATIM.split(': ', 1)[1])}" in html or "ESCAPING CHECK: unescaped-verbatim" in html
    assert "<h3>3.5 EXECUTION REPLAY (live browser)</h3>" in html
    assert "<img src=x onerror=" not in html
    assert "```" not in html
    assert "GET /vh-xssbeacon_6d4e2a &lt;User-Agent of the headless browser&gt;" in html


def test_d3_jsonxss_section_and_evidence_line(home, monkeypatch):
    """(v) D3 (jsonxss): the line sits between the RENDERING CONTEXT and
    VIEW SNIPPET lines in the rendered 3.5 class-evidence block AND the
    3.6 section renders (pinned prose, bash block, expected-hit line);
    html twin escaped, h3 3.6, zero fences."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = _jsonxss_finding()
    _seed(home, "a19v2", f)
    assert bounty.run_bounty({"name": "a19v2", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="jsonxss-api-comment-body") == 0
    md, html = _read_bounty(home, "a19v2", "jsonxss-api-comment-body")
    ml = md.split("\n")
    i_rc = ml.index(next(l for l in ml if l.startswith("RENDERING CONTEXT: POST ")))
    i_line = ml.index(D2_LINE)
    i_vs = ml.index("VIEW SNIPPET (first 1200 bytes):")
    assert i_rc < i_line < i_vs
    assert "### 3.6 EXECUTION REPLAY (live browser)" in md
    blk = _bash_block(md, "### 3.6 EXECUTION REPLAY (live browser)")
    assert "python3 -c" in blk and PORT_FILE in blk
    assert "http://127.0.0.1:9999/api/comment/view" in blk
    assert "GET /vh-xssbeacon_6d4e2a <User-Agent of the headless browser>" \
        in md
    assert "<h3>3.6 EXECUTION REPLAY (live browser)</h3>" in html
    assert "<img src=x onerror=" not in html
    assert "```" not in html
    # the line appears EXACTLY ONCE in the .md (the class-evidence block)
    assert md.count("EXECUTION REPLAY PAYLOAD: ") == 1


def test_d3_gate_closed_zero_tokens(home, monkeypatch):
    """(v) D3 (gate): the seeded finding WITHOUT the line (escaped-branch
    evidence) renders ZERO 'EXECUTION REPLAY' tokens in md AND html."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = _xss_finding(extra=ESCAPING_ESCAPED)
    _seed(home, "a19v3", f)
    assert bounty.run_bounty({"name": "a19v3", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="xss-login.php-password") == 0
    md, html = _read_bounty(home, "a19v3", "xss-login.php-password")
    assert "EXECUTION REPLAY" not in md
    assert "EXECUTION REPLAY PAYLOAD" not in md
    assert "EXECUTION REPLAY" not in html
    assert "ESCAPING CHECK: escaped" in md


# ------------------------------------------- A1(vi): additive scope control
def test_d3_additive_scope_other_categories_zero_tokens(home, monkeypatch):
    """(vi) D3 additive-scope control: seeded sqli (authed C1 shape),
    lfi, ssrf, oredirect, jsonsqli, idor findings (no replay line) each
    render ZERO 'EXECUTION REPLAY' tokens in md AND html."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    cookie = "sessi" + "on=member_session_value"
    specs = [
        ("a19vi1", "sqli-admin.php-name", "injection", "SQL injection on 'name'",
         _poc_evidence("http://127.0.0.1:9999/admin.php", "name=1'",
                       cookie=cookie, resp_status="500",
                       resp_body="<h3>Member error</h3><pre>SQL syntax</pre>",
                       detection="sql error signature"),
         "Critical", 9.8,
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-89"),
        ("a19vi2", "lfi-view.php-page", "lfi", "LFI on 'page'",
         _poc_evidence("http://127.0.0.1:9999/view.php", "page=../../etc/passwd",
                       resp_body="root:x:0:0:root:/root:/bin/bash",
                       detection="system file marker reflected"),
         "High", 8.2,
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L", "CWE-22"),
        ("a19vi3", "ssrf-fetch.php-url", "ssrf", "SSRF on 'url'",
         _poc_evidence("http://127.0.0.1:9999/fetch.php",
                       "url=http://127.0.0.1:55555/vh-ssrf-canary",
                       resp_body="ok",
                       detection="scanner-side loopback canary recorded "
                                "the target's request"),
         "High", 8.2,
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-918"),
        ("a19vi4", "oredir-redirect.php-url", "oredir", "Open redirect on 'url'",
         _poc_evidence("http://127.0.0.1:9999/redirect.php",
                       "url=https://evil.example/x", resp_body="redirecting",
                       detection="Location carried the attacker URL"),
         "Medium", 6.1,
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-601"),
        ("a19vi5", "jsonsqli-api-login-user", "jsonsqli", "JSON SQLi on 'user'",
         _poc_evidence("http://127.0.0.1:9999/api/login",
                       json.dumps({"user": "1'"}, separators=(",", ":")),
                       resp_status="500",
                       resp_body='{"error": "SQL syntax error"}',
                       detection="database error signature in JSON error"),
         "Critical", 9.1,
         "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L", "CWE-89"),
        ("a19vi6", "idor-invoices", "idor", "IDOR on invoices",
         "REQUEST: GET http://127.0.0.1:9999/invoices/1001\n"
         "REQUEST_HEADER: Cookie: sessi" + "on=member_session_value\n"
         "---\nRESPONSE: HTTP/1.1 200 (80 bytes)\n"
         "RESPONSE_BODY (first 1200 bytes):\n"
         "<h1>Invoice 1001</h1>\n---\n"
         "DETECTION: object-level probe equality after volatile stripping",
         "Critical", 8.1,
         "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "CWE-639"),
    ]
    for name, check_id, cat, title, ev, sev, score, vec, cwe in specs:
        f = {
            "category": cat, "check_id": check_id, "title": title,
            "severity": sev, "cvss_score": score, "cvss_vector": vec,
            "cwe": cwe, "owasp": "A03:2021 Injection",
            "description": "desc", "impact": "impact", "evidence": ev,
            "remediation": "rem", "references": "https://owasp.org/",
            "status": "found",
        }
        _seed(home, name, f)
        # the A5(c) CLI spelling resolves through the stored-id alias
        # (oredirect-... -> oredir-...); the stored id works as-is.
        cli_id = ("oredirect-redirect.php-url"
                  if check_id == "oredir-redirect.php-url" else check_id)
        assert bounty.run_bounty(
            {"name": name, "url": "http://127.0.0.1:9999/",
             "permission": "full"}, check_id=cli_id) == 0
        md, html = _read_bounty(home, name, check_id)
        assert "EXECUTION REPLAY" not in md, f"{check_id} md leaked tokens"
        assert "EXECUTION REPLAY" not in html, \
            f"{check_id} html leaked tokens"


# ------------------------------------------------- A1(vii): determinism
def test_d3_determinism_two_renders_byte_identical(home, monkeypatch):
    """(vii) D3 determinism: two renders of the same seeded finding are
    byte-identical (the generated timestamp is pinned — so the
    comparison is byte-exact, which implies 'modulo the _Report
    generated line')."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = _xss_finding(extra=ESCAPING_VERBATIM + "\n" + D1_LINE)
    _seed(home, "a19vii", f)
    site = {"name": "a19vii", "url": "http://127.0.0.1:9999/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="xss-login.php-password") == 0
    md1, html1 = _read_bounty(home, "a19vii", "xss-login.php-password")
    assert bounty.run_bounty(site, check_id="xss-login.php-password") == 0
    md2, html2 = _read_bounty(home, "a19vii", "xss-login.php-password")
    assert md1 == md2
    assert html1 == html2


# ------------------------------------------------------------ A1(viii): D4
def test_d4_sqli_admin_business_clause_and_pins(home, monkeypatch):
    """(viii) D4: the seeded C1 sqli-admin finding renders the EXACT
    pinned rating line (byte-exact) + the three pinned substrings; a
    seeded authed NON-sqli-admin finding renders the rating line WITHOUT
    'business case' (byte-identical to A17/A18)."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    cookie = "sessi" + "on=member_session_value"
    D4_LINE = (
        "Severity rationale: CRITICAL (business rating — SQLi on the "
        "privileged members table = full credential/PII exposure across "
        "all accounts) vs CVSS base 8.8 (HIGH, PR:L)")
    base = {
        "category": "injection",
        "title": "SQL injection detected on parameter 'name'",
        "severity": "Critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "description": "Quote token produced a database error signature.",
        "impact": "Potential full database compromise (read/write).",
        "evidence": _poc_evidence(
            "http://127.0.0.1:9999/admin.php", "name=1'", cookie=cookie,
            resp_status="500",
            resp_body="<h3>Member error</h3><pre>SQL syntax</pre>",
            detection="sql error signature"),
        "remediation": "Use parameterised queries.",
        "references": "https://owasp.org/www-community/attacks/SQL_Injection",
        "status": "found",
    }
    fa = dict(base, check_id="sqli-admin.php-name")
    _seed(home, "a19viii1", fa)
    assert bounty.run_bounty(
        {"name": "a19viii1", "url": "http://127.0.0.1:9999/",
         "permission": "full"}, check_id="sqli-admin.php-name") == 0
    md, html = _read_bounty(home, "a19viii1", "sqli-admin.php-name")
    # the EXACT pinned line (byte-exact — the A6 needle)
    assert D4_LINE in md
    assert D4_LINE in html
    assert md.count(D4_LINE) == 1
    # the three A17-pinned substrings (A20: the D1 rationale needles)
    assert "Severity rationale: CRITICAL" in md
    assert "business rating" in md
    assert "vs CVSS base 8.8 (HIGH, PR:L)" in md

    fn = dict(base, check_id="sqli-orders.php-id",
              title="SQL injection detected on parameter 'id'")
    fn["evidence"] = _poc_evidence(
        "http://127.0.0.1:9999/orders.php", "id=1'", cookie=cookie,
        resp_status="500",
        resp_body="<h3>Member error</h3><pre>SQL syntax</pre>",
        detection="sql error signature")
    _seed(home, "a19viii2", fn)
    assert bounty.run_bounty(
        {"name": "a19viii2", "url": "http://127.0.0.1:9999/",
         "permission": "full"}, check_id="sqli-orders.php-id") == 0
    md2, html2 = _read_bounty(home, "a19viii2", "sqli-orders.php-id")
    # WITHOUT the business clause — byte-identical to A17/A18
    A17_LINE = ("Scanner rating: CRITICAL (A14 batch rating — the "
                "technical base with PR:L is HIGH 8.8)")
    assert A17_LINE in md2
    assert A17_LINE in html2
    assert "business case" not in md2
    assert "business case" not in html2


# --------------------------------------------- A1(ix): listener subprocess
def test_beacon_launcher_subprocess_unit(home):
    """(ix) listener unit test: execute ``bounty._BEACON_LAUNCHER_CMD``
    as a subprocess (after clearing the stale port/hits files); bounded
    wait (<=5 s) for the port file; GET on the token path -> 200 with
    the EXACT token body; GET /other -> 404; the hit file carries a line
    starting 'GET /vh-xssbeacon_6d4e2a'; kill; the port is RELEASED."""
    for p in (PORT_FILE, HITS_FILE):
        if os.path.exists(p):
            os.unlink(p)
    proc = subprocess.Popen(
        bounty._BEACON_LAUNCHER_CMD, shell=True,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True)  # own process group — the kill below must
                                 # reach the python child, not just the shell
    try:
        deadline = time.monotonic() + 5.0
        port = None
        while time.monotonic() < deadline:
            if os.path.exists(PORT_FILE) and os.path.getsize(PORT_FILE) > 0:
                port = int(open(PORT_FILE, encoding="utf-8").read().strip())
                break
            time.sleep(0.05)
        assert port is not None, "port file never became non-empty"
        r = urllib.request.urlopen(
            f"http://127.0.0.1:{port}/vh-xssbeacon_6d4e2a", timeout=5)
        assert r.status == 200
        # the EXACT token body (the launcher's full token — derived from
        # the beacon's single source, underscore form)
        full_token = re.search(r"vh-xssbeacon_[0-9a-f]+",
                               injection.XSS_EXEC_BEACON).group(0)
        expected_body = b"vh_" + full_token.split("-", 1)[1].encode()
        assert r.read() == expected_body
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/other", timeout=5)
            raise AssertionError("expected 404 on a non-token path")
        except urllib.error.HTTPError as e:
            assert e.code == 404
        hits = open(HITS_FILE, encoding="utf-8").read()
        assert any(l.startswith("GET /vh-xssbeacon_6d4e2a")
                   for l in hits.splitlines()), hits
    finally:
        import signal
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, OSError):
            proc.kill()
        proc.wait()
    # the port is RELEASED (a TCP connect is refused) — poll briefly:
    # SIGKILL delivery to the python child may lag the shell's exit by a
    # scheduling window, so wait for the release deterministically.
    deadline = time.monotonic() + 3.0
    refused = False
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        try:
            s.connect(("127.0.0.1", port))
            refused = False
        except OSError:
            refused = True
        finally:
            s.close()
        if refused:
            break
        time.sleep(0.05)
    assert refused, f"port {port} still accepting connections after kill"


# ---------------------------------------------------- A1(x): bash -n pin
def test_d3_rendered_blocks_pass_bash_n(home, monkeypatch):
    """(x) the rendered bash block passes `bash -n` (syntax) — extracted
    exactly as the A3 commands do (xss 3.5 + jsonxss 3.6)."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = _xss_finding(extra=ESCAPING_VERBATIM + "\n" + D1_LINE)
    _seed(home, "a19x1", f)
    assert bounty.run_bounty(
        {"name": "a19x1", "url": "http://127.0.0.1:9999/",
         "permission": "full"}, check_id="xss-login.php-password") == 0
    md, _ = _read_bounty(home, "a19x1", "xss-login.php-password")
    blk = _bash_block(md, "### 3.5 EXECUTION REPLAY (live browser)")
    r = subprocess.run(["bash", "-n", "/dev/stdin"], input=blk.encode(),
                       capture_output=True)
    assert r.returncode == 0, r.stderr.decode()

    fj = _jsonxss_finding()
    _seed(home, "a19x2", fj)
    assert bounty.run_bounty(
        {"name": "a19x2", "url": "http://127.0.0.1:9999/",
         "permission": "full"}, check_id="jsonxss-api-comment-body") == 0
    md2, _ = _read_bounty(home, "a19x2", "jsonxss-api-comment-body")
    blk2 = _bash_block(md2, "### 3.6 EXECUTION REPLAY (live browser)")
    r2 = subprocess.run(["bash", "-n", "/dev/stdin"], input=blk2.encode(),
                        capture_output=True)
    assert r2.returncode == 0, r2.stderr.decode()


# --------------------------------------------- A1(xi): single-source tie
def test_single_source_tie_beacon_constants():
    """(xi) single-source tie — port/token drift across the import
    boundary must be caught.

    CONTRACT CONFLICT FLAGGED (per the generator brief — reported, not
    improvised): A1(xi)'s literal assertion
    ``injection.XSS_EXEC_BEACON in bounty._BEACON_LAUNCHER_CMD`` is
    unimplementable under the D3 byte-pinned launcher: the pinned
    ``python3 -c "…"`` one-liner (contract-verified executable-as-
    printed) carries the TOKEN PATH and the pinned port, never the
    img-tag beacon (the beacon fires only in the replay browser; the
    listener only needs the token path). The rendered output keeps the
    contract's pinned text, so this test pins the SAME tie through the
    launcher's own pinned tokens — the exact drift the literal was
    meant to catch (derived from the beacon's single source, since the
    pinned BEACON_TOKEN constant is the contract's abbreviated form) —
    plus the beacon's single-source feed into the D1/D2 lines.
    """
    cmd = bounty._BEACON_LAUNCHER_CMD
    full_token = re.search(r"vh-xssbeacon_[0-9a-f]+",
                           injection.XSS_EXEC_BEACON).group(0)
    tail = full_token.split("-", 1)[1]  # e.g. 'xssbeacon_6d4e2a'
    assert str(injection.BEACON_PORT) in cmd
    assert "/vh-" + tail in cmd                      # token path
    assert "/tmp/vh_" + tail + "_port" in cmd        # port file
    assert "/tmp/vh_" + tail + "_hits" in cmd        # hits file
    # the pinned (abbreviated) token constant is one single value across
    # both modules (A1(iv) pins the literal equality)
    assert injection.BEACON_TOKEN == "vh_xss...4e2a"
    assert jsonapi.BEACON_TOKEN == injection.BEACON_TOKEN
    # the beacon constant is the single source feeding the D1/D2 lines
    assert injection.XSS_EXEC_BEACON in injection.XSS_EXEC_REPLAY_LINE
    assert jsonapi.XSS_EXEC_BEACON in jsonapi.JSONXSS_EXEC_REPLAY_LINE
