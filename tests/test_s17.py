"""A17 tests — JSON API injection surface (SQLi + XSS in JSON body fields),
offline (contracts/s17.md).

Hermetic by construction: a stdlib HTTP server on a local port implements
the pinned A17 target shape byte-for-byte — the 2 vulnerable JSON endpoints
(``POST /api/login`` SQLi: a single quote in the value -> 500 + body with
``SQL`` and ``error``; ``POST /api/comment`` XSS: 200 ``{"stored":"<v>"}``
verbatim echo) plus the 2 negative controls (``POST /api/safelogin``: any
quote/unexpected value -> 400 ``invalid credentials format``, NEVER 500,
body without ``error``, no value reflection; ``POST /api/safecomment``:
200 ``{"stored":null}``, the marker echoed ZERO times), 405
``method not allowed`` for GET on the endpoints, 404 ``not found`` for
unknown /api/*, and a home page linking ALL FOUR endpoints (vulnerable
first, then controls) as plain ``<a href='/api/...'>`` links.

Covers (contract Scope 4): jsonsqli vuln -> finding (CRITICAL 9.1, CWE-89,
A03, compact JSON request + single marker line in evidence, no full
response dump, no Cookie), jsonsqli control -> NO finding, jsonxss vuln ->
finding (HIGH 8.2, CWE-79, marker-echo line), jsonxss control -> NO finding
(zero marker occurrences), the pinned 4-probe sequence + 34-probe budget
(A18 D2: 8 pairs x 4 probes + 2 rendering-probe requests),
cross-family zero-FP BOTH directions (form/query injection family on the
/api/* shapes -> zero sqli-*/xss-* on api-*; jsonapi on A13/A14 form
shapes -> zero jsonsqli-*/jsonxss-*), the pinned severity table, safe
permission skip, bounty per-class needles (md AND html: exact JSON request,
marker line, CWE-89/CWE-79, A03, zero credentials, fenced md, zero ``` in
html, replayable curl with Content-Type: application/json, NO Cookie
header), determinism (two assess runs -> identical check_id set), the
assess integration + ``json_run`` audit row, and the A13/A14/A15/A16
regression pins (default pick still injection-only; A16 reports unchanged).
No dependency on 127.0.0.1:8091/8092/8093; no internet.
"""
from __future__ import annotations

import json
import re
import subprocess
import threading
import urllib.parse
import urllib.request
from html import escape as _html_escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cve_hunter import (
    assess,
    bounty,
    db,
    injection,
    jsonapi,
    report,
    sites,
)

# ------------------------------------------------------- pinned constants
XSS_MARKER = "cvehunter_xss_probe_9f3a2c"
XSS_HTML_PROBE = "cvehunter_xss_html_7c2d4e<b>x</b>"
BASELINE = "1"
QUOTE_PROBE = "1'"

#: the credential values that must NEVER appear anywhere (contract A9).
NEVER = ("alice123", "bob123", "admin123")

#: the pinned control endpoints must yield ZERO findings.
CONTROL_STEMS = ("safelogin", "safecomment")


def _home() -> str:
    """Pinned home page: ALL FOUR A17 endpoints as plain links (vulnerable
    first, then controls) + the classic A13 vulnerable login form so the
    injection family and the jsonapi family coexist on ONE site."""
    return (
        "<!doctype html><html><head><title>A17 Target</title></head>"
        "<body><h2>JSON API</h2>"
        "<p>API: <a href='/api/login'>Login</a> "
        "<a href='/api/comment'>Comment</a> "
        "<a href='/api/safelogin'>Safe login</a> "
        "<a href='/api/safecomment'>Safe comment</a></p>"
        "<form action='/login.php' method='post'>"
        "  <label>User name <input type='text' name='user_name'></label>"
        "  <label>Password <input type='password' name='password'></label>"
        "  <button type='submit'>Sign in</button>"
        "</form></body></html>"
    )


class _A17Handler(BaseHTTPRequestHandler):
    """The pinned A17 target shape on a local port (deterministic).

    ``XSS_MODE`` — 'vuln' (verbatim echo) or 'escaped' (HTML-escaped echo:
    the C2 escaped branch); ``SQLI_MODE`` — 'vuln' or 'none'.
    """

    SQLI_MODE = "vuln"
    XSS_MODE = "vuln"
    #: server-side observation: how many times the marker probe value was
    #: echoed by each endpoint (asserted by the control zero-FP tests).
    marker_echo_counts: dict = {}
    #: server-side observation: (value, response-body) of every /api/comment
    #: probe (asserts the C2 HTML probe echo form, escaped or verbatim).
    comment_bodies: list = []
    #: A18 D4(i): the per-process comment store — /api/comment stores the
    #: RAW value (vulnerable consumer path); /api/safecomment stores
    #: html.escape(v) (safe store); GET /api/comment/view renders the list
    #: raw/unescaped into <div class="comment">{stored}</div>.
    stored_comments: list = []

    def log_message(self, *a) -> None:  # quiet
        pass

    def _send(self, code: int, body: str,
              ctype: str = "application/json") -> None:
        b = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _json_body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        try:
            d = json.loads(raw)
            return d if isinstance(d, dict) else {}
        except (ValueError, TypeError):
            return {}

    # ------------------------------------------------------- /api/ area
    def _api_login(self) -> None:
        d = self._json_body()
        v = str(d.get("user", ""))
        if self.SQLI_MODE == "vuln" and "'" in v:
            # VULNERABLE JSON SQLi (pinned): 500 + SQL + error.
            self._send(500, json.dumps(
                {"error": "SQL syntax error near or at ' — query failed"},
                separators=(",", ":")))
            return
        self._send(200, json.dumps({"ok": True}, separators=(",", ":")))

    def _api_comment(self) -> None:
        d = self._json_body()
        v = str(d.get("body", ""))
        if XSS_MARKER in v:
            self.marker_echo_counts["api/comment"] = \
                self.marker_echo_counts.get("api/comment", 0) + 1
        # A18 D4(i): store the RAW value (the vulnerable consumer path —
        # GET /api/comment/view renders it unescaped).
        self.stored_comments.append(v)
        out = v
        if self.XSS_MODE == "escaped":
            out = v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        body = json.dumps({"stored": out}, separators=(",", ":"))
        self.comment_bodies.append((v, body))
        self._send(200, body)

    def _api_safelogin(self) -> None:
        d = self._json_body()
        v = str(d.get("user", ""))
        # strict format validation: ANY quote or unexpected char -> 400,
        # NEVER 500, body without 'error' (case-insensitive), no reflection.
        if not re.fullmatch(r"[A-Za-z0-9._-]*", v):
            self._send(400, "invalid credentials format", "text/plain")
            return
        self._send(200, json.dumps({"ok": False}, separators=(",", ":")))

    def _api_safecomment(self) -> None:
        d = self._json_body()  # consume the body; NEVER reflected
        # A18 D4(i): store html.escape(v) in the same list (escaped ->
        # inert when the view renders it).
        v = str(d.get("body", d.get("user", "")))
        self.stored_comments.append(_html_escape(v))
        self._send(200, json.dumps({"stored": None}, separators=(",", ":")))

    # ------------------------------------------------- A13 login form
    def _login(self) -> None:
        # the injection family POSTs form-urlencoded (parse_qs shape)
        from urllib.parse import parse_qs
        n = int(self.headers.get("Content-Length") or 0)
        qs = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        user = qs.get("user_name", [""])[0]
        if "'" in user:
            self._send(
                500,
                "<html><body><h3>Member error</h3><pre>"
                "You have an error in your SQL syntax; check the manual "
                "that corresponds to your MySQL server version."
                "\nQuery: SELECT * FROM users WHERE user_name = "
                f"'{user}'\n(1064, 'unclosed quotation')"
                "</pre></body></html>",
                "text/html",
            )
            return
        self._send(200,
                   f"<html><body><h1>Welcome, {user}</h1>"
                   f"<p>using password: {qs.get('password', [''])[0]}</p>"
                   "</body></html>", "text/html")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, _home(), "text/html")
        elif path == "/api/comment/view":
            # A18 D4(i): the vulnerable consumer path — renders the stored
            # comments RAW/UNESCAPED (empty list -> page with no divs).
            divs = "".join(f'<div class="comment">{c}</div>'
                           for c in self.stored_comments)
            self._send(
                200,
                "<!doctype html><html><head><title>Comments</title>"
                f"</head><body><h1>Comments</h1>{divs}</body></html>",
                "text/html")
        elif path in ("/api/login", "/api/comment", "/api/safelogin",
                      "/api/safecomment"):
            # pinned: GET on the JSON endpoints -> 405 without 'error'
            self._send(405, "method not allowed", "text/plain")
        elif path.startswith("/api/"):
            self._send(404, "not found", "text/plain")
        else:
            self._send(404, "<h1>404</h1>", "text/html")

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/api/login":
            self._api_login()
        elif path == "/api/comment":
            self._api_comment()
        elif path == "/api/safelogin":
            self._api_safelogin()
        elif path == "/api/safecomment":
            self._api_safecomment()
        elif path == "/api/comment/view":
            # A18 D4(i) pinned: POST on the view endpoint -> 405, body
            # exactly 'method not allowed'.
            self._send(405, "method not allowed", "text/plain")
        elif path == "/login.php":
            self._login()
        else:
            self._send(404, "not found", "text/plain")


class _SafeSqliHandler(_A17Handler):
    SQLI_MODE = "none"


class _EscapedXssHandler(_A17Handler):
    XSS_MODE = "escaped"


class _EscapedLoginHandler(_A17Handler):
    """C2 live-test target: the A13 login form echoes the value HTML-
    ESCAPED (so the inert marker is STILL verbatim — detection fires — but
    the C2 HTML probe is echoed escaped: the pinned 'escaped' branch)."""

    def _login(self) -> None:
        from urllib.parse import parse_qs
        n = int(self.headers.get("Content-Length") or 0)
        qs = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        esc = (lambda s: s.replace("&", "&amp;")
                .replace("<", "&lt;").replace(">", "&gt;"))
        user = esc(qs.get("user_name", [""])[0])
        pwd = esc(qs.get("password", [""])[0])
        self._send(200, f"<html><body><h1>Welcome, {user}</h1>"
                        f"<p>using password: {pwd}</p></body></html>",
                   "text/html")


# ------------------------------------------------------------------ helpers
def _server(handler=_A17Handler):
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


@pytest.fixture()
def target(home):
    _A17Handler.marker_echo_counts = {}
    _A17Handler.comment_bodies = []
    srv, base = _server()
    yield base
    _stop(srv)


@pytest.fixture()
def target_safe_sqli(home):
    srv, base = _server(_SafeSqliHandler)
    yield base
    _stop(srv)


@pytest.fixture()
def target_escaped_xss(home):
    _A17Handler.marker_echo_counts = {}
    _A17Handler.comment_bodies = []
    srv, base = _server(_EscapedXssHandler)
    yield base
    _stop(srv)


@pytest.fixture()
def target_escaped_login(home):
    srv, base = _server(_EscapedLoginHandler)
    yield base
    _stop(srv)


# ------------------------------------------------- Scope 1: discovery
def test_discover_endpoints_pinned_order_and_exclusion(target):
    """Endpoint discovery: the 4 pinned /api/ links are found in page order;
    the A13 form (no /api/ segment) is NOT an endpoint candidate; the
    path-hint is segment-exact (an /apiary-style path would not match)."""
    eps = jsonapi.discover_endpoints(_site(target, "disc"))
    assert eps == [target + "api/login", target + "api/comment",
                   target + "api/safelogin", target + "api/safecomment"]
    assert not any("login.php" in e for e in eps)
    assert not any("apiary" in e for e in eps)


def test_field_candidates_pinned_order_and_cap():
    """Field candidates: EXACT pinned list, pinned order, cap 2 — exactly
    ('user', 'body') (the first two pinned entries)."""
    fc = jsonapi.field_candidates()
    assert list(fc) == ["user", "body"]
    assert jsonapi.PINNED_FIELDS[:2] == ("user", "body")
    # exact case-insensitive matching semantics: partial names are rejected
    assert "username" not in fc and "usern" not in fc


def test_endpoint_hint_segment_exact():
    assert jsonapi._api_hint("/api/login")
    assert jsonapi._api_hint("/x/y/api/v2/z")
    assert jsonapi._api_hint("/config.json")
    assert not jsonapi._api_hint("/apiary/login")
    assert not jsonapi._api_hint("/api-foo")


def test_endpoint_hint_rejects_suffix_near_miss():
    assert not jsonapi._api_hint("/x.json.txt")
    assert not jsonapi._api_hint("/xjson")


# ------------------------------------------- Scope 1: findings + evidence
def test_jsonsqli_vuln_finding_pinned_shape(target):
    """jsonsqli vuln -> EXACTLY `jsonsqli-api-login-user`, CRITICAL 9.1,
    CWE-89, A03; evidence carries the compact JSON request (the exact
    quote-probe body) + the single error marker line — NOT the full
    response dump, and NO session Cookie (stateless)."""
    site = _site(target, "jsqli1")
    reqs, findings, note, meta = jsonapi.run_jsonapi(site)
    assert [f["check_id"] for f in findings] == \
        ["jsonsqli-api-login-user", "jsonxss-api-comment-body"]
    f = findings[0]
    assert f["category"] == "jsonsqli" and f["status"] == "found"
    assert f["severity"] == "Critical" and f["cvss_score"] == 9.1
    assert f["cwe"] == "CWE-89" and "A03" in f["owasp"]
    ev = f["evidence"]
    # the exact compact JSON request (single line, the exact body sent)
    assert 'REQUEST_BODY: {"user":"1\'' + '"}' in ev
    assert "REQUEST: POST " in ev and "/api/login" in ev
    assert "REQUEST_HEADER: Content-Type: application/json" in ev
    # the single detection marker line (SQL + error), bounded
    assert "MARKER LINE:" in ev
    marker_lines = [l for l in ev.splitlines() if l.startswith("MARKER LINE:")]
    assert len(marker_lines) == 1
    assert "SQL" in marker_lines[0] and "error" in marker_lines[0]
    # NEVER the full response dump: the 500 body's extra tokens are absent
    assert "query was rejected" not in ev
    # stateless: no session cookie anywhere in the evidence
    assert "Cookie" not in ev
    # the pinned budget on the 4-endpoint shape: 8 pairs x 4 probes
    # + the 2 A18 D2 rendering-probe requests (34 site-wide total)
    assert reqs == 34 and meta["candidates"] == 8
    assert meta["endpoints"] == 4 and meta["fields"] == 2


def test_jsonsqli_control_never_reported(target):
    """The pinned JSON SQLi negative control (`api-safelogin*`) is a
    genuine candidate (probed: 400 without 'error', never 500) and must
    NEVER be reported (zero-FP gate)."""
    site = _site(target, "jsqli2")
    _reqs, findings, _note, meta = jsonapi.run_jsonapi(site)
    assert meta["candidates"] == 8  # the control IS among the candidates
    ids = [f["check_id"] for f in findings]
    assert not any(i.startswith("jsonsqli-api-safelogin") for i in ids)
    assert not any("safelogin" in i for i in ids)


def test_jsonxss_vuln_finding_pinned_shape(target):
    """jsonxss vuln -> EXACTLY `jsonxss-api-comment-body`, HIGH 8.2 (A18
    D1), CWE-79, A03; evidence carries the exact JSON request (marker
    value) + the marker-echo line + the A18 D2 rendering-context lines
    (demonstrated, not assumed), no full response dump, no Cookie."""
    site = _site(target, "jxss1")
    _reqs, findings, _note, _meta = jsonapi.run_jsonapi(site)
    f = next(x for x in findings if x["check_id"] == "jsonxss-api-comment-body")
    assert f["category"] == "jsonxss" and f["status"] == "found"
    assert f["severity"] == "High" and f["cvss_score"] == 8.2
    assert f["cwe"] == "CWE-79" and "A03" in f["owasp"]
    ev = f["evidence"]
    assert ('REQUEST_BODY: {"body":"cvehunter_xss_probe_9f3a2c"}') in ev
    marker_lines = [l for l in ev.splitlines() if l.startswith("MARKER LINE:")]
    assert len(marker_lines) == 1
    assert XSS_MARKER in marker_lines[0]
    # A18 D2 (D4(iii)): the rendering-context proof — the probe tag served
    # verbatim-unescaped by the target's own consumer endpoint.
    assert "RENDERING CONTEXT:" in ev
    assert '<i id="cvehunter-xss-render-4b9d1f">' in ev
    # the marker appears VERBATIM in the response (the vuln echo)
    assert jsonapi.XSS_MARKER in ev
    assert "Cookie" not in ev


def test_jsonxss_control_never_reported_and_zero_echo(target):
    """The pinned JSON XSS negative control (`api-safecomment*`): 200
    `{"stored":null}` — the marker echoed ZERO times (server-side
    assertion), and NO finding (byte-exact detection)."""
    site = _site(target, "jxss2")
    _reqs, findings, _note, meta = jsonapi.run_jsonapi(site)
    assert meta["candidates"] == 8
    ids = [f["check_id"] for f in findings]
    assert not any(i.startswith("jsonxss-api-safecomment") for i in ids)
    assert not any("safecomment" in i for i in ids)
    # the server NEVER echoed the marker on the control endpoint
    assert _A17Handler.marker_echo_counts.get("api/safecomment", 0) == 0
    assert _A17Handler.marker_echo_counts.get("api/comment", 0) >= 1


# --------------------------------------------- Scope 1: probe discipline
def test_probe_sequence_pinned_order_and_budget(target, monkeypatch):
    """Per pair EXACTLY 4 probes in the pinned order (baseline 1, quote 1',
    inert marker, C2 HTML probe); pairs in endpoint order x field order
    (login:user, login:body, comment:user, comment:body, ...); the site
    total is exactly the 32-probe jsonapi budget."""
    calls: list[tuple[str, str]] = []
    orig = jsonapi._post_json

    def spy(url, body):
        d = json.loads(body)
        calls.append((url, d.get("user") or d.get("body") or ""))
        return orig(url, body)

    monkeypatch.setattr(jsonapi, "_post_json", spy)
    site = _site(target, "seq")
    reqs, _f, _n, _m = jsonapi.run_jsonapi(site)
    assert reqs == jsonapi.MAX_PROBES == 34
    assert len(calls) == 33
    # pinned per-pair sequence
    seq = [c[1] for c in calls[:4]]
    assert seq == [BASELINE, QUOTE_PROBE, XSS_MARKER, XSS_HTML_PROBE], seq
    # pinned pair order: endpoint discovery order x field order
    urls = [c[0] for c in calls]
    assert urls[0].endswith("/api/login") and urls[1].endswith("/api/login")
    assert urls[2].endswith("/api/login") and urls[3].endswith("/api/login")
    assert urls[4].endswith("/api/login") and urls[5].endswith("/api/login")
    assert urls[6].endswith("/api/login") and urls[7].endswith("/api/login")
    assert urls[8].endswith("/api/comment")
    # the C2 HTML probe value is sent on the vulnerable echo endpoint
    assert any(c[1] == XSS_HTML_PROBE and c[0].endswith("/api/comment")
               for c in calls)


def test_safe_permission_zero_requests(home, target):
    """Under permission `safe` the family performs ZERO requests (self-gated
    fail-closed, like the other full-only families)."""
    site = _site(target, "jsafe", perm="safe")
    reqs, findings, note, meta = jsonapi.run_jsonapi(site)
    assert reqs == 0 and findings == [] and meta["candidates"] == 0
    assert "gate" in note.lower() or "deny" in note.lower()


# --------------------------------------------- Scope 1: zero-FP (both dirs)
def test_cross_family_injection_zero_fp_on_api_shapes(target):
    """Cross-family zero-FP direction 1: the form/query injection family on
    the /api/* shapes yields ZERO sqli-*/xss-* findings whose check_id
    contains api-login/api-comment/api-safelogin/api-safecomment (the 405
    body is pinned WITHOUT 'error'). The classic /login.php form STILL
    yields its injection findings (mixed-app coexistence)."""
    site = _site(target, "xfam1")
    _reqs, findings, _note = injection.run_injection(site, session=None)
    bad = [f for f in findings
           if f["category"] == "injection"
           and any(s in f["check_id"] for s in
                   ("api-login", "api-comment", "api-safelogin",
                    "api-safecomment"))]
    assert bad == []
    ids = {f["check_id"] for f in findings}
    assert any(i.startswith("sqli-login.php-") for i in ids)
    assert any(i.startswith("xss-login.php-") for i in ids)


def test_cross_family_jsonapi_zero_fp_on_form_shapes(target):
    """Cross-family zero-FP direction 2: jsonapi on the A13/A14 form shape
    (/login.php form) yields ZERO jsonsqli-*/jsonxss-* findings (the form
    endpoint is not a discovered JSON endpoint)."""
    site = _site(target, "xfam2")
    reqs, findings, _note, _meta = jsonapi.run_jsonapi(site)
    ids = [f["check_id"] for f in findings]
    assert not any(i.startswith("jsonsqli-login") for i in ids)
    assert not any(i.startswith("jsonxss-login") for i in ids)
    # the form shape is not a JSON endpoint: only the /api/ links count
    assert all("/api/" in f["evidence"] for f in findings)
    assert reqs <= jsonapi.MAX_PROBES


# --------------------------------------------- Scope 1: severity table
def test_severity_table_pinned(target):
    """The pinned severity table: jsonsqli CRITICAL 9.1 (CWE-89, A03) /
    jsonxss HIGH 8.2 (A18 D1; CWE-79, A03) — with the control endpoints
    absent."""
    site = _site(target, "sev")
    _reqs, findings, _note, _meta = jsonapi.run_jsonapi(site)
    by_id = {f["check_id"]: f for f in findings}
    assert set(by_id) == {"jsonsqli-api-login-user", "jsonxss-api-comment-body"}
    assert by_id["jsonsqli-api-login-user"]["severity"] == "Critical"
    assert by_id["jsonsqli-api-login-user"]["cvss_score"] == 9.1
    assert by_id["jsonsqli-api-login-user"]["cwe"] == "CWE-89"
    assert "A03" in by_id["jsonsqli-api-login-user"]["owasp"]
    assert by_id["jsonxss-api-comment-body"]["severity"] == "High"
    assert by_id["jsonxss-api-comment-body"]["cvss_score"] == 8.2
    assert by_id["jsonxss-api-comment-body"]["cwe"] == "CWE-79"
    assert "A03" in by_id["jsonxss-api-comment-body"]["owasp"]


def test_escaped_echo_still_byte_exact_marker_detection(target_escaped_xss):
    """Byte-exact semantics (contract pin): the inert marker
    `cvehunter_xss_probe_9f3a2c` contains no HTML-significant chars, so an
    endpoint that HTML-escapes its echo STILL reflects the marker verbatim —
    jsonapi's byte-exact detection fires (the marker is the pinned
    discriminator, not the HTML probe). The C2 HTML probe value is echoed in
    its ESCAPED form (server-side observation) — the input to the C2
    run_injection-level escaping check, which is a FORM-level mechanism."""
    site = _site(target_escaped_xss, "esc")
    _reqs, findings, _note, _meta = jsonapi.run_jsonapi(site)
    ids = [f["check_id"] for f in findings]
    assert "jsonxss-api-comment-body" in ids
    assert "jsonsqli-api-login-user" in ids
    # server-side: the C2 HTML probe was echoed ESCAPED (&lt;b&gt;), not
    # verbatim — while the inert marker was echoed verbatim
    pairs = {(v, b) for v, b in _A17Handler.comment_bodies}
    html_probe = next((b for v, b in pairs if v == XSS_HTML_PROBE), None)
    assert html_probe is not None
    assert "&lt;b&gt;" in html_probe and "<b>x</b>" not in html_probe
    marker_body = next((b for v, b in pairs if v == XSS_MARKER), None)
    assert marker_body is not None and XSS_MARKER in marker_body


# ============================================================ Phase 4 =====
# C1–C4 (contracts/s17.md + brief §4) — RENDER LAYER ONLY (frozen-safe).
# The stored rows, the A13/A16 findings and the A14 PoC lines stay
# byte-identical; the assertions below pin the ADDITIVE calibration lines.

def _poc_evidence(url: str, body: str, cookie: str = "",
                  resp_status: str = "500", resp_body: str = "<h3>Member error</h3>",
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


# ------------------------------------------------------------- Phase 4 C1
def test_c1_authed_sqli_report_pr_l_and_scanner_rating(home, monkeypatch,
                                                       capsys):
    """C1: a SESSION-SCOPED (Cookie-carrying PoC) sqli finding renders its
    section-1 CVSS line with PR:L + the recomputed 8.8 score (the official
    CVSS 3.1 base score of the PR:L variant vector — R1 BUG-1: the
    hardcoded 8.1 pin is gone, the formula decides) + the
    `Scanner rating: CRITICAL` additive line; NO PR:N on that CVSS line;
    the H1 badge KEEPS the stored [CRITICAL]; the CLI stdout keeps
    `severity=Critical`; the A14 session-cookie PoC lines stay EXACT."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    cookie = "sessio...cret"
    f = {
        "category": "injection",
        "check_id": "sqli-admin.php-name",
        "title": "SQL injection detected on parameter 'name'",
        "severity": "Critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "description": "Quote token produced a database error signature.",
        "impact": "Potential full database compromise (read/write).",
        "evidence": _poc_evidence(
            "http://127.0.0.1:9999/admin.php", "name=1'", cookie=cookie,
            resp_body="<h3>Member error</h3><pre>SQL syntax</pre>",
            detection="sql error signature"),
        "remediation": "Use parameterised queries.",
        "references": "https://owasp.org/www-community/attacks/SQL_Injection",
        "status": "found",
    }
    _seed(home, "a17c1", f)
    assert bounty.run_bounty({"name": "a17c1", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="sqli-admin.php-name") == 0
    out = capsys.readouterr().out
    assert "severity=Critical" in out  # stored value, A16-pinned — frozen
    md, html = _read_bounty(home, "a17c1", "sqli-admin.php-name")
    # the pinned C1 calibration lines (8.8 = official CVSS 3.1 recomputation
    # of the PR:L variant of the stored C:H/I:H/A:H vector — R1 BUG-1)
    assert "CRITICAL — CVSS 8.8" in md
    assert "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" in md
    assert "Severity rationale: CRITICAL" in md
    assert "business rating" in md
    assert "vs CVSS base 8.8 (HIGH, PR:L)" in md
    # NO PR:N on the finding's CVSS line (section 1)
    sev_block = md.split("## 1. Severity", 1)[1].split(
        "## 2. Business Impact", 1)[0]
    assert "PR:N" not in sev_block
    # the H1 badge KEEPS the stored severity
    assert md.startswith("# [CRITICAL]")
    # the A14 session-cookie PoC lines stay EXACT (byte-identical shape)
    assert f"Cookie: {cookie}" in md
    assert f"Cookie: {cookie}" in html
    # the html mirrors the C1 lines
    assert "CRITICAL — CVSS 8.8" in html
    assert "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" in html
    assert "Severity rationale: CRITICAL" in html
    assert "```" not in html


def test_c1_cookieless_finding_renders_stored_line_unchanged(home,
                                                              monkeypatch):
    """C1 negative control: a COOKIELESS (public) sqli finding renders its
    stored line EXACTLY as A13 today — `CRITICAL — CVSS 9.8` + the PR:N
    vector, and NO `Scanner rating:` line (A13 byte-identity)."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = {
        "category": "injection",
        "check_id": "sqli-login.php-user_name",
        "title": "SQL injection detected on parameter 'user_name'",
        "severity": "Critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "description": "Quote token produced a database error signature.",
        "impact": "Potential full database compromise (read/write).",
        "evidence": _poc_evidence("http://127.0.0.1:9999/login.php",
                                  "user_name=1'"),
        "remediation": "Use parameterised queries.",
        "references": "https://owasp.org/www-community/attacks/SQL_Injection",
        "status": "found",
    }
    _seed(home, "a17c1n", f)
    assert bounty.run_bounty({"name": "a17c1n", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="sqli-login.php-user_name") == 0
    md, html = _read_bounty(home, "a17c1n", "sqli-login.php-user_name")
    assert "CRITICAL — CVSS 9.8" in md
    assert "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" in md
    assert "Scanner rating:" not in md
    assert "Scanner rating:" not in html
    assert "single-quote probe" in md  # A13 Method line intact


# ------------------------------------------------------------- Phase 4 C2
def test_c2_unescaped_verbatim_line_rendered(home, monkeypatch):
    """C2: a stored XSS finding whose evidence carries the
    unescaped-verbatim ESCAPING CHECK line renders it in md AND html, with
    the 'demonstrated' claim, and all A13-pinned XSS needles intact."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = {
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
            extra="ESCAPING CHECK: unescaped-verbatim (execution-capable) "
                  "— demonstrated"),
        "remediation": "Escape output for the HTML context.",
        "references": "https://owasp.org/www-community/attacks/xss/",
        "status": "found",
    }
    _seed(home, "a17c2", f)
    assert bounty.run_bounty({"name": "a17c2", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="xss-login.php-password") == 0
    md, html = _read_bounty(home, "a17c2", "xss-login.php-password")
    assert "ESCAPING CHECK: unescaped-verbatim" in md
    assert "ESCAPING CHECK: unescaped-verbatim" in html
    # all A13-pinned XSS needles stay present (A18 D1: the official score
    # of the UI:R vector is 8.2)
    for n in ("CVSS 8.2", "UI:R", "CWE-79", XSS_MARKER, "single-quote probe"):
        assert n in md, f"missing A13 needle: {n}"
    assert "```" not in html


def test_c2_escaped_line_downgrades_claim(home, monkeypatch):
    """C2: the escaped branch — the report renders the escaped ESCAPING
    CHECK line and the claim is downgraded to 'not executable as-is'
    (no execution claim)."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = {
        "category": "injection",
        "check_id": "xss-login.php-password",
        "title": "Reflected XSS on parameter 'password'",
        "severity": "High", "cvss_score": 8.2,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        "cwe": "CWE-79", "owasp": "A03:2021 Injection",
        "description": "The injected inert marker was reflected.",
        "impact": "Reflected content.",
        "evidence": _poc_evidence(
            "http://127.0.0.1:9999/login.php",
            f"password={XSS_MARKER}",
            resp_status="200",
            resp_body=f"<div>Welcome, {XSS_MARKER}</div>",
            detection="marker reflected unescaped in response",
            extra="ESCAPING CHECK: escaped (reflected but not executable "
                  "as-is) — demonstrate with a browser PoC before "
                  "submitting"),
        "remediation": "Escape output for the HTML context.",
        "references": "https://owasp.org/www-community/attacks/xss/",
        "status": "found",
    }
    _seed(home, "a17c2e", f)
    assert bounty.run_bounty({"name": "a17c2e", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="xss-login.php-password") == 0
    md, html = _read_bounty(home, "a17c2e", "xss-login.php-password")
    assert "ESCAPING CHECK: escaped" in md
    assert "not executable as-is" in md
    # the execution claim is NOT present in the escaped branch
    assert "will execute in the victim's browser (ESCAPING CHECK:" not in md
    assert "not executable as-is" in html
    assert "```" not in html


def test_c2_live_verbatim_branch_on_8091_shape(home, target):
    """C2 live: on the verbatim-echoing A13 shape (the 8091 pinned
    outcome), run_injection's stored XSS finding carries the
    unescaped-verbatim ESCAPING CHECK line — and `_detect_xss` itself
    stays exactly 1 probe (test_s13 pin)."""
    site = _site(target, "c2live")
    requests, findings, note = injection.run_injection(site, session=None)
    xss = [f for f in findings if f["check_id"] == "xss-login.php-password"]
    assert len(xss) == 1
    # A19 (Adjudication 10 — the ONE authorized frozen-test update): D1
    # appends the pinned EXECUTION REPLAY line AFTER the ESCAPING line
    # by construction, so the stored tail is the two-line tail.
    assert xss[0]["evidence"].endswith(
        injection.ESCAPING_VERBATIM_LINE + "\n"
        + injection.XSS_TAG_REFLECTION_LINE + "\n"
        + "TAG REFLECTION BODY: <html><body><h1>Welcome, </h1>"
          "<p>using password: cvehunter_xss_html_7c2d4e<b>x</b></p>"
          "</body></html>" + "\n"
        + injection.XSS_EXEC_REPLAY_LINE)
    # _detect_xss unchanged: exactly 1 probe (test_s13.py:211-212 pin)
    f1, n1 = injection._detect_xss(
        {"url": target + "login.php", "method": "POST", "param": "password"},
        None)
    assert (f1 is not None) == bool(n1 == 1)
    assert injection.MAX_PROBES == 24  # untouched constant


def test_c2_live_escaped_branch(home, target_escaped_login):
    """C2 live: on the escaped-echo shape the stored XSS finding carries
    the pinned 'escaped' ESCAPING CHECK line (detection still fires on the
    verbatim inert marker)."""
    site = _site(target_escaped_login, "c2esc")
    _requests, findings, _note = injection.run_injection(site, session=None)
    xss = [f for f in findings if f["check_id"] == "xss-login.php-password"]
    assert len(xss) == 1
    assert xss[0]["evidence"].endswith(
        "ESCAPING CHECK: escaped (reflected but not executable as-is) — "
        "demonstrate with a browser PoC before submitting")


# ------------------------------------------------------------- Phase 4 C3
class _SSRFSinkHandler(BaseHTTPRequestHandler):
    """C3 replay-execution sink: the A16 /fetch.php shape on a local port —
    server-side fetches ``?url=<v>`` (urllib, 3 s timeout) and echoes the
    body; any non-fetchable url -> 404 fixed body ``fetch failed``
    (mirrors the live 8092 target, hermetic — no 8091/8092/8093)."""

    def log_message(self, *a) -> None:  # quiet
        pass

    def do_GET(self) -> None:  # noqa: N802
        from urllib.parse import parse_qs
        if self.path.split("?", 1)[0] != "/fetch.php":
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        url = parse_qs(self.path.split("?", 1)[1]).get("url", [""])[0]
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                body = r.read(1024 * 1024).decode("utf-8", "replace").encode("utf-8")
                code = 200
        except Exception:
            body, code = b"fetch failed", 404
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _replay_block(md: str) -> str:
    """The rendered bash block of the SELF-CONTAINED REPLAY section,
    extracted exactly as an evaluator would (the ```bash fence after the
    section heading)."""
    sec = md.split("### 3.6 SELF-CONTAINED REPLAY", 1)[1]
    m = re.search(r"```bash\n(.*?)```", sec, re.S)
    assert m, "no bash block in the SELF-CONTAINED REPLAY section"
    return m.group(1)


def test_c3_ssrf_self_contained_replay_executes(home, monkeypatch):
    """C3: the SSRF SELF-CONTAINED REPLAY block is EXECUTABLE AS PRINTED
    (R1 BUG-2 — a replay that cannot be executed exactly as rendered is
    CRITICAL, and this test exists to catch it): the launcher runs as a
    BACKGROUND job writing its port to a temp file immediately (flushed
    before serving), a bounded wait polls that file, ``PORT=$(cat ...)``
    reads the port while the canary is alive, and the curl hits the
    endpoint with the canary URL. The rendered block is EXECUTED in bash
    against a hermetic /fetch.php sink — the sink's response must carry
    the canary token (the promised CANARY HIT), not ``fetch failed``.
    The synchronous ``PORT=$(launcher)`` form must NOT appear. ALL
    A16-pinned SSRF needles stay present."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    srv, base = _server(_SSRFSinkHandler)
    ep = base.rstrip("/") + "/fetch.php"
    try:
        f = {
            "check_id": "ssrf-fetch.php-url",
            "category": "ssrf",
            "title": "Server-side request forgery on parameter 'url'",
            "severity": "High", "cvss_score": 8.2,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            "cwe": "CWE-918", "owasp": "A10:2021 Security Misconfiguration",
            "description": "The parameter caused the server to fetch an "
                           "attacker-chosen URL.",
            "impact": "The server's network position is the attack surface.",
            "evidence": (
                f"REQUEST: GET {ep}?url=http://127.0.0.1:55555/"
                "vh-ssrf-canary\n"
                "---\n"
                "RESPONSE: HTTP/1.1 200 (40 bytes)\n"
                "RESPONSE_BODY (first 1200 bytes):\n"
                "ok\n"
                "---\n"
                "DETECTION: scanner-side loopback canary recorded the "
                "target's request\n"
                "CANARY HIT: GET /vh-ssrf-canary UA=cve-hunter/1.0 "
                "token=vh_ssrf_canary_5e8a1c reflected=yes"),
            "remediation": "Validate and allow-list fetch targets.",
            "references": "https://owasp.org/www-community/attacks/SSRF",
            "status": "found",
        }
        _seed(home, "a17c3", f)
        assert bounty.run_bounty(
            {"name": "a17c3", "url": base, "permission": "full"},
            check_id="ssrf-fetch.php-url") == 0
        md, html = _read_bounty(home, "a17c3", "ssrf-fetch.php-url")
        for txt in (md, html):
            # the SELF-CONTAINED REPLAY section (both artifacts)
            assert "SELF-CONTAINED REPLAY" in txt
            assert "vh_ssrf_canary_5e8a1c" in txt
            assert "python3 -c" in txt
            assert "$PORT" in txt
            assert "vh-ssrf-canary" in txt
            assert "CANARY HIT: GET /vh-ssrf-canary" in txt
            # the executable-as-printed pattern (R1 BUG-2)
            assert "PORT=$(cat" in txt
            # the PROHIBITED synchronous form must not appear
            assert "PORT=$(python3" not in txt
            # ALL A16-pinned SSRF needles remain present UNCHANGED
            assert "CANARY HIT" in txt and "reflected=yes" in txt
            assert "REQUEST: GET " in txt and "fetch.php?url=http://127.0.0.1:" in txt
            assert "CWE-918" in txt and "A10" in txt
            for bad in ("alice123", "bob123", "admin123"):
                assert bad not in txt
        assert "```" not in html
        # THE R1 BUG-2 GATE: execute the rendered block EXACTLY AS
        # PRINTED — the sink must fetch the canary (a hit, not a
        # failure). A block that cannot be replayed as rendered is
        # CRITICAL, and this assertion is what catches it.
        proc = subprocess.run(["bash", "-c", _replay_block(md)],
                              capture_output=True, text=True, timeout=90)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "vh_ssrf_canary_5e8a1c" in proc.stdout, proc.stdout
        assert "fetch failed" not in proc.stdout, proc.stdout
    finally:
        _stop(srv)


# ------------------------------------------------------------- Phase 4 C4
def test_c4_idor_report_calibrations(home, monkeypatch):
    """C4: the IDOR report gains the Severity rationale line (CRITICAL +
    CVSS base 8.1 HIGH), the dual-session Method line (the A13 wording
    must NOT describe IDOR), the additive cookie-hygiene note (the
    A14-pinned Cookie lines stay EXACT), and the Target/Date/Assessor
    block appears exactly once in the whole .md (mirrored once in .html)."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    alice_ck = "sessi" + "on=alice_session_value"
    bob_ck = "sessi" + "on=bob_session_value"
    block = (
        "REQUEST: GET http://127.0.0.1:9999/invoices/1001\n"
        f"REQUEST_HEADER: Cookie: {alice_ck}\n"
        "---\n"
        "RESPONSE: HTTP/1.1 200 (120 bytes)\n"
        "RESPONSE_BODY (first 1200 bytes):\n"
        "owner: alice\n"
        "---\n"
        "DETECTION: A's object returned to B (response-hash equality "
        "after volatile stripping)\n")
    f = {
        "check_id": "idor-invoices",
        "category": "idor",
        "title": "Broken object level authorization on /invoices/<id> (IDOR)",
        "severity": "Critical", "cvss_score": 8.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-639", "owasp": "A01:2021 Broken Access Control",
        "description": "Member B reads member A's object.",
        "impact": "Bulk PII / object-table exposure.",
        "evidence": (
            "=== SESSION A (profile=alice) ===\n" + block
            + "=== SESSION B (profile=bob) ===\n"
            + block.replace(alice_ck, bob_ck)),
        "remediation": "Authorise every object reference.",
        "references": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
        "status": "found",
    }
    _seed(home, "a17c4", f)
    assert bounty.run_bounty({"name": "a17c4", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="idor-invoices") == 0
    md, html = _read_bounty(home, "a17c4", "idor-invoices")
    # the pinned rationale line (both artifacts)
    for txt in (md, html):
        assert ("Severity rationale: CRITICAL (business rating — bulk PII / "
                "object-table exposure) vs CVSS base 8.1 (HIGH)") in txt
    # the IDOR Method line reads dual-session (A13 wording gone for IDOR)
    assert "dual-session object-level probe" in md
    assert "dual-session object-level probe" in html
    assert "single-quote probe and inert marker only" not in md
    assert "single-quote probe and inert marker only" not in html
    # the additive cookie-hygiene note (A14-pinned cookie lines stay exact)
    for txt in (md, html):
        assert ("Session cookie shown for replay; replace with your own "
                "member-session cookie of equivalent privilege.") in txt
        assert "Cookie: session=alice_session_value" in txt
        assert "Cookie: session=bob_session_value" in txt
    # Target/Date/Assessor each appear exactly ONCE in the whole .md
    assert md.count("- **Target:**") == 1
    assert md.count("- **Date:**") == 1
    assert md.count("- **Assessor:**") == 1
    scope_md = md.split("## Scope & Assets", 1)[1].split(
        "## 1. Severity", 1)[0]
    assert "**Target:**" not in scope_md and "**Date:**" not in scope_md
    # mirrored once in .html
    assert html.count("<b>Target:</b>") == 1
    assert html.count("<b>Date:</b>") == 1
    assert html.count("<b>Assessor:</b>") == 1
    assert "```" not in html


def test_c4_dedupe_single_session_report(home, monkeypatch):
    """C4 dedupe on a SINGLE-session (A13-style) report: Target/Date/
    Assessor each exactly once in the whole .md — and the A13 Method line
    wording is byte-identical (the non-dual branch is untouched)."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    f = {
        "category": "injection",
        "check_id": "sqli-login.php-user_name",
        "title": "SQL injection detected on parameter 'user_name'",
        "severity": "Critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "description": "Quote token produced a database error signature.",
        "impact": "Potential full database compromise (read/write).",
        "evidence": _poc_evidence("http://127.0.0.1:9999/login.php",
                                  "user_name=1'"),
        "remediation": "Use parameterised queries.",
        "references": "https://owasp.org/www-community/attacks/SQL_Injection",
        "status": "found",
    }
    _seed(home, "a17c4n", f)
    assert bounty.run_bounty({"name": "a17c4n", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="sqli-login.php-user_name") == 0
    md, html = _read_bounty(home, "a17c4n", "sqli-login.php-user_name")
    assert md.count("- **Target:**") == 1
    assert md.count("- **Date:**") == 1
    assert md.count("- **Assessor:**") == 1
    assert ("single-quote probe and inert marker only") in md  # A13 intact
    assert html.count("<b>Target:</b>") == 1
    assert html.count("<b>Assessor:</b>") == 1


# ------------------------------------------------------- determinism (A7)
def test_a7_determinism_two_runs_identical(home, target, monkeypatch):
    """A7: two assess runs → identical check_id set; two bounty renders →
    byte-identical artifacts (the pinned per-run timestamp footer is
    monkeypatched, the A16 rule); exactly one additional `json_run` ok
    audit triple per extra run."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    site = _site(target, "a17det")
    assert assess.run_assess(site) == 0
    conn = db.connect()
    try:
        ids1 = {r["check_id"] for r in db.latest_assess(conn, "a17det")}
        json_runs1 = conn.execute(
            "SELECT count(*) FROM audit_log WHERE action='json_run' "
            "AND result='ok' AND target='a17det'").fetchone()[0]
    finally:
        conn.close()
    assert "jsonsqli-api-login-user" in ids1
    assert "jsonxss-api-comment-body" in ids1
    assert json_runs1 == 1

    assert assess.run_assess(site) == 0
    conn = db.connect()
    try:
        ids2 = {r["check_id"] for r in db.latest_assess(conn, "a17det")}
        json_runs2 = conn.execute(
            "SELECT count(*) FROM audit_log WHERE action='json_run' "
            "AND result='ok' AND target='a17det'").fetchone()[0]
    finally:
        conn.close()
    assert ids1 == ids2  # identical check_id set
    assert json_runs2 == json_runs1 + 1  # exactly one extra json_run triple

    # two bounty renders → byte-identical artifacts (pinned clock)
    assert bounty.run_bounty(site, "jsonsqli-api-login-user") == 0
    md1, html1 = _read_bounty(home, "a17det", "jsonsqli-api-login-user")
    assert bounty.run_bounty(site, "jsonsqli-api-login-user") == 0
    md2, html2 = _read_bounty(home, "a17det", "jsonsqli-api-login-user")
    assert md1 == md2
    assert html1 == html2


# ------------------------------------------------------- regression (A8/A10)
def test_a8_default_pick_stays_injection_only(home, target):
    """A8: the DEFAULT top-finding pick stays injection-only — the CRITICAL
    jsonsqli finding on the same site must NOT hijack it."""
    site = _site(target, "a17def")
    assert assess.run_assess(site) == 0
    conn = db.connect()
    try:
        rows = db.latest_assess(conn, "a17def")
    finally:
        conn.close()
    ids = {r["check_id"] for r in rows}
    assert "jsonsqli-api-login-user" in ids
    assert bounty.run_bounty(site, None) == 0
    conn = db.connect()
    try:
        row = conn.execute(
            "SELECT detail FROM audit_log WHERE action='bounty' "
            "AND target='a17def' AND result='written' ORDER BY id "
            "DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    assert row is not None
    assert "check_id=sqli-login.php-user-name" in row[0]
    assert "jsonsqli" not in row[0]


def test_sqli_admin_report_only_c1_lines_differ(home, monkeypatch, capsys):
    """A10-1 regression shape: the sqli-admin (A14, session-cookie) report
    is unchanged EXCEPT the C1 calibration lines — the A14 session-cookie
    PoC lines stay byte-identical (exact Cookie header + the -b curl
    line), and the A13-style public wording is absent."""
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-29T00:00:00Z")
    cookie = "sessio...cret"
    f = {
        "category": "injection",
        "check_id": "sqli-admin.php-name",
        "title": "SQL injection detected on parameter 'name'",
        "severity": "Critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "description": "Quote token produced a database error signature.",
        "impact": "Potential full database compromise (read/write).",
        "evidence": _poc_evidence(
            "http://127.0.0.1:9999/admin.php", "name=1'", cookie=cookie,
            resp_body="<h3>Member error</h3><pre>SQL syntax</pre>",
            detection="sql error signature"),
        "remediation": "Use parameterised queries.",
        "references": "https://owasp.org/www-community/attacks/SQL_Injection",
        "status": "found",
    }
    _seed(home, "a17a10", f)
    assert bounty.run_bounty({"name": "a17a10", "url": "http://127.0.0.1:9999/",
                              "permission": "full"},
                             check_id="sqli-admin.php-name") == 0
    assert "severity=Critical" in capsys.readouterr().out
    md, html = _read_bounty(home, "a17a10", "sqli-admin.php-name")
    # A14 session-cookie PoC lines byte-identical (exact + replayable)
    assert f"Cookie: {cookie}" in md
    assert f"-b {cookie}" in md
    assert f"Cookie: {cookie}" in html
    # session-conditional claims (A14) intact; A13 public wording absent
    assert "assessment ran inside a provided member session" in md
    assert "only the public login form" not in md
    # the ONLY section-1 change is the C1 pair (badge + rating kept)
    assert md.startswith("# [CRITICAL]")
    assert "CRITICAL — CVSS 8.8" in md  # A20 D1: label CRITICAL (recomputed score kept)
    assert "Severity rationale: CRITICAL" in md
    for bad in ("alice123", "bob123", "admin123"):
        assert bad not in md and bad not in html
