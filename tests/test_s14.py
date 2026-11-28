"""A14 tests — auth/session layer (contracts/s14.md), offline.

Hermetic by construction: a stdlib HTTP server on a local port mimics the
pinned A14 target shape — login page with a hidden CSRF token, a
token+credential login endpoint that sets an opaque session cookie, and a
cookie-gated ``/admin.php`` whose ``name`` parameter is reflected and
SQLi-concatenated. No external network, no dependency on 127.0.0.1:8092/8093.

Covers Scope 10: session cookie persistence across 2 requests; CSRF
extraction + successful login; login failure path (exit-code mapping);
authed vs unauthed contrast (admin finding present/absent); bounty curl
carries the session cookie; credential-mask assertions (auth show + report
+ audit); plus Scope 5 (CSRF in probes) and Scope 6 (replayable authed PoC).
"""
from __future__ import annotations

import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from cve_hunter import (
    assess,
    bounty,
    db,
    injection,
    report,
    session as sessionmod,
    sites,
)


TOKEN = "vhcsrf_static_7d21"
CRED_USER = "admin"
TESTPASS = "s3cr3t-pass-9f21"          # the credential that must never leak
COOKIE_NAME = "vh_session"
COOKIE_VALUE = "vh_test_sess_7d21"
COOKIE_HDR = f"{COOKIE_NAME}={COOKIE_VALUE}"

PROFILE = {
    "login_url": "/auth_login.php",
    "user_field": "user_name",
    "pass_field": "password",
    "csrf_field": "_token",
    "user": CRED_USER,
    "pass": TESTPASS,
}

LOGIN_PAGE = (
    "<!doctype html><html><head><title>Admin Login</title></head>"
    "<body><h2>Admin Login</h2>"
    "<form action=\"/auth_login.php\" method=\"post\">"
    f"  <input type=\"hidden\" name=\"_token\" value=\"{TOKEN}\">"
    "  <label>User name <input type=\"text\" name=\"user_name\"></label>"
    "  <label>Password <input type=\"password\" name=\"password\"></label>"
    "  <button type=\"submit\">Sign in</button>"
    "</form></body></html>"
)

LOGIN_PAGE_NO_TOKEN = (
    "<!doctype html><html><head><title>Admin Login</title></head>"
    "<body><h2>Admin Login</h2>"
    "<form action=\"/auth_login.php\" method=\"post\">"
    "  <label>User name <input type=\"text\" name=\"user_name\"></label>"
    "  <label>Password <input type=\"password\" name=\"password\"></label>"
    "  <button type=\"submit\">Sign in</button>"
    "</form></body></html>"
)

HOME_PAGE = (
    "<!doctype html><html><head><title>Secure Login</title></head>"
    "<body><h2>Member Login</h2>"
    "<form action=\"/auth_login.php\" method=\"post\">"
    "  <label>User name <input type=\"text\" name=\"user_name\"></label>"
    "  <label>Password <input type=\"password\" name=\"password\"></label>"
    "  <button type=\"submit\">Sign in</button>"
    "</form>"
    "<form action=\"/admin.php\" method=\"get\"><label>Member "
    "<input type=\"text\" name=\"name\"></label><button>Go</button></form>"
    "</body></html>"
)


class _AuthHandler(BaseHTTPRequestHandler):
    """The pinned A14 target shape on a local port (deterministic).

    ``TOKEN_IN_PAGE``: when False the login page declares no hidden token
    input at all, but the server STILL requires it on POST — a page the
    scanner cannot extract a token from (and must not invent one for).
    """

    TOKEN_IN_PAGE = True

    def log_message(self, *a) -> None:
        pass

    def _send(self, code: int, body: str, set_cookie: str | None = None) -> None:
        b = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _session_ok(self) -> bool:
        cookie = self.headers.get("Cookie") or ""
        return f"{COOKIE_NAME}={COOKIE_VALUE}" in cookie

    def _admin(self, name: str) -> None:
        if "'" in name:
            body = ("<html><body><h3>Member error</h3><pre>"
                    "You have an error in your SQL syntax; check the manual "
                    "that corresponds to your MySQL server version.\n"
                    f"Query: SELECT * FROM members WHERE name = '{name}'\n"
                    "(unrecognized token)</pre></body></html>")
            self._send(500, body)
        else:
            self._send(200,
                       f"<html><body><h2>Member area</h2><p>Member: {name}</p></body></html>")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html", "/login"):
            self._send(200, HOME_PAGE)
        elif path == "/auth_login.php":
            self._send(200, LOGIN_PAGE if self.TOKEN_IN_PAGE else LOGIN_PAGE_NO_TOKEN)
        elif path == "/admin.php":
            if not self._session_ok():
                self._send(403, "<h1>Forbidden</h1>")
                return
            qs = parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
            self._admin(qs.get("name", [""])[0])
        else:
            self._send(404, "<h1>404</h1>")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        qs = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        path = self.path.split("?", 1)[0]
        if path == "/auth_login.php":
            user = qs.get("user_name", [""])[0]
            pw = qs.get("password", [""])[0]
            tok = qs.get("_token", [""])[0]
            if tok != TOKEN or user != CRED_USER or pw != TESTPASS:
                self._send(200, "<html><body><p>Login failed</p></body></html>")
                return
            self._send(
                200,
                "<html><body><h1>Welcome, admin</h1><p>Login OK.</p>"
                "<a href='/admin.php'>admin area</a></body></html>",
                set_cookie=f"{COOKIE_NAME}={COOKIE_VALUE}; Path=/",
            )
        elif path == "/admin.php":
            if not self._session_ok():
                self._send(403, "<h1>Forbidden</h1>")
                return
            self._admin(qs.get("name", [""])[0])
        else:
            self._send(404, "<h1>404</h1>")


class _NoTokenPageHandler(_AuthHandler):
    """Server still REQUIRES the token; the page declares none (see above)."""

    TOKEN_IN_PAGE = False


# ------------------------------------------------------------------ fixtures
@pytest.fixture()
def target(home):
    """A14-shaped target on a local port (daemon thread; cleaned up)."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()
    srv.server_close()


@pytest.fixture()
def target_notoken(home):
    """Same target, login page without a declared hidden token."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _NoTokenPageHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()
    srv.server_close()


def _register(home, url: str, name: str, profile: dict | None) -> dict:
    """Register the site (with the auth profile when given) in temp state."""
    sites.add_site(url, name, "full", "a14 test")
    all_sites = sites.load_sites()
    for s in all_sites:
        if s["name"] == name and profile is not None:
            s["auth"] = profile
    sites.save_sites(all_sites)
    return sites.find_site(sites.load_sites(), name)


# ------------------------------------------------------ Scope 1: cookie jar
def test_session_cookie_persists_across_two_requests(home, target):
    s = sessionmod.Session({"url": target})
    assert s.cookies == {}
    ok, reason = s.login(PROFILE)
    assert ok is True, reason
    assert s.cookies.get(COOKIE_NAME) == COOKIE_VALUE

    # two consecutive requests AFTER login — both must carry the stored cookie
    for _ in range(2):
        r, meta = s.request("GET", target + "admin.php?name=x")
        assert r["kind"] == "http" and r["status"] == 200
        assert meta["headers"].get("Cookie") == COOKIE_HDR
        assert "Member: x" in r["body"].decode()  # the server accepted the session


def test_session_captures_set_cookie_parsing():
    assert sessionmod.cookie_from_set_cookie("a=b; Path=/; HttpOnly") == ("a", "b")
    assert sessionmod.cookie_from_set_cookie("a = b") == ("a", "b")
    assert sessionmod.cookie_from_set_cookie("garbage") is None
    assert sessionmod.cookie_from_set_cookie("") is None


# ------------------------------------------------- Scope 3: CSRF + login
def test_login_csrf_extraction_and_success(home, target):
    s = sessionmod.Session({"url": target})
    ok, reason = s.login(PROFILE)
    assert ok is True and reason == "ok"
    assert s.cookies  # Set-Cookie received and stored


def test_login_without_declared_token_fails(home, target_notoken):
    """The server REQUIRES the token but the page declares none: the scanner
    must not invent one -> 'Login failed', no Set-Cookie -> (False, reason),
    with a fixed-vocabulary reason (no credentials)."""
    prof_with = dict(PROFILE)                      # explicit csrf_field
    prof_wo = {k: v for k, v in PROFILE.items() if k != "csrf_field"}
    for prof in (prof_with, prof_wo):
        s = sessionmod.Session({"url": target_notoken})
        ok, reason = s.login(prof)
        assert ok is False
        assert reason == "no session cookie set by the server"
        assert TESTPASS not in reason and s.cookies == {}


def test_find_token_value_handles_attribute_orders():
    assert sessionmod.find_token_value(LOGIN_PAGE, "_token") == TOKEN
    assert sessionmod.find_token_value(LOGIN_PAGE, "csrf_token") is None
    assert sessionmod.find_token_value(LOGIN_PAGE_NO_TOKEN, "_token") is None
    assert sessionmod.find_token_value(
        "<input value='zz' name='csrf' type='hidden'>", "csrf") == "zz"
    assert sessionmod.find_token_value(
        "<input name='csrf' type='hidden'>", "csrf") == ""
    assert sessionmod.find_token_value("<p>no form here</p>", "_token") is None


def test_login_failure_maps_to_exit1_no_findings(home, target, capsys):
    """Wrong password -> run_assess exit 1, 'login failed' message, ZERO
    findings stored, auth_login audit row result='failed', no credential."""
    site = _register(home, target, "authbad", {**PROFILE, "pass": "wrong-pass-000"})
    rc = assess.run_assess(site)
    out = capsys.readouterr().out
    assert rc == 1
    assert "login failed" in out
    assert TESTPASS not in out  # credential never on stdout
    conn = db.connect()
    try:
        n = conn.execute(
            "SELECT count(*) FROM assess_runs WHERE site='authbad'"
        ).fetchone()[0]
        rows = conn.execute(
            "SELECT result, detail FROM audit_log "
            "WHERE action='auth_login' AND target='authbad'"
        ).fetchall()
    finally:
        conn.close()
    assert n == 0
    assert rows and rows[-1][0] == "failed"
    assert TESTPASS not in " ".join(rows[-1])


# ------------------------------------- Scope 4: authed vs unauthed contrast
def test_authed_finding_present_unauthed_absent(home, target):
    site = _register(home, target, "authc", PROFILE)
    assert assess.run_assess(site) == 0
    conn = db.connect()
    try:
        rows = db.latest_assess(conn, "authc")
        login_rows = conn.execute(
            "SELECT result FROM audit_log WHERE action='auth_login' "
            "AND target='authc'"
        ).fetchall()
    finally:
        conn.close()
    ids = {r["check_id"] for r in rows}
    assert "sqli-admin.php-name" in ids  # A5 shape: the admin finding is present
    f = next(r for r in rows if r["check_id"] == "sqli-admin.php-name")
    assert f["severity"] == "Critical" and f["cvss_score"] == 9.8
    assert f["evidence"].startswith("param=name")
    assert COOKIE_NAME in f["evidence"]  # session cookie in the PoC (Scope 6)
    assert login_rows and login_rows[-1][0] == "ok"

    # --no-auth: plain stateless semantics -> the gate is REAL, not assumed
    assert assess.run_assess(site, no_auth=True) == 0
    conn = db.connect()
    try:
        rows2 = db.latest_assess(conn, "authc")
    finally:
        conn.close()
    ids2 = {r["check_id"] for r in rows2}
    assert not any(i.startswith(("sqli-admin", "xss-admin")) for i in ids2)


def test_bounty_check_survives_noauth_contrast_run(home, target, capsys):
    """The contract A5 -> A6 -> A7 sequence: the --no-auth contrast run
    replaces the site's current assessment (admin finding absent), yet
    `bounty --check sqli-admin.php-name` still renders the preserved authed
    finding — with its session cookie — and no credential anywhere."""
    site = _register(home, target, "authseq", PROFILE)
    assert assess.run_assess(site) == 0
    conn = db.connect()
    try:
        ids5 = {r["check_id"] for r in db.latest_assess(conn, "authseq")}
    finally:
        conn.close()
    assert "sqli-admin.php-name" in ids5

    assert assess.run_assess(site, no_auth=True) == 0
    conn = db.connect()
    try:
        ids6 = {r["check_id"] for r in db.latest_assess(conn, "authseq")}
    finally:
        conn.close()
    assert not any(i.startswith(("sqli-admin", "xss-admin")) for i in ids6)

    # A7: still renderable from the preserved authed batch
    rc = bounty.run_bounty(site, check_id="sqli-admin.php-name")
    assert rc == 0
    out_dir = home / "reports" / report.today()
    md = (out_dir / "authseq_bounty_sqli-admin.php-name.md").read_text(encoding="utf-8")
    html = (out_dir / "authseq_bounty_sqli-admin.php-name.html").read_text(encoding="utf-8")
    curl_block = md.split("### 3.3 Replayable curl", 1)[1].split("```", 2)[1]
    assert any(ln.strip().startswith("-b") and COOKIE_NAME in ln
               for ln in curl_block.splitlines()), curl_block
    assert f"Cookie: {COOKIE_HDR}" in md
    assert TESTPASS not in md and TESTPASS not in html
    # unknown check_id still -> exit 2 (A13 semantics intact)
    assert bounty.run_bounty(site, check_id="nope") == 2


# -------------------------------------- Scope 6: replayable authed PoC + bounty
def test_bounty_curl_carries_session_cookie(home, target, capsys):
    site = _register(home, target, "authb", PROFILE)
    assert assess.run_assess(site) == 0
    rc = bounty.run_bounty(site, check_id="sqli-admin.php-name")
    assert rc == 0
    out_dir = home / "reports" / report.today()
    md = (out_dir / "authb_bounty_sqli-admin.php-name.md").read_text(encoding="utf-8")
    html = (out_dir / "authb_bounty_sqli-admin.php-name.html").read_text(encoding="utf-8")

    # the .md curl block replays the session cookie (-b; shlex-quoted allowed)
    curl_block = md.split("### 3.3 Replayable curl", 1)[1].split("```", 2)[1]
    lines = [ln.strip() for ln in curl_block.splitlines()]
    assert any(ln.startswith("-b") and COOKIE_NAME in ln for ln in lines), curl_block
    # and the exact-request block shows the Cookie header (A7)
    assert f"Cookie: {COOKIE_HDR}" in md
    # credential hygiene in BOTH artifacts (Scope 7)
    assert TESTPASS not in md and TESTPASS not in html
    assert "sql syntax" in md.lower()  # the verbatim 500 signature survived
    # the html report carries the session cookie too (either form)
    assert COOKIE_NAME in html


def test_authed_report_claims_are_session_conditional(home, target):
    """A14-R2 (evaluator bugs 1-4): the bounty report for the SESSION-GATED
    finding must NOT carry the A13 public-form claims, and MUST carry the
    session-conditional claims — in BOTH .md and .html — with the
    member-area endpoint DERIVED from the finding's data."""
    site = _register(home, target, "authcl", PROFILE)
    assert assess.run_assess(site) == 0
    assert bounty.run_bounty(site, check_id="sqli-admin.php-name") == 0
    out_dir = home / "reports" / report.today()
    md = (out_dir / "authcl_bounty_sqli-admin.php-name.md").read_text(encoding="utf-8")
    html = (out_dir / "authcl_bounty_sqli-admin.php-name.html").read_text(encoding="utf-8")
    for txt in (md, html):
        low = txt.lower()
        # negatives: the public-form claims are factually wrong here
        assert "no authentication" not in low          # bug 1 (impact)
        assert "only the public login form" not in low  # bug 2 (scope)
        assert "functional endpoint (the login form)" not in low  # bug 3 (dedup)
        assert ("no accounts were accessed beyond the public form"
                not in low)                            # bug 4 (disclosure)
        # positives: the session-conditional claims
        assert "valid authenticated session (member account)" in txt
        assert "assessment ran inside a provided member session" in txt
        assert "member session was used exactly as provided by the site owner" in txt
        assert "no production data was accessed" in txt
    # the member-area endpoint is named in scope AND dedup, derived from
    # the finding's PoC/check_id data (not a second hardcoded block)
    scope_md = md.split("## Scope & Assets", 1)[1].split("## 1. Severity", 1)[0]
    assert "the member-area endpoint /admin.php" in scope_md
    dedup_md = md.split("## Deduplication", 1)[1].split("## 6. Disclosure Note", 1)[0]
    assert "functional endpoint (/admin.php)" in dedup_md
    scope_html = (html.split("<h2>Scope & Assets</h2>", 1)[1]
                  .split("<h2>1. Severity</h2>", 1)[0])
    assert "the member-area endpoint /admin.php" in scope_html


def test_public_finding_report_keeps_public_form_claims():
    """A14-R2 regression guard (other direction): a PUBLIC finding (no
    session cookie captured in the PoC — the A13-style login.php finding)
    keeps the EXACT A13 public-form claims in both .md and .html, and no
    session-conditional wording."""
    meta = {"method": "POST", "url": "http://127.0.0.1:9999/login.php",
            "body": "user_name=1%27&password=x",
            "headers": {"User-Agent": "cve-hunter/0.3 (session)",
                        "Content-Type": "application/x-www-form-urlencoded"}}
    resp = {"kind": "http", "status": 500, "headers": [],
            "body": b"You have an error in your SQL syntax"}
    ev = injection._poc_evidence(meta, resp, "1'", "sql syntax")
    assert "Cookie" not in ev  # public finding: no session cookie captured
    f = {
        "check_id": "sqli-login.php-user_name",
        "title": "SQL injection detected on parameter 'user_name'",
        "severity": "Critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "description": "Quote token produced a database error signature.",
        "impact": "Potential full database compromise (read/write).",
        "evidence": (f"param=user_name; baseline=200; probe '1' -> 500; "
                     f"signature=sql syntax\n{ev}"),
        "remediation": "Use parameterised queries.",
        "references": "https://owasp.org/www-community/attacks/SQL_Injection",
    }
    site = {"url": "http://127.0.0.1:9999/", "name": "public"}
    md = bounty._md(site, "2026-11-28", "2026-11-28T00:00:00Z", f)
    html = bounty._html(site, "2026-11-28", "2026-11-28T00:00:00Z", f)
    for txt in (md, html):
        # positives: the A13 public-form claims, byte-for-byte
        assert "only the public login form (user_name and password fields," in txt
        assert "no accounts were accessed beyond the public form" in txt
        assert "functional endpoint (the login form)" in txt
        assert "Requires no authentication and no special tooling" in txt
        # negatives: no session-conditional claim on a public finding
        assert "member session" not in txt
        assert "authenticated session" not in txt
        assert "no production data was accessed" not in txt


def test_poc_evidence_and_parse_roundtrip_with_cookie():
    meta = {
        "method": "GET",
        "url": "http://127.0.0.1:9999/admin.php?name=1%27",
        "body": "",
        "headers": {"User-Agent": "cve-hunter/0.3 (session)",
                     "Cookie": "vh_session=vh_test_sess_7d21"},
    }
    resp = {"kind": "http", "status": 500, "headers": [],
            "body": b"You have an error in your SQL syntax"}
    ev = injection._poc_evidence(meta, resp, "1'", "sql syntax")
    assert "REQUEST_HEADER: Cookie: vh_session=vh_test_sess_7d21" in ev
    poc = bounty._parse_poc(ev)
    assert poc["cookie"] == "vh_session=vh_test_sess_7d21"
    curl = bounty._curl(poc)
    assert "vh_session=vh_test_sess_7d21" in curl
    assert re.search(r"-b\s+\S*vh_session", curl)
    # A13 shape unchanged when no cookie was captured
    plain = bounty._parse_poc("REQUEST: GET http://x/\n---\nRESPONSE: HTTP/1.1 200\n")
    assert plain["cookie"] == ""
    assert bounty._curl(plain) == "curl -sS -i http://x/"


# ------------------------------------------------------- Scope 5: CSRF in probes
def test_probe_post_includes_declared_form_token(monkeypatch):
    seen = []

    def fake_request(method, url, body=None):
        seen.append((method, url, body))
        return ({"kind": "http", "status": 200, "headers": [], "body": b""},
                {"method": method, "url": url,
                 "body": (body or b"").decode(), "headers": {}})

    monkeypatch.setattr(injection, "_request", fake_request)
    cand = {"url": "http://x/f.php", "method": "POST", "param": "q",
            "token_field": "_token", "token_value": "abc"}
    injection._probe_once(cand, "1'")
    assert seen[-1][2] == b"q=1%27&_token=abc"
    # without a declared token the body is exactly as before (A13 shape)
    cand2 = {"url": "http://x/f.php", "method": "POST", "param": "q"}
    injection._probe_once(cand2, "x")
    assert seen[-1][2] == b"q=x"


def test_discover_forms_captures_declared_token(monkeypatch):
    body = (
        "<html><form action=\"/f.php\" method=\"post\">"
        "<input type=\"hidden\" name=\"_token\" value=\"tok123\">"
        "<input type=\"text\" name=\"q\"></form></html>"
    )

    def fake_fetch(url, ua, timeout, cap):
        return {"kind": "http", "status": 200, "headers": [],
                "body": body.encode()}

    monkeypatch.setattr(injection, "_fetch", fake_fetch)
    cands = injection._discover_forms({"url": "http://x/"})
    c = next(c for c in cands if c["param"] == "q")
    assert c["token_field"] == "_token" and c["token_value"] == "tok123"


# ------------------------------------------------ Scope 7+8: hygiene + audit
def test_audit_rows_carry_no_credentials(home, target):
    site = _register(home, target, "authhyg", PROFILE)
    assert assess.run_assess(site) == 0
    assert assess.run_assess(site, no_auth=True) == 0
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT action, target, result, detail FROM audit_log"
        ).fetchall()
        hyg = conn.execute(
            "SELECT result FROM audit_log WHERE action='auth_login' "
            "AND target='authhyg'"
        ).fetchall()
    finally:
        conn.close()
    assert rows  # every CLI action wrote an audit row
    for action, tgt, res, det in rows:
        joined = " ".join(map(str, (action, tgt, res, det)))
        assert TESTPASS not in joined, joined
    assert hyg and hyg[0][0] == "ok"


def test_auth_cli_lifecycle_masks_password(home, cli, target):
    # add: registered site -> exit 0; output never carries the credential
    r = cli("sites", "add", target, "--name", "mask", "--permission", "full")
    assert r.returncode == 0
    r = cli("auth", "add", target, "--name", "mask",
            "--login-url", "/auth_login.php",
            "--user-field", "user_name", "--pass-field", "password",
            "--csrf-field", "_token",
            "--user", CRED_USER, "--pass", TESTPASS)
    assert r.returncode == 0, r.stderr
    assert TESTPASS not in (r.stdout + r.stderr)
    # duplicate -> exit 1 'duplicate'
    r = cli("auth", "add", target, "--name", "mask",
            "--login-url", "/auth_login.php",
            "--user-field", "user_name", "--pass-field", "password",
            "--csrf-field", "_token",
            "--user", CRED_USER, "--pass", TESTPASS)
    assert r.returncode == 1
    assert "duplicate" in (r.stdout + r.stderr)
    # show -> masked, exit 0
    r = cli("auth", "show", "mask")
    assert r.returncode == 0
    out = r.stdout + r.stderr
    assert "pass=***" in out
    assert TESTPASS not in out
    # remove -> exit 0; again -> exit 1 'no profile'
    r = cli("auth", "remove", "mask")
    assert r.returncode == 0
    r = cli("auth", "remove", "mask")
    assert r.returncode == 1
    assert "no profile" in (r.stdout + r.stderr)
    # unregistered site -> exit 1 'no site'
    r = cli("auth", "add", "http://127.0.0.1:1/", "--name", "ghost",
            "--login-url", "/login", "--user-field", "u",
            "--pass-field", "p", "--user", CRED_USER, "--pass", TESTPASS)
    assert r.returncode == 1
    assert "no site" in (r.stdout + r.stderr)
    assert TESTPASS not in (r.stdout + r.stderr)


def test_sites_json_profile_shape(home, target):
    import json
    site = _register(home, target, "shape", PROFILE)
    assert list(site["auth"].keys()) == [
        "login_url", "user_field", "pass_field", "csrf_field", "user", "pass"]
    # the file is the ONLY credential store (local state, gitignored)
    raw = json.loads((home / "sites.json").read_text(encoding="utf-8"))
    stored = next(s for s in raw if s["name"] == "shape")
    assert stored["auth"]["pass"] == TESTPASS
