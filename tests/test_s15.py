"""A15 tests — IDOR/BOLA dual-session detection (contracts/s15.md), offline.

Hermetic by construction: stdlib HTTP servers on local ports implement the
pinned A15 target shape — the SAME login form serves two member accounts
(alice + bob) and sets a DISTINCT opaque session cookie per member;
``/invoices/101`` and ``/invoices/202`` return 200 to ANY session (the
vulnerability); ``/private/101`` / ``/private/202`` return 200 ONLY to the
owning member, else 403 'Forbidden' (the pinned negative control the
detector must never flag). No dependency on 127.0.0.1:8092/8093.

Covers the A15 scopes:
- Scope 1: multi-profile storage (flat A14 shape AND profiles shape),
  CLI ``--profile`` add/show/remove, masking, duplicate/no-profile/no-site;
- Scope 2: session registry keyed (site, profile) — two logged-in members
  with distinct cookies;
- Scope 3: ``assess --idor`` gate (skip paths, fail-closed dual login
  failure, audit rows, preserved batch), exit codes;
- Scope 4: discovery (pinned ref set, sorted, capped), verdict matrix,
  dedupe (one finding per endpoint, own-object evidence ref), severity
  heuristic, request budget (2 req/ref, 20 refs, 128 KiB bodies);
- Scope 5: bounty rendering of an IDOR finding — both sessions' exact
  request/response + one replayable curl per session, CWE-639/A01,
  fenced remediation in .md / <pre> in .html (no literal ``` in .html);
- Scope 6: credentials (both members) NEVER in stdout/stderr/reports/audit;
- A14 byte-identity: the single-session rendering path is unchanged.
"""
from __future__ import annotations

import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from cve_hunter import (
    assess,
    bounty,
    db,
    idor,
    report,
    session as sessionmod,
    sites,
)

# --------------------------------------------------------------- pinned shape
TOKEN = "vhcsrf_static_7d21"
ALICE_PW = "passalice-9x1"      # the credential that must never leak
BOB_PW = "passbob-7q2"         # the credential that must never leak
COOKIE_NAME = "vh_session"
ALICE_COOKIE = "vhsess_opaque_alice"
BOB_COOKIE = "vhsess_opaque_bob"

LOGIN_PAGE = (
    "<!doctype html><html><head><title>Member Login</title></head>"
    "<body><h2>Member Login</h2>"
    "<form action=\"/auth_login.php\" method=\"post\">"
    f"  <input type=\"hidden\" name=\"_token\" value=\"{TOKEN}\">"
    "  <label>User name <input type=\"text\" name=\"user_name\"></label>"
    "  <label>Password <input type=\"password\" name=\"password\"></label>"
    "  <button type=\"submit\">Sign in</button>"
    "</form></body></html>"
)

INVOICE_101 = (
    "<html><body><h2>Invoice 101</h2><p>owner: alice</p>"
    "<p>total: 120.00</p><p>status: paid</p></body></html>"
)
INVOICE_202 = (
    "<html><body><h2>Invoice 202</h2><p>owner: bob</p>"
    "<p>total: 340.00</p><p>status: open</p></body></html>"
)
FORBIDDEN = "<html><body><h1>Forbidden</h1></body></html>"

ACCOUNTS = {"alice": ALICE_PW, "bob": BOB_PW}


def _home(invoice_ids: list[int]) -> str:
    links = "".join(
        f"<a href='/invoices/{i}'>invoice {i}</a>" for i in invoice_ids
    )
    return (
        "<!doctype html><html><head><title>Members</title></head>"
        "<body><h2>Member area</h2>"
        f"<ul>{links}</ul>"
        "<form action=\"/auth_login.php\" method=\"post\">"
        "<label>User name <input type=\"text\" name=\"user_name\">"
        "</label><label>Password <input type=\"password\" "
        "name=\"password\"></label><button>Go</button></form>"
        "</body></html>"
    )


class _IdorHandler(BaseHTTPRequestHandler):
    """The pinned A15 target shape on a local port (deterministic).

    ``INVOICE_IDS`` drives the home link list (default: the two pinned
    objects). The invoice objects are world-readable to ANY authenticated
    member (the IDOR vulnerability); ``/private/<id>`` is correctly
    owner-gated (the negative control the detector must NOT flag).
    """

    INVOICE_IDS = [101, 202]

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

    def _session_user(self) -> str | None:
        cookie = self.headers.get("Cookie") or ""
        if f"{COOKIE_NAME}={ALICE_COOKIE}" in cookie:
            return "alice"
        if f"{COOKIE_NAME}={BOB_COOKIE}" in cookie:
            return "bob"
        return None

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, _home(self.INVOICE_IDS))
        elif path == "/auth_login.php":
            self._send(200, LOGIN_PAGE)
        elif path == "/invoices/101":
            self._send(200, INVOICE_101)
        elif path == "/invoices/202":
            self._send(200, INVOICE_202)
        elif path == "/private/101":
            if self._session_user() == "alice":
                self._send(200, "<html><body><h2>Doc 101</h2>"
                               "<p>owner: alice</p></body></html>")
            else:
                self._send(403, FORBIDDEN)
        elif path == "/private/202":
            if self._session_user() == "bob":
                self._send(200, "<html><body><h2>Doc 202</h2>"
                               "<p>owner: bob</p></body></html>")
            else:
                self._send(403, FORBIDDEN)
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
            if tok != TOKEN or ACCOUNTS.get(user) != pw:
                self._send(200, "<html><body><p>Login failed</p></body></html>")
                return
            cookie_val = ALICE_COOKIE if user == "alice" else BOB_COOKIE
            self._send(
                200,
                f"<html><body><h1>Welcome, {user}</h1><p>Login OK.</p>"
                f"<a href='/'>member area</a></body></html>",
                set_cookie=f"{COOKIE_NAME}={cookie_val}; Path=/",
            )
        else:
            self._send(404, "<h1>404</h1>")


class _ManyRefsHandler(_IdorHandler):
    """Home page linking 25 invoice objects (discovery cap probe)."""

    INVOICE_IDS = list(range(1, 26))


# ------------------------------------------------------------------ fixtures
@pytest.fixture()
def target(home):
    """Pinned A15-shaped target on a local port (daemon thread; cleaned up)."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _IdorHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()
    srv.server_close()


@pytest.fixture()
def target_many(home):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ManyRefsHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()
    srv.server_close()


def _profile(user: str, pw: str) -> dict:
    return {
        "login_url": "/auth_login.php",
        "user_field": "user_name",
        "pass_field": "password",
        "csrf_field": "_token",
        "user": user,
        "pass": pw,
    }


def _register_dual(home, base: str, name: str,
                   bob_pw: str = BOB_PW) -> dict:
    """Register the site with TWO profiles: alice (correct) first, then bob
    (A = first registered profile, B = second — the pinned A/B order)."""
    sites.add_site(base, name, "full", "a15 test")
    site = sites.auth_add(
        base, name, "/auth_login.php", "user_name", "password", "_token",
        "alice", ALICE_PW, profile="alice")
    site = sites.auth_add(
        base, name, "/auth_login.php", "user_name", "password", "_token",
        "bob", bob_pw, profile="bob")
    return site


class _FakeSession:
    """run_idor-level fake member session: canned per-path responses."""

    def __init__(self, cookie_value: str, table: dict):
        self.cookie_value = cookie_value
        self.cookies = {COOKIE_NAME: cookie_value}
        self.table = table
        self.requests: list[tuple[str, str]] = []

    def request(self, method: str, url: str, body: bytes | None = None,
                body_cap: int = 128 * 1024, timeout: int = 5):
        self.requests.append((method, url))
        path = urlsplit(url).path
        entry = self.table.get(path)
        if entry is None:
            resp = {"kind": "http", "status": 404, "headers": [], "body": b""}
        elif callable(entry):
            status, body_ = entry()
            resp = {"kind": "http", "status": status, "headers": [],
                    "body": body_}
        else:
            status, body_ = entry
            resp = {"kind": "http", "status": status, "headers": [],
                    "body": body_}
        meta = {"method": method, "url": url, "body": "",
                "headers": {"Cookie": f"{COOKIE_NAME}={self.cookie_value}"}}
        return resp, meta


def _run_idor(refs: list, a_table: dict, b_table: dict,
              a_user: str = "alice", tokens: list | None = None) -> tuple:
    """run_idor with discovery + transports stubbed (pure logic under test)."""
    import cve_hunter.idor as idormod

    orig = idormod._discover
    idormod._discover = lambda site, a_sess: (refs, tokens or [], 1)
    try:
        a = _FakeSession(ALICE_COOKIE, a_table)
        b = _FakeSession(BOB_COOKIE, b_table)
        members = [("alice", {"user": a_user}, a), ("bob", {"user": "bob"}, b)]
        site = {"url": "http://127.0.0.1:1/"}
        return idormod.run_idor(site, members)
    finally:
        idormod._discover = orig


# ------------------------------------------------------- Scope 1: storage CLI
def test_auth_cli_dual_profile_sequence(home, cli, target):
    """The A4 acceptance shape: remove-before-add -> 'no profile' (exit 1);
    add alice/bob -> exit 0; immediate repeat -> exit 1 'duplicate'; show
    masked (user=a*** / pass=***), both profiles present, no credential."""
    r = cli("sites", "add", target, "--name", "dual", "--permission", "full")
    assert r.returncode == 0, r.stderr
    r = cli("sites", "add", target, "--name", "dual", "--permission", "full")
    assert r.returncode == 1 and "duplicate" in (r.stdout + r.stderr)

    for who in ("alice", "bob"):
        r = cli("auth", "remove", "dual", "--profile", who)
        assert r.returncode == 1, r.stdout + r.stderr
        assert "no profile" in (r.stdout + r.stderr)

    def add(who: str, pw: str):
        return cli("auth", "add", target, "--name", "dual", "--profile", who,
                   "--login-url", "/auth_login.php",
                   "--user-field", "user_name", "--pass-field", "password",
                   "--csrf-field", "_token",
                   "--user", who, "--pass", pw)

    r = add("alice", ALICE_PW)
    assert r.returncode == 0, r.stderr
    assert ALICE_PW not in (r.stdout + r.stderr)
    r = add("alice", ALICE_PW)                      # immediate repeat
    assert r.returncode == 1 and "duplicate" in (r.stdout + r.stderr)
    r = add("bob", BOB_PW)
    assert r.returncode == 0, r.stderr
    assert BOB_PW not in (r.stdout + r.stderr)
    r = add("bob", BOB_PW)                          # immediate repeat
    assert r.returncode == 1 and "duplicate" in (r.stdout + r.stderr)

    r = cli("auth", "show", "dual", "--profile", "alice")
    assert r.returncode == 0
    out = r.stdout + r.stderr
    assert "user=a***" in out and "pass=***" in out
    assert ALICE_PW not in out and "profile bob" not in out

    r = cli("auth", "show", "dual")
    assert r.returncode == 0
    out = r.stdout + r.stderr
    assert "profile alice" in out and "profile bob" in out
    assert "user=b***" in out
    assert ALICE_PW not in out and BOB_PW not in out

    # unregistered site -> exit 1 'no site' (both add and show)
    r = cli("auth", "add", "http://127.0.0.1:1/", "--name", "ghost",
            "--login-url", "/login", "--user-field", "u",
            "--pass-field", "p", "--user", "x", "--pass", "y")
    assert r.returncode == 1 and "no site" in (r.stdout + r.stderr)
    r = cli("auth", "show", "ghost")
    assert r.returncode == 1 and "no site" in (r.stdout + r.stderr)


def test_auth_storage_shapes_flat_and_profiles(home, target):
    """Scope 1 storage duality: no --profile -> the A14 FLAT shape
    (byte-compatible); --profile on an empty site -> the profiles dict;
    a named profile on a flat site LIFTS the flat profile as 'primary';
    registration order preserved (A/B order); duplicate -> SiteError."""
    # two server instances: add_site rejects duplicate URLs
    srv2 = ThreadingHTTPServer(("127.0.0.1", 0), _IdorHandler)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t2.start()
    try:
        base2 = f"http://127.0.0.1:{srv2.server_address[1]}/"
        sites.add_site(target, "flat1", "full", "t")
        s = sites.auth_add(target, "flat1", "/auth_login.php", "user_name",
                           "password", "_token", "admin", "pw-flat-1",
                           profile=None)
        assert "profiles" not in s["auth"]          # the exact A14 flat shape
        assert s["auth"]["user"] == "admin"

        sites.add_site(base2, "dual1", "full", "t")
        s = sites.auth_add(base2, "dual1", "/auth_login.php", "user_name",
                           "password", "_token", "alice", ALICE_PW,
                           profile="alice")
        assert list(s["auth"]["profiles"]) == ["alice"]
        s = sites.auth_add(base2, "dual1", "/auth_login.php", "user_name",
                           "password", "_token", "bob", BOB_PW, profile="bob")
        assert list(s["auth"]["profiles"]) == ["alice", "bob"]  # registration order

        # flat site gains a NAMED profile -> flat is lifted as 'primary'
        s = sites.auth_add(target, "flat1", "/auth_login.php", "user_name",
                           "password", "_token", "alice", ALICE_PW,
                           profile="alice")
        assert list(s["auth"]["profiles"]) == ["primary", "alice"]
        assert s["auth"]["profiles"]["primary"]["user"] == "admin"

        with pytest.raises(sites.SiteError, match="duplicate"):
            sites.auth_add(base2, "dual1", "/auth_login.php", "user_name",
                           "password", "_token", "alice", ALICE_PW,
                           profile="alice")

        sites.auth_remove("dual1", "alice")
        m = sites.profile_map(sites.find_site(sites.load_sites(), "dual1"))
        assert list(m) == ["bob"]
        sites.auth_remove("dual1")
        m = sites.profile_map(sites.find_site(sites.load_sites(), "dual1"))
        assert m == {}
        with pytest.raises(sites.SiteError, match="no profile"):
            sites.auth_remove("dual1")
    finally:
        srv2.shutdown()
        srv2.server_close()


def test_profile_map_shapes_and_order():
    flat = _profile("admin", "pw1")
    assert sites.profile_map({"auth": flat}) == {"primary": flat}
    profs = {"profiles": {"alice": _profile("alice", "p1"),
                          "bob": _profile("bob", "p2")}}
    m = sites.profile_map({"auth": profs})
    assert list(m) == ["alice", "bob"]
    assert sites.profile_map({"url": "http://x/"}) == {}
    assert sites.profile_map({}) == {}
    assert sites.profile_map({"auth": "garbage"}) == {}


# ------------------------------------------------- Scope 2: session registry
def test_two_session_registry_distinct_cookies(home, target):
    """get_session(site, profile) — one jar per (site, profile); both members
    logged in simultaneously with DISTINCT cookies; clear_sessions resets."""
    site = _register_dual(home, target, "reg")
    sessionmod.clear_sessions()
    sa = sessionmod.get_session(site, "alice")
    sb = sessionmod.get_session(site, "bob")
    assert sa is not sb
    assert sessionmod.get_session(site, "alice") is sa   # stable per key

    pm = sites.profile_map(site)
    ok_a, why_a = sa.login(pm["alice"])
    ok_b, why_b = sb.login(pm["bob"])
    assert ok_a and ok_b, (why_a, why_b)
    assert sa.cookies[COOKIE_NAME] == ALICE_COOKIE
    assert sb.cookies[COOKIE_NAME] == BOB_COOKIE
    assert sa.cookies[COOKIE_NAME] != sb.cookies[COOKIE_NAME]

    sessionmod.clear_sessions()
    assert sessionmod.get_session(site, "alice") is not sa


def test_login_wrong_password_fixed_vocabulary(home, target):
    site = _register_dual(home, target, "loginbad", bob_pw="wrongpass-a15")
    sessionmod.clear_sessions()
    pm = sites.profile_map(site)
    ok_a, why_a = sessionmod.get_session(site, "alice").login(pm["alice"])
    ok_b, why_b = sessionmod.get_session(site, "bob").login(pm["bob"])
    assert ok_a is True
    assert ok_b is False
    # fixed-vocabulary phrase, never a credential value
    assert why_b == "no session cookie set by the server"
    assert BOB_PW not in why_b and "wrongpass-a15" not in why_b


# --------------------------------------------------- Scope 4: discovery
def test_discovery_refs_pinned_set_sorted(home, target):
    """The pinned fixture: home links /invoices/101 + /invoices/202 ->
    the exact ref set [('invoices',101), ('invoices',202)], sorted."""
    site = _register_dual(home, target, "disc")
    sessionmod.clear_sessions()
    a = sessionmod.get_session(site, "alice")
    a.login(sites.profile_map(site)["alice"])
    refs, tokens, fetched = idor._discover(site, a)
    assert refs == [("invoices", 101), ("invoices", 202)]
    assert refs == sorted(refs)
    assert 1 <= fetched <= idor.MAX_LINK_PAGES


def test_discovery_ref_cap_20_sorted(home, target_many):
    """25 linked objects -> discovery caps at MAX_REFS (20), sorted, numeric."""
    site = _register_dual(home, target_many, "disccap")
    sessionmod.clear_sessions()
    a = sessionmod.get_session(site, "alice")
    a.login(sites.profile_map(site)["alice"])
    refs, _tokens, _fetched = idor._discover(site, a)
    assert len(refs) == idor.MAX_REFS == 20
    assert refs == sorted(refs)
    assert refs[0] == ("invoices", 1) and refs[-1] == ("invoices", 20)


def test_refs_from_url_path_and_query():
    assert idor._refs_from_url("http://x/invoices/101") == [("invoices", 101)]
    assert idor._refs_from_url(
        "http://x/notes/7?q=15") == [("notes", 7), ("notes", 15)]
    assert idor._refs_from_url("http://x/") == []
    assert idor._refs_from_url("http://x/a/b/c") == []          # 3-seg tail
    assert idor._refs_from_url("not a url") == []               # never raises


# ------------------------------------------------------- Scope 4: verdict
def test_verdict_matrix_four_cases():
    """The pinned verdict: IDOR iff EXISTS ref: A 200 AND B 200 AND
    stripped signatures equal — the three negative cases yield none."""
    payload = b"shared object payload"
    refs = [("denied", 1), ("deniedA", 1), ("diff", 1), ("open", 1)]
    a_table = {
        "/open/1": (200, payload),
        "/denied/1": (200, payload),
        "/deniedA/1": (403, b"Forbidden"),
        "/diff/1": (200, b"alpha-content"),
    }
    b_table = {
        "/open/1": (200, payload),
        "/denied/1": (403, b"Forbidden"),
        "/deniedA/1": (200, b"beta-content"),
        "/diff/1": (200, b"beta-content"),
    }
    requests, findings, note = _run_idor(refs, a_table, b_table)
    assert [f["check_id"] for f in findings] == ["idor-open"]
    f = findings[0]
    assert f["category"] == "idor" and f["cwe"] == "CWE-639"
    assert "A01" in f["owasp"]
    assert ALICE_COOKIE in f["evidence"] and BOB_COOKIE in f["evidence"]
    # denied: A+B (B denied); deniedA: A only; diff+open: A+B each
    assert requests == 7


def test_volatile_stripped_bodies_still_match():
    """Timestamp/cookie-value volatiles differ between A and B responses but
    the REAL content is identical -> the stripped signatures still match."""
    a_table = {"/open/7": (200, b"owner: alice rendered 2026-11-28 10:00:00 "
                                  b"sess vh_a_1")}
    b_table = {"/open/7": (200, b"owner: alice rendered 2026-01-02 09:15:00 "
                                  b"sess vh_b_9")}
    _requests, findings, _note = _run_idor(
        [("open", 7)], a_table, b_table, tokens=["vh_a_1", "vh_b_9"])
    assert [f["check_id"] for f in findings] == ["idor-open"]


def test_dedupe_one_finding_per_endpoint_own_object_pref():
    """Two matching refs on ONE endpoint -> exactly ONE finding; the evidence
    ref is the matching ref whose A-body names A's username (own-object)."""
    refs = [("docs", 101), ("docs", 202)]
    a_table = {"/docs/101": (200, b"owner: alice shared content"),
               "/docs/202": (200, b"owner: bob shared content")}
    b_table = {"/docs/101": (200, b"owner: alice shared content"),
               "/docs/202": (200, b"owner: bob shared content")}
    _requests, findings, _note = _run_idor(refs, a_table, b_table,
                                           a_user="alice")
    assert len(findings) == 1
    assert findings[0]["check_id"] == "idor-docs"
    assert "ref=101" in findings[0]["evidence"]  # own-object ref preferred


def test_dedupe_evidence_ref_smallest_when_no_own_object():
    refs = [("docs", 101), ("docs", 202)]
    body = b"generic shared content"
    table = {"/docs/101": (200, body), "/docs/202": (200, body)}
    _requests, findings, _note = _run_idor(refs, table, table, a_user="nobody")
    assert len(findings) == 1
    assert "ref=101" in findings[0]["evidence"]   # smallest numeric ref


def test_severity_heuristic_pinned():
    for ep in ("invoices", "profile", "private", "admin", "account",
               "payment", "document", "order", "Invoices"):
        assert idor.severity_for(ep) == "Critical", ep
    for ep in ("notes", "docs", "items", "root"):
        assert idor.severity_for(ep) == "Medium", ep


def test_strip_volatile_and_signature_deterministic():
    a = "hdr vh_alpha_1 body 2026-11-28 10:00:00 tail"
    b = "hdr vh_beta_9 body 2026-01-02 09:15:00 tail"
    tokens = ["vh_alpha_1", "vh_beta_9"]
    assert idor.strip_volatile(a, tokens) == idor.strip_volatile(b, tokens)
    assert idor.signature(a, tokens) == idor.signature(b, tokens)
    assert idor.signature(a, tokens) != idor.signature("hdr vh_alpha_1 REAL",
                                                       tokens)
    assert idor.strip_volatile("", []) == ""


def test_request_budget_two_per_ref_and_twenty_refs():
    """Bounds: at most 2 requests per ref (A then B) and a hard stop at
    MAX_REFS (20) refs — 25 refs on one endpoint -> exactly 40 requests,
    ONE finding (endpoint dedupe)."""
    refs = [("docs", i) for i in range(1, 26)]
    table = {f"/docs/{i}": (200, b"obj") for i in range(1, 26)}
    _requests, findings, note = _run_idor(refs, table, table)
    assert len(findings) == 1
    assert "20 refs" in note or "40 requests" in note
    # re-run capturing the request count precisely
    requests, _f2, _n2 = _run_idor(refs, table, table)
    assert requests == 2 * idor.MAX_REFS
    assert requests <= 2 * idor.MAX_REFS      # never over the budget


def test_run_idor_needs_two_members_and_url():
    a = _FakeSession(ALICE_COOKIE, {})
    members = [("alice", {"user": "alice"}, a)]
    assert idor.run_idor({"url": "http://x/"}, members) == (
        0, [], "needs >=2 profiles")
    assert idor.run_idor({}, [("a", {}, a), ("b", {}, a)])[2] == "no site url"
    _r, findings, note = idor.run_idor(
        {"url": "http://127.0.0.1:1/"},
        [("a", {"user": "x"}, a), ("b", {"user": "y"}, a)])
    assert findings == [] and "no numeric object references" in note


# ------------------------------------------------ Scope 3: assess gate paths
def test_assess_idor_end_to_end_findings_and_audit(home, target):
    """A5 shape: assess --idor stores idor-invoices (CRITICAL, CWE-639, A01)
    with BOTH sessions' request/response in the evidence, ZERO idor-private
    findings (the zero-FP gate), and the pinned audit rows."""
    site = _register_dual(home, target, "e2e")
    assert assess.run_assess(site, idor=True) == 0
    conn = db.connect()
    try:
        rows = db.latest_assess(conn, "e2e")
        login_rows = conn.execute(
            "SELECT result, detail FROM audit_log WHERE action='auth_login' "
            "AND target='e2e'").fetchall()
        idor_rows = conn.execute(
            "SELECT result, detail FROM audit_log WHERE action='idor_run' "
            "AND target='e2e'").fetchall()
    finally:
        conn.close()
    ids = [r["check_id"] for r in rows]
    assert "idor-invoices" in ids
    assert not any(i.startswith("idor-private") for i in ids)  # zero-FP gate
    f = next(r for r in rows if r["check_id"] == "idor-invoices")
    assert f["severity"] == "Critical" and f["cwe"] == "CWE-639"
    assert "A01" in f["owasp"]
    ev = f["evidence"]
    assert ALICE_COOKIE in ev and BOB_COOKIE in ev      # distinct cookies
    assert "=== SESSION A (profile=alice) ===" in ev
    assert "=== SESSION B (profile=bob) ===" in ev
    # audit: one auth_login ok per profile + one idor_run ok; no credentials
    oks = [d for r, d in login_rows if r == "ok"]
    assert any("profile=alice" in d for d in oks)
    assert any("profile=bob" in d for d in oks)
    assert idor_rows and idor_rows[0][0] == "ok"
    for res, det in login_rows + idor_rows:
        assert ALICE_PW not in (res + det) and BOB_PW not in (res + det)
        assert "alice123" not in (res + det) and "bob123" not in (res + det)
    # stored under BOTH keys (current + preserved authed batch)
    conn = db.connect()
    try:
        assert db.latest_assess(conn, "e2e" + assess.AUTHED_RUN_SUFFIX)
    finally:
        conn.close()


def test_noauth_idor_gate_skips_zero_findings(home, target, capsys):
    """A6 shape: --no-auth --idor -> exit 0, zero idor-* findings, skip note,
    no logins at all; and <2 profiles -> skipped with a one-line note."""
    site = _register_dual(home, target, "nauth")
    assert assess.run_assess(site, True, True) == 0
    out = capsys.readouterr().out
    assert "skipped" in out
    conn = db.connect()
    try:
        rows = db.latest_assess(conn, "nauth")
        logins = conn.execute(
            "SELECT count(*) FROM audit_log WHERE action='auth_login' "
            "AND target='nauth'").fetchone()[0]
        idor_rows = conn.execute(
            "SELECT count(*) FROM audit_log WHERE action='idor_run' "
            "AND target='nauth'").fetchone()[0]
    finally:
        conn.close()
    assert not any(r["check_id"].startswith("idor-") for r in rows)
    assert logins == 0 and idor_rows == 0

    # single-profile site: --idor requested but ineligible -> exit 0, skipped
    # (second server instance: duplicate URLs are rejected by add_site)
    srv2 = ThreadingHTTPServer(("127.0.0.1", 0), _IdorHandler)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t2.start()
    try:
        base2 = f"http://127.0.0.1:{srv2.server_address[1]}/"
        sites.add_site(base2, "single", "full", "t")
        site1 = sites.auth_add(base2, "single", "/auth_login.php", "user_name",
                               "password", "_token", "alice", ALICE_PW,
                               profile="alice")
        capsys.readouterr()
        assert assess.run_assess(site1, idor=True) == 0
        out = capsys.readouterr().out
        assert "skipped" in out and ">=2 profiles" in out
        conn = db.connect()
        try:
            rows1 = db.latest_assess(conn, "single")
        finally:
            conn.close()
        assert not any(r["check_id"].startswith("idor-") for r in rows1)
    finally:
        srv2.shutdown()
        srv2.server_close()


def test_fail_closed_dual_profile_login_failure(home, target, capsys):
    """A8 shape: alice correct + bob wrong -> exit EXACTLY 1, 'login failed'
    naming the failing profile, no traceback, ZERO findings stored (both
    keys), audit rows ok(profile=alice) + failed(profile=bob), NO idor_run
    row, no credential anywhere."""
    site = _register_dual(home, target, "badlogin", bob_pw="wrongpass-a15")
    capsys.readouterr()
    rc = assess.run_assess(site, idor=True)
    out, err = capsys.readouterr().out, capsys.readouterr().err
    assert rc == 1
    assert "login failed" in out and "bob" in out
    assert "Traceback" not in (out + err)
    assert ALICE_PW not in (out + err) and BOB_PW not in (out + err)
    conn = db.connect()
    try:
        n_cur = conn.execute(
            "SELECT count(*) FROM assess_runs WHERE site='badlogin'").fetchone()[0]
        n_authed = conn.execute(
            "SELECT count(*) FROM assess_runs "
            "WHERE site='badlogin" + assess.AUTHED_RUN_SUFFIX + "'").fetchone()[0]
        login_rows = conn.execute(
            "SELECT result, detail FROM audit_log WHERE action='auth_login' "
            "AND target='badlogin'").fetchall()
        idor_rows = conn.execute(
            "SELECT count(*) FROM audit_log WHERE action='idor_run' "
            "AND target='badlogin'").fetchone()[0]
    finally:
        conn.close()
    assert n_cur == 0 and n_authed == 0       # fail-closed: nothing stored
    assert any(r == "ok" and "profile=alice" in d for r, d in login_rows)
    assert any(r == "failed" and "profile=bob" in d for r, d in login_rows)
    failed = [d for r, d in login_rows if r == "failed"][0]
    assert "wrongpass-a15" not in failed and BOB_PW not in failed
    assert idor_rows == 0                     # the IDOR family never ran


# --------------------------------------------------- Scope 5: bounty + A7
def _assert_idor_report(md: str, html: str) -> None:
    for pw in (ALICE_PW, BOB_PW):
        assert pw not in md, "credential leaked into .md"
        assert pw not in html, "credential leaked into .html"
    assert "CWE-639" in md and "CWE-639" in html
    assert "A01" in md and "A01" in html
    # BOTH session cookies in the .md: exact-request block AND curl block
    assert ALICE_COOKIE in md and BOB_COOKIE in md
    assert ALICE_COOKIE in html and BOB_COOKIE in html
    curl_sec = md.split("### 3.3 Replayable curls", 1)[1]
    assert ALICE_COOKIE in curl_sec and BOB_COOKIE in curl_sec
    # fenced remediation code block in the .md ...
    assert "```python" in md
    # ... rendered as <pre> in the .html, with NO literal ``` fence anywhere
    assert "<pre>" in html
    assert "```" not in html, "literal fence leaked into .html"
    # both the detection and the owner-object evidence are visible
    assert "owner: alice" in md and "owner: alice" in html


def test_bounty_idor_report_both_sessions_no_credentials(home, target):
    site = _register_dual(home, target, "bt")
    assert assess.run_assess(site, idor=True) == 0
    assert bounty.run_bounty(site, check_id="idor-invoices") == 0
    out_dir = home / "reports" / report.today()
    md = (out_dir / "bt_bounty_idor-invoices.md").read_text(encoding="utf-8")
    html = (out_dir / "bt_bounty_idor-invoices.html").read_text(encoding="utf-8")
    _assert_idor_report(md, html)


def test_bounty_idor_check_survives_noauth_contrast_run(home, target):
    """The A5 -> A6 -> A7 sequence: the --no-auth contrast run replaces the
    current batch (zero idor-*), yet `bounty --check idor-invoices` still
    renders the preserved authed finding with BOTH sessions' PoC."""
    site = _register_dual(home, target, "seq")
    assert assess.run_assess(site, idor=True) == 0
    conn = db.connect()
    try:
        ids5 = [r["check_id"] for r in db.latest_assess(conn, "seq")]
    finally:
        conn.close()
    assert "idor-invoices" in ids5

    assert assess.run_assess(site, True) == 0
    conn = db.connect()
    try:
        ids6 = [r["check_id"] for r in db.latest_assess(conn, "seq")]
    finally:
        conn.close()
    assert not any(i.startswith("idor-") for i in ids6)   # A6: gate is real

    assert bounty.run_bounty(site, check_id="idor-invoices") == 0
    out_dir = home / "reports" / report.today()
    md = (out_dir / "seq_bounty_idor-invoices.md").read_text(encoding="utf-8")
    html = (out_dir / "seq_bounty_idor-invoices.html").read_text(encoding="utf-8")
    _assert_idor_report(md, html)
    # unknown check_id -> exit 2 (A13 semantics intact)
    assert bounty.run_bounty(site, check_id="nope") == 2


# ------------------------------------------ Scope 5 regression: A14 shape
def test_a14_single_session_rendering_unchanged():
    """A14 byte-identity guard: a single-session finding (no session markers
    in the evidence) renders through the EXACT A13/A14 path — the A14
    wording present, and NO dual-session markers leak into either artifact."""
    # A13 public form (no cookie)
    f_pub = {
        "check_id": "sqli-login.php-user_name",
        "title": "SQL injection detected on parameter 'user_name'",
        "severity": "Critical", "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "description": "Quote token produced a database error signature.",
        "impact": "Potential full database compromise (read/write).",
        "evidence": ("param=user_name; baseline=200; probe '1' -> 500; "
                     "signature=sql syntax\n"
                     "REQUEST: POST http://127.0.0.1:9999/login.php\n"
                     "REQUEST_BODY: user_name=1%27\n"
                     "---\n"
                     "RESPONSE: HTTP/1.1 500\n"
                     "RESPONSE_BODY (first 1200 bytes):\n"
                     "You have an error in your SQL syntax\n"
                     "---\n"
                     "DETECTION: sql syntax"),
        "remediation": "Use parameterised queries.\n```python\nq.execute()\n```",
        "references": "https://owasp.org/www-community/attacks/SQL_Injection",
    }
    site = {"url": "http://127.0.0.1:9999/", "name": "public"}
    md = bounty._md(site, "2026-11-28", "2026-11-28T00:00:00Z", f_pub)
    html = bounty._html(site, "2026-11-28", "2026-11-28T00:00:00Z", f_pub)
    for txt in (md, html):
        assert "only the public login form (user_name and password fields," in txt
        assert "no accounts were accessed beyond the public form" in txt
        assert "=== SESSION" not in txt
        assert "two provided member sessions" not in txt
    assert "### 3.2 Exact request (captured at detection time)" in md
    assert "### 3.3 Replayable curl" in md

    # A14 session form (cookie present, still ONE session)
    A14_COOKIE = "***"   # plain literal (not a 'Cookie:' header pattern)
    f_ses = dict(f_pub)
    f_ses["evidence"] = (f_pub["evidence"]
                         .replace("REQUEST: POST",
                                  f"REQUEST_HEADER: Cookie: {A14_COOKIE}\n"
                                  "REQUEST: POST"))
    md = bounty._md(site, "2026-11-28", "2026-11-28T00:00:00Z", f_ses)
    html = bounty._html(site, "2026-11-28", "2026-11-28T00:00:00Z", f_ses)
    for txt in (md, html):
        assert "valid authenticated session (member account)" in txt
        assert "the member-area endpoint /login.php" in txt
        assert "=== SESSION" not in txt
        assert "two provided member sessions" not in txt
        assert A14_COOKIE in txt   # the A14 session cookie still replays
