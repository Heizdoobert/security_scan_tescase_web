"""A16 tests — SSRF / LFI / Open-Redirect detection (contracts/s16.md), offline.

Hermetic by construction: a stdlib HTTP server on a local port implements the
pinned A16 target shape — 3 vulnerable + 3 control endpoints, all six linked
from the home page (vulnerable first, then controls), plus the classic
vulnerable login form (A13 shape) so the injection family and the A16
families coexist on ONE site (mixed-app coexistence, A4):

- ``GET /view.php?page=<v>``        — VULNERABLE LFI: the pinned traversal
  values resolve to the server's real passwd content -> 200 + file content;
  ANY non-existent file -> 404 fixed literal ``file not found`` (no echo of
  the requested value, NOT the substring 'error');
- ``GET /view_safe.php?page=<v>``   — LFI NEGATIVE CONTROL: whitelist;
  anything else -> 400 ``invalid page``;
- ``GET /redirect.php?url=<v>``    — VULNERABLE OR: 302 ``Location: <v>``
  verbatim, EMPTY body (the payload appears only in the header);
- ``GET /redirect_safe.php?url=<v>`` — OR NEGATIVE CONTROL: same-origin
  only; external origins -> 403 ``redirect not allowed``;
- ``GET /fetch.php?url=<v>``       — VULNERABLE SSRF: server-side fetch +
  echo of the body; ANY non-fetchable url -> 404 fixed literal ``fetch
  failed`` (no echo, no SQL-error signature);
- ``GET /fetch_safe.py?url=<v>``   — SSRF NEGATIVE CONTROL: loopback/private
  ranges blocked BEFORE any connection -> 403 ``fetch not allowed``.

Mode variants (same pinned shape, one behaviour switched):
- ``LFI_MODE='secondary'`` — /view.php returns 404 ``No such file or
  directory`` naming the attempted path (path-in-error, the pinned SECONDARY
  signal) — only values containing a traversal are echoed (so the inert
  XSS/SQLi probes, which contain no traversal, are NEVER echoed — the
  cross-family zero-FP gate);
- ``FETCH_MODE='blocked'`` — both fetch endpoints block (canary-no-hit);
- ``OR_MODE='relative'``   — /redirect.php redirects to a RELATIVE Location
  (the precision pin: a relative Location never verdicts).

Covers the A16 scopes: LFI verdicts (PRIMARY/SECONDARY/none), SSRF canary
proof + port release, OR header-only verdict, the 3x zero-FP gates,
cross-family zero-FP, assess integration + audit rows, safe-permission
skips, bounty per-class rendering (md + html needles, zero credentials,
stateless curl), the default-pick injection-only pin, and determinism.
No dependency on 127.0.0.1:8092/8093; no internet; ``evil.example`` is
NEVER fetched (Location-header analysis only).
"""
from __future__ import annotations

import ipaddress
import re
import socket
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from cve_hunter import (
    assess,
    bounty,
    db,
    injection,
    lfi as lfi_mod,
    oredirect as oredir_mod,
    report,
    sites,
    ssrf as ssrf_mod,
)

# ------------------------------------------------------- pinned constants
CANARY_TOKEN = "vh_ssrf_canary_5e8a1c"
CANARY_PATH = "/vh-ssrf-canary"
XSS_MARKER = injection.XSS_MARKER
ROOT_RE = re.compile(r"root:[^:\n]*:0:0:")

#: the credential values that must NEVER appear anywhere (contract Scope 6 +
#: the A15-pinned account passwords).
NEVER = ("alice123", "bob123", "admin123",
         "alice-cred-16a", "bob-cred-16b", XSS_MARKER)

#: the A16 endpoint stems the injection family must never target.
A16_EP_STEMS = ("view", "view_safe", "redirect", "redirect_safe",
                "fetch", "fetch_safe")

PASSWD_BODY = (
    "root:x:0:0:root:/root:/bin/sh\n"
    "daemon:x:1:2:daemon:/usr/sbin:/bin/false\n"
    "sync:x:4:65534:sync:/bin:/bin/false\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)


def _home() -> str:
    """Home page: ALL SIX A16 endpoints (3 vulnerable first, then the 3
    controls) as query links + the classic vulnerable login form (A13
    shape) so the injection family has a genuine finding to coexist with."""
    return (
        "<!doctype html><html><head><title>A16 Target</title></head>"
        "<body><h2>A16 tools</h2>"
        "<p>Tools: <a href='/view.php?page=home'>View</a> "
        "<a href='/redirect.php?url=/dest'>Redirect</a> "
        "<a href='/fetch.php?url=http://127.0.0.1:1/'>Fetch</a> "
        "<a href='/view_safe.php?page=home'>View (safe)</a> "
        "<a href='/redirect_safe.php?url=/dest'>Redirect (safe)</a> "
        "<a href='/fetch_safe.py?url=http://127.0.0.1:1/'>Fetch (safe)</a></p>"
        "<form action='/login.php' method='post'>"
        "  <label>User name <input type='text' name='user_name'></label>"
        "  <label>Password <input type='password' name='password'></label>"
        "  <button type='submit'>Sign in</button>"
        "</form></body></html>"
    )


class _A16Handler(BaseHTTPRequestHandler):
    """The pinned A16 target shape on a local port (deterministic)."""

    LFI_MODE = "vuln"     # 'vuln' | 'secondary'
    OR_MODE = "vuln"      # 'vuln' | 'relative'
    FETCH_MODE = "vuln"   # 'vuln' | 'blocked'

    def log_message(self, *a) -> None:  # quiet
        pass

    def _send(self, code: int, body: str,
              ctype: str = "text/html") -> None:
        b = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _qs(self) -> dict:
        return parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")

    # ------------------------------------------------------------ LFI pair
    def _view(self) -> None:
        v = self._qs().get("page", [""])[0]
        if self.LFI_MODE == "secondary":
            # path-in-error: the server attempted file resolution on the
            # attacker value (pinned SECONDARY signal). Only traversal
            # values are echoed — inert XSS/SQLi probes carry no traversal
            # and are never reflected (cross-family zero-FP).
            if ".." in v:
                self._send(404,
                           f"No such file or directory: /srv/app/files/{v}",
                           "text/plain")
            else:
                self._send(404, "No such file or directory", "text/plain")
            return
        if ".." in v and v.endswith("etc/passwd"):
            # the pinned traversal values resolve to the server's real
            # passwd file: 200 + the file's content
            self._send(200, PASSWD_BODY, "text/plain")
        else:
            self._send(404, "file not found", "text/plain")

    def _view_safe(self) -> None:
        v = self._qs().get("page", [""])[0]
        if v in ("home", "about"):
            self._send(200, "<html><body><h1>Home</h1></body></html>")
        else:
            self._send(400, "invalid page", "text/plain")

    # -------------------------------------------------------- OR pair
    def _redirect(self) -> None:
        v = self._qs().get("url", [""])[0]
        loc = "/internal/panel" if self.OR_MODE == "relative" else v
        self.send_response(302)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.end_headers()
        # EMPTY body (pinned: the payload appears only in Location)

    def _redirect_safe(self) -> None:
        v = self._qs().get("url", [""])[0]
        if v.startswith("/") and not v.startswith("//"):
            self.send_response(302)
            self.send_header("Location", v)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(403, "redirect not allowed", "text/plain")

    # ------------------------------------------------------- SSRF pair
    def _fetch(self, vulnerable: bool) -> None:
        v = self._qs().get("url", [""])[0]
        if self.FETCH_MODE == "blocked":
            self._send(403, "fetch not allowed", "text/plain")
            return
        if not vulnerable:
            # control: loopback/private ranges blocked BEFORE any connection
            host = urllib.parse.urlparse(v).hostname or ""
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                self._send(403, "fetch not allowed", "text/plain")
                return
            if (ip.is_loopback or ip.is_private or ip.is_link_local
                    or ip.is_unspecified):
                self._send(403, "fetch not allowed", "text/plain")
                return
        try:
            with urllib.request.urlopen(v, timeout=2) as r:
                body = r.read(65536).decode("utf-8", "replace")
            self._send(200, body, "text/plain")
        except Exception:
            self._send(404, "fetch failed", "text/plain")

    # ------------------------------------------------------- A13 login form
    def _login(self, qs: dict) -> None:
        user = qs.get("user_name", [""])[0]
        if "'" in user:
            sql = f"SELECT * FROM users WHERE user_name = '{user}'"
            self._send(
                500,
                "<html><body><h3>Member error</h3><pre>"
                "You have an error in your SQL syntax; check the manual "
                "that corresponds to your MySQL server version.\n"
                f"Query: {sql}\n(1064, 'unclosed quotation')"
                "</pre></body></html>",
            )
            return
        self._send(200,
                   f"<html><body><h1>Welcome, {user}</h1></body></html>")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, _home())
        elif path == "/view.php":
            self._view()
        elif path == "/view_safe.php":
            self._view_safe()
        elif path == "/redirect.php":
            self._redirect()
        elif path == "/redirect_safe.php":
            self._redirect_safe()
        elif path == "/fetch.php":
            self._fetch(vulnerable=True)
        elif path == "/fetch_safe.py":
            self._fetch(vulnerable=False)
        else:
            self._send(404, "<h1>404</h1>")

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        qs = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path.split("?", 1)[0] == "/login.php":
            self._login(qs)
        else:
            self._send(404, "<h1>404</h1>")


class _SecondaryLfiHandler(_A16Handler):
    LFI_MODE = "secondary"


class _BlockedFetchHandler(_A16Handler):
    FETCH_MODE = "blocked"


class _RelativeOrHandler(_A16Handler):
    OR_MODE = "relative"


# ------------------------------------------------------------------ helpers
def _server(handler= _A16Handler) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/"


def _stop(srv: ThreadingHTTPServer) -> None:
    srv.shutdown()
    srv.server_close()


def _site(base: str, name: str, perm: str = "full") -> dict:
    """A raw site dict for direct family-level runs (gate + transport only)."""
    return {"name": name, "url": base, "permission": perm}


def _ep_stem(check_id: str) -> str:
    m = re.match(r"^[a-z]+-(.+)-[a-z0-9-]+$", str(check_id))
    if not m or not m.group(1):
        return ""
    ep = m.group(1)
    return ep.split(".")[0] if "." in ep else ep


def _a16_endpoints(ids: list[str]) -> set[str]:
    return {_ep_stem(i) for i in ids}


# ----------------------------------------------------------------- fixtures
@pytest.fixture()
def target(home):
    srv, base = _server()
    yield base
    _stop(srv)


@pytest.fixture()
def target_secondary(home):
    srv, base = _server(_SecondaryLfiHandler)
    yield base
    _stop(srv)


@pytest.fixture()
def target_blocked(home):
    srv, base = _server(_BlockedFetchHandler)
    yield base
    _stop(srv)


@pytest.fixture()
def target_relative(home):
    srv, base = _server(_RelativeOrHandler)
    yield base
    _stop(srv)


# ------------------------------------------------------------------ Scope 1
def test_lfi_vuln_primary_critical_evidence_bounded(target):
    """LFI vuln -> ONE High 8.2 finding `lfi-view.php-page` (A18 D1; CWE-22,
    A03); evidence carries the SINGLE matched marker line — the full passwd
    file (daemon:/nobody: lines) is NOT in the evidence."""
    site = _site(target, "lfi1")
    requests, findings, note, cands = lfi_mod.run_lfi(site)
    assert cands == 2          # /view.php + /view_safe.php (genuine candidates)
    assert requests <= 12      # <=6 probes per pair, PRIMARY stops early
    assert [f["check_id"] for f in findings] == ["lfi-view.php-page"]
    f = findings[0]
    assert f["severity"] == "High" and f["cvss_score"] == 8.2
    assert f["cwe"] == "CWE-22" and "A03" in f["owasp"]
    assert f["category"] == "lfi" and f["status"] == "found"
    ev = f["evidence"]
    root_lines = [l for l in ev.splitlines() if ROOT_RE.search(l)]
    assert len(root_lines) == 1                     # the matched LINE only
    assert "daemon:" not in ev and "nobody:" not in ev
    assert "MARKER:" in ev and "REQUEST: GET" in ev
    assert XSS_MARKER not in ev


def test_lfi_control_never_reported(target):
    """The pinned LFI negative control (`lfi-view_safe*`) is a genuine
    candidate (probed) and must NEVER be reported (zero-FP gate)."""
    site = _site(target, "lfi2")
    _req, findings, _note, cands = lfi_mod.run_lfi(site)
    urls = {f["check_id"] for f in findings}
    assert cands >= 2  # the control is among the candidates (discovered)
    assert not any(c.startswith("lfi-view_safe") for c in urls)
    assert not any("view_safe" in c for c in urls)


def test_lfi_secondary_error_marker_high_not_critical(target_secondary):
    """LFI SECONDARY (4xx + 'No such file or directory' + basename in the
    body) -> HIGH 7.5, NOT Critical — the error-marker verdict."""
    site = _site(target_secondary, "lfi3")
    _req, findings, _note, _cands = lfi_mod.run_lfi(site)
    assert [f["check_id"] for f in findings] == ["lfi-view.php-page"]
    f = findings[0]
    assert f["severity"] == "High" and f["cvss_score"] == 7.5
    assert f["cwe"] == "CWE-22"
    assert "No such file or directory" in f["evidence"]
    assert "secondary" in f["evidence"].lower()


def test_lfi_safe_permission_zero_requests(home, target):
    """Under permission `safe` the family performs ZERO requests (self-gated
    fail-closed, like the other full-only families)."""
    site = _site(target, "lfi4", perm="safe")
    requests, findings, note, cands = lfi_mod.run_lfi(site)
    assert requests == 0 and findings == [] and cands == 0
    assert "gate" in note.lower() or "deny" in note.lower()


# ------------------------------------------------------------------ Scope 2
def test_ssrf_vuln_canary_finding_and_port_released(target, monkeypatch):
    """SSRF vuln -> `ssrf-fetch.php-url` High 8.2 (A18 D1; CWE-918, A10)
    standing on
    the canary hit: observed method/path/UA + token + reflected=yes; NO
    finding on the SSRF control (`ssrf-fetch_safe*`) or on the redirect
    endpoints; every canary port is RELEASED after the probe (asserted by a
    refused TCP connect)."""
    closed_ports: list[int] = []
    orig_close = ssrf_mod._Canary.close

    def spy_close(self):  # noqa: N805
        if self.port is not None:
            closed_ports.append(self.port)
        return orig_close(self)

    monkeypatch.setattr(ssrf_mod._Canary, "close", spy_close)

    site = _site(target, "ssrf1")
    requests, findings, _note, cands = ssrf_mod.run_ssrf(site)
    assert cands == 4            # redirect/fetch + both controls (all 'url')
    assert requests <= ssrf_mod.MAX_PROBES == 8
    assert [f["check_id"] for f in findings] == ["ssrf-fetch.php-url"]
    f = findings[0]
    assert f["severity"] == "High" and f["cvss_score"] == 8.2
    assert f["cwe"] == "CWE-918" and "A10" in f["owasp"]
    ev = f["evidence"]
    assert CANARY_TOKEN in ev
    assert "reflected=yes" in ev                     # /fetch.php echoes the body
    assert "CANARY HIT: GET /vh-ssrf-canary" in ev
    assert re.search(r"REQUEST: GET .*fetch\.php\?url=http://127\.0\.0\.1:",
                     ev)
    assert "UA=" in ev
    # zero-FP: the control and the non-fetching endpoints are never reported
    ids = {f["check_id"] for f in findings}
    assert not any(i.startswith(("ssrf-fetch_safe", "ssrf-redirect",
                                "ssrf-view")) for i in ids)
    # the canary lifecycle closed on EVERY probe path — ports released
    assert closed_ports, "every probe must close its canary"
    for port in closed_ports:
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()


def test_ssrf_control_and_canary_no_hit_zero_findings(target_blocked):
    """SSRF negative control (loopback blocked) + canary-no-hit -> the
    finding stands on the hit ALONE: no hit, no finding (on any endpoint)."""
    closed_ports: list[int] = []
    orig_close = ssrf_mod._Canary.close

    def spy_close(self):  # noqa: N805
        if self.port is not None:
            closed_ports.append(self.port)
        return orig_close(self)

    import cve_hunter.ssrf as _ssrf
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(_ssrf._Canary, "close", spy_close)
    try:
        site = _site(target_blocked, "ssrf2")
        requests, findings, note, cands = ssrf_mod.run_ssrf(site)
    finally:
        monkeypatch.undo()
    assert cands == 4
    assert requests == 4                      # one canary per probe, all spent
    assert findings == []                     # no hit -> NO finding
    assert "no SSRF canary hits" in note
    for port in closed_ports:                 # still released on the no-hit path
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()


def test_ssrf_canary_serves_token_once_and_closes():
    """The canary itself: 127.0.0.1 bind, serves the pinned token on
    /vh-ssrf-canary, records the FIRST request, closes after 1 hit (and
    releases the port — a second connect is refused)."""
    c = ssrf_mod._Canary()
    port = c.start()
    import urllib.request
    with urllib.request.urlopen(
            f"http://127.0.0.1:{port}{CANARY_PATH}", timeout=3) as r:
        body = r.read()
        assert body == CANARY_TOKEN.encode("utf-8")
    hit = c.wait()
    assert hit is not None
    assert hit["method"] == "GET" and hit["path"] == CANARY_PATH
    assert "User-Agent" and hit["ua"]
    # closed after exactly 1 hit: the port no longer accepts
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1).close()


def test_ssrf_canary_timeout_no_hit_releases_port():
    """The no-hit path: the canary closes within the 2.5 s bound and the
    port is released (a connect attempt is refused)."""
    c = ssrf_mod._Canary()
    port = c.start()
    import time
    t0 = time.monotonic()
    hit = c.wait(timeout=1.0)
    elapsed = time.monotonic() - t0
    assert hit is None
    assert elapsed < 2.0
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1).close()


# ------------------------------------------------------------------ Scope 3
def test_oredir_vuln_exact_location_medium(target):
    """OR vuln -> `oredir-redirect.php-url` Medium 6.1 (CWE-601, A05);
    evidence carries the EXACT Location header verbatim; NO finding on the
    OR control or the fetch endpoints; the scanner never followed the
    redirect (the external origin was never fetched)."""
    site = _site(target, "or1")
    requests, findings, _note, cands = oredir_mod.run_oredirect(site)
    assert cands == 4
    assert requests <= 8                      # <=2 probes per pair
    assert [f["check_id"] for f in findings] == ["oredir-redirect.php-url"]
    f = findings[0]
    assert f["severity"] == "Medium" and f["cvss_score"] == 6.1
    assert f["cwe"] == "CWE-601" and "A05" in f["owasp"]
    ev = f["evidence"]
    assert "Location: http://evil.example/" in ev
    assert any(l.strip() == "Location: http://evil.example/"
               for l in ev.splitlines())
    assert "REQUEST: GET" in ev
    ids = {f2["check_id"] for f2 in findings}
    assert not any(i.startswith(("oredir-redirect_safe", "oredir-fetch",
                                "oredir-view")) for i in ids)


def test_oredir_relative_location_no_finding(target_relative):
    """Precision pin: a RELATIVE Location (same-origin 302) never verdicts —
    zero oredirect-* findings."""
    site = _site(target_relative, "or2")
    _req, findings, _note, _cands = oredir_mod.run_oredirect(site)
    assert findings == []


def test_oredir_control_never_reported(target):
    """The pinned OR negative control (`oredir-redirect_safe*`) is probed
    (403, no Location) and must NEVER be reported."""
    site = _site(target, "or3")
    _req, findings, _note, cands = oredir_mod.run_oredirect(site)
    assert cands >= 4   # the control is a genuine candidate
    assert not any(f["check_id"].startswith("oredir-redirect_safe")
                   for f in findings)


# --------------------------------------------------------------- Scope 1-3
def test_severity_table_pinned(target):
    """The pinned severity table across the three families on ONE site:
    LFI HIGH 8.2 / SSRF HIGH 8.2 / OR MEDIUM 6.1 (A18 D1), with the pinned
    CWE/OWASP triples."""
    site = _site(target, "sev")
    _r1, f1, _n1, _c1 = lfi_mod.run_lfi(site)
    _r2, f2, _n2, _c2 = ssrf_mod.run_ssrf(site)
    _r3, f3, _n3, _c3 = oredir_mod.run_oredirect(site)
    table = {f["check_id"]: f for fam in (f1, f2, f3) for f in fam}
    assert len(table) == 3
    assert table["lfi-view.php-page"]["severity"] == "High"
    assert table["lfi-view.php-page"]["cvss_score"] == 8.2
    assert table["lfi-view.php-page"]["cwe"] == "CWE-22"
    assert table["ssrf-fetch.php-url"]["severity"] == "High"
    assert table["ssrf-fetch.php-url"]["cvss_score"] == 8.2
    assert table["ssrf-fetch.php-url"]["cwe"] == "CWE-918"
    assert table["oredir-redirect.php-url"]["severity"] == "Medium"
    assert table["oredir-redirect.php-url"]["cvss_score"] == 6.1
    assert table["oredir-redirect.php-url"]["cwe"] == "CWE-601"
    for f in table.values():
        assert f["status"] == "found"
        assert f["references"]


def test_cross_family_injection_zero_fp_a16_shapes(target):
    """Cross-family zero-FP gate: the injection family (SQLi + XSS) run
    against the A16 hermetic shapes yields ZERO sqli-*/xss-* findings on any
    A16 endpoint (view/view_safe/redirect/redirect_safe/fetch/fetch_safe) —
    the pinned bodies (file not found / invalid page / redirect not allowed
    / fetch failed / fetch not allowed / empty 302 body) carry no marker,
    no error signature and no payload echo."""
    site = _site(target, "xfam")
    _req, findings, _note = injection.run_injection(site, session=None)
    bad = [f for f in findings
           if f["category"] == "injection"
           and _ep_stem(f["check_id"]) in A16_EP_STEMS]
    assert bad == []
    # ... while the classic login form DOES yield its injection findings
    # (mixed-app coexistence, A4): sqli + xss on /login.php.
    ids = {f["check_id"] for f in findings}
    assert any(i.startswith("sqli-login.php-") for i in ids)
    assert any(i.startswith("xss-login.php-") for i in ids)


# -------------------------------------------------------------- Scope 4
def test_assess_e2e_findings_and_audit_rows(home, target, capsys):
    """A4 shape: `assess` (no profiles, no --idor) stores the three A16
    findings with the pinned severities, ZERO pinned controls, ZERO
    cross-family FPs, ZERO idor-*; audit rows lfi_run/ssrf_run/oredir_run
    result='ok' with probe/finding counts and NO credential values; the
    A13-style sqli/xss findings on /login.php coexist."""
    sites.add_site(target, "a16e2e", "full", "a16 e2e")
    site = sites.find_site(sites.load_sites(), "a16e2e")
    capsys.readouterr()
    rc = assess.run_assess(site)
    out = capsys.readouterr().out
    assert rc == 0
    assert "lfi=" in out and "ssrf=" in out and "oredir=" in out

    conn = db.connect()
    try:
        rows = db.latest_assess(conn, "a16e2e")
        a16_rows = conn.execute(
            "SELECT action, result, detail FROM audit_log "
            "WHERE action IN ('lfi_run','ssrf_run','oredir_run') "
            "AND target='a16e2e' ORDER BY id").fetchall()
    finally:
        conn.close()

    by_id = {r["check_id"]: r for r in rows}
    assert "lfi-view.php-page" in by_id
    assert "ssrf-fetch.php-url" in by_id
    assert "oredir-redirect.php-url" in by_id
    assert by_id["lfi-view.php-page"]["severity"] == "High"
    assert by_id["ssrf-fetch.php-url"]["severity"] == "High"
    assert by_id["oredir-redirect.php-url"]["severity"] == "Medium"
    # mixed-app coexistence (A4): the injection findings are still stored
    assert any(i.startswith("sqli-login.php-") for i in by_id)
    # the 3x zero-FP gate (pinned controls absent)
    ids = set(by_id)
    assert not any(i.startswith(("lfi-view_safe", "ssrf-fetch_safe",
                                "oredir-redirect_safe")) for i in ids)
    # cross-family zero-FP gate
    for i in ids:
        if i.startswith(("sqli-", "xss-")):
            assert _ep_stem(i) not in A16_EP_STEMS, i
    # A15 skip path: no --idor flag -> zero idor-*
    assert not any(i.startswith("idor-") for i in ids)

    # audit rows: one 'ok' per family, counts in detail, no credentials
    assert [a for a, _r, _d in a16_rows] == ["lfi_run", "ssrf_run",
                                             "oredir_run"]
    for action, result, detail in a16_rows:
        assert result == "ok"
        assert "candidates=" in detail and "probes=" in detail
        assert "findings=" in detail
        for never in NEVER:
            assert never not in (action + result + detail)


def test_safe_permission_skips_a16(home, target, capsys):
    """Scope 4: permission `safe` -> all three A16 families SKIPPED with a
    one-line note, zero A16 findings, audit rows result='skipped' (A14
    behaviour unchanged: injection is skipped too)."""
    sites.add_site(target, "a16safe", "safe", "a16 safe")
    site = sites.find_site(sites.load_sites(), "a16safe")
    capsys.readouterr()
    rc = assess.run_assess(site)
    out = capsys.readouterr().out
    assert rc == 0
    assert "skipped" in out

    conn = db.connect()
    try:
        rows = db.latest_assess(conn, "a16safe")
        skipped = conn.execute(
            "SELECT action, result FROM audit_log "
            "WHERE action IN ('lfi_run','ssrf_run','oredir_run') "
            "AND target='a16safe'").fetchall()
    finally:
        conn.close()
    ids = [r["check_id"] for r in rows]
    assert not any(i.startswith(("lfi-", "ssrf-", "oredir-")) for i in ids)
    assert not any(i.startswith(("sqli-", "xss-")) for i in ids)
    assert {a for a, _r in skipped} == {"lfi_run", "ssrf_run",
                                        "oredir_run"}
    for _a, r in skipped:
        assert r == "skipped"


def test_determinism_two_runs_same_check_ids(home, target):
    """Determinism (A7 shape): two full assess runs -> IDENTICAL stored
    check_id sets (no new FPs, no missing findings, no flake); the audit
    gains exactly one more lfi_run/ssrf_run/oredir_run triple (all 'ok')."""
    sites.add_site(target, "a16det", "full", "a16 det")
    site = sites.find_site(sites.load_sites(), "a16det")
    assert assess.run_assess(site) == 0
    conn = db.connect()
    try:
        ids1 = sorted(r["check_id"] for r in db.latest_assess(conn, "a16det"))
        n1 = conn.execute(
            "SELECT count(*) FROM audit_log WHERE action='lfi_run' "
            "AND target='a16det' AND result='ok'").fetchone()[0]
    finally:
        conn.close()

    assert assess.run_assess(site) == 0
    conn = db.connect()
    try:
        ids2 = sorted(r["check_id"] for r in db.latest_assess(conn, "a16det"))
        n2 = conn.execute(
            "SELECT count(*) FROM audit_log WHERE action='lfi_run' "
            "AND target='a16det' AND result='ok'").fetchone()[0]
    finally:
        conn.close()
    assert ids1 == ids2
    assert {"lfi-view.php-page", "ssrf-fetch.php-url",
            "oredir-redirect.php-url"} <= set(ids1)
    assert n2 == n1 + 1


# -------------------------------------------------------------- Scope 5
def _assert_report_common(md: str, html: str, cred_never: tuple) -> None:
    for c in cred_never:
        assert c not in md and c not in html, f"credential leaked: {c!r}"
    # fenced remediation in the .md ...
    assert "```python" in md
    # ... rendered as <pre> in the .html, NO literal ``` fence in .html
    assert "<pre>" in html
    assert "```" not in html, "literal fence leaked into .html"
    # one replayable, STATELESS curl (A16 PoCs carry no session cookie)
    assert "curl" in md and "curl" in html
    assert "REQUEST_HEADER: Cookie" not in md


def test_bounty_a16_per_class_reports(home, target):
    """Scope 5: bounty --check renders each A16 class from the stored batch:
    per-class needles in md AND html (SSRF: token + observed request +
    reflected flag; LFI: the single marker line, full passwd absent; OR:
    exact Location), CWE+OWASP per class, zero credentials, stateless curl,
    fenced/<pre> remediation."""
    sites.add_site(target, "a16bt", "full", "a16 bounty")
    site = sites.find_site(sites.load_sites(), "a16bt")
    assert assess.run_assess(site) == 0

    day = report.today()
    out_dir = home / "reports" / day

    for cid, needles in (
        ("ssrf-fetch.php-url",
         (CANARY_TOKEN, "CANARY HIT", "reflected=yes",
          "GET /vh-ssrf-canary", "CWE-918", "A10")),
        ("lfi-view.php-page",
         ("CWE-22", "A03", "MARKER:")),
        ("oredir-redirect.php-url",
         ("CWE-601", "A05", "Location: http://evil.example/")),
    ):
        assert bounty.run_bounty(site, check_id=cid) == 0
        md = (out_dir / f"a16bt_bounty_{cid}.md").read_text(encoding="utf-8")
        html = (out_dir / f"a16bt_bounty_{cid}.html").read_text(
            encoding="utf-8")
        for n in needles:
            assert n in md, f"{cid}: {n!r} missing in .md"
            assert n in html, f"{cid}: {n!r} missing in .html"
        _assert_report_common(md, html, NEVER)

    # SSRF: the exact request line (target endpoint + canary URL)
    md = (out_dir / "a16bt_bounty_ssrf-fetch.php-url.md").read_text(
        encoding="utf-8")
    assert re.search(r"REQUEST: GET .*fetch\.php\?url=http://127\.0\.0\.1:",
                     md)
    # LFI: EXACTLY ONE line matching the root marker, full passwd absent
    md = (out_dir / "a16bt_bounty_lfi-view.php-page.md").read_text(
        encoding="utf-8")
    root_lines = [l for l in md.splitlines() if ROOT_RE.search(l)]
    assert len(root_lines) == 1
    assert "daemon:" not in md and "nobody:" not in md
    # OR: the exact header line rendered verbatim
    md = (out_dir / "a16bt_bounty_oredir-redirect.php-url.md").read_text(
        encoding="utf-8")
    assert any(l.strip() == "Location: http://evil.example/"
               for l in md.splitlines())
    # endpoint-accurate claims: the report names the finding's endpoint
    md = (out_dir / "a16bt_bounty_ssrf-fetch.php-url.md").read_text(
        encoding="utf-8")
    assert "/fetch.php" in md
    md = (out_dir / "a16bt_bounty_lfi-view.php-page.md").read_text(
        encoding="utf-8")
    assert "/view.php" in md


def test_bounty_default_pick_not_hijacked_by_critical_lfi(home, target,
                                                           capsys):
    """Scope 5 pin: the DEFAULT top-finding path (no --check) stays
    injection-only — the CRITICAL LFI must not hijack it (A13/A14
    byte-identity)."""
    sites.add_site(target, "a16pick", "full", "a16 pick")
    site = sites.find_site(sites.load_sites(), "a16pick")
    assert assess.run_assess(site) == 0
    capsys.readouterr()
    rc = bounty.run_bounty(site)
    out = capsys.readouterr().out
    assert rc == 0
    m = re.search(r"check=([A-Za-z0-9._-]+)", out)
    assert m, out
    assert m.group(1).startswith(("sqli-", "xss-")), m.group(1)


def test_bounty_unknown_check_exit2(home, target):
    """A13 semantics intact: unknown --check -> exit 2."""
    sites.add_site(target, "a16u2", "full", "a16 exit2")
    site = sites.find_site(sites.load_sites(), "a16u2")
    assert bounty.run_bounty(site, check_id="nope") == 2


# ---------------------------------------------------------------- Scope CLI
def test_cli_assess_and_bounty_check_exit0(home, cli, target):
    """CLI level (A5/A6 shape): assess -> exit 0; bounty --check for the SSRF
    id -> exit 0 + both artifacts written; bogus check -> exit 2."""
    r = cli("sites", "add", target, "--name", "a16cli", "--permission",
            "full")
    assert r.returncode == 0, r.stderr
    r = cli("assess", "a16cli")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Traceback" not in (r.stdout + r.stderr)

    for cid in ("ssrf-fetch.php-url", "lfi-view.php-page",
                "oredir-redirect.php-url"):
        r = cli("bounty", "a16cli", "--check", cid)
        assert r.returncode == 0, r.stdout + r.stderr
        day = report.today()
        assert (home / "reports" / day
                / f"a16cli_bounty_{cid}.md").exists()
        assert (home / "reports" / day
                / f"a16cli_bounty_{cid}.html").exists()

    r = cli("bounty", "a16cli", "--check", "nope-123")
    assert r.returncode == 2


def test_bounty_oredir_dual_spelling_alias_one_way(home, target,
                                                   monkeypatch):
    """A16 fix-round (contract dual spelling): BOTH the stored id
    `oredir-redirect.php-url` (Scope 3 / A4) and the contract's verbatim A6
    spelling `oredirect-redirect.php-url` resolve via the bounty named-check
    path to the SAME finding (same check_id/title/severity, byte-identical
    rendering, zero credentials). The alias is ONE-WAY: the stored id keeps
    its spelling and a NON-aliased unknown id still exits 2 (the alias must
    not become a wildcard)."""
    sites.add_site(target, "a16alias", "full", "a16 alias")
    site = sites.find_site(sites.load_sites(), "a16alias")
    assert assess.run_assess(site) == 0

    # the stored batch keeps the PINNED spelling (the alias never renames)
    conn = db.connect()
    try:
        ids = [r["check_id"] for r in db.latest_assess(conn, "a16alias")]
    finally:
        conn.close()
    assert "oredir-redirect.php-url" in ids
    assert "oredirect-redirect.php-url" not in ids

    # named-check path: BOTH spellings resolve the SAME stored finding
    stored = bounty._pick("a16alias", "oredir-redirect.php-url")
    alias = bounty._pick("a16alias", "oredirect-redirect.php-url")
    assert stored is not None and alias is not None
    assert stored["check_id"] == "oredir-redirect.php-url"
    assert alias["check_id"] == stored["check_id"]
    assert alias["title"] == stored["title"]
    assert alias["severity"] == stored["severity"]

    # run_bounty: both spellings exit 0 and render the SAME finding —
    # byte-identical .md/.html (the artifact name uses the stored id).
    # Pin the wall-clock "generated" stamp so the byte-identity assertion
    # is deterministic across second boundaries.
    monkeypatch.setattr(bounty, "utc_now_iso",
                        lambda: "2026-11-28T00:00:00Z")
    assert bounty.run_bounty(site, check_id="oredir-redirect.php-url") == 0
    day = report.today()
    out_dir = home / "reports" / day
    md1 = (out_dir / "a16alias_bounty_oredir-redirect.php-url.md").read_text(
        encoding="utf-8")
    html1 = (out_dir / "a16alias_bounty_oredir-redirect.php-url.html").read_text(
        encoding="utf-8")
    assert bounty.run_bounty(site, check_id="oredirect-redirect.php-url") == 0
    md2 = (out_dir / "a16alias_bounty_oredir-redirect.php-url.md").read_text(
        encoding="utf-8")
    html2 = (out_dir / "a16alias_bounty_oredir-redirect.php-url.html").read_text(
        encoding="utf-8")
    assert md1 == md2, "the two spellings must render byte-identically"
    assert html1 == html2
    for n in ("Location: http://evil.example/", "CWE-601", "A05"):
        assert n in md1, f"pinned A6 needle missing: {n!r}"
        assert n in html1
    _assert_report_common(md1, html1, NEVER)

    # ONE-WAY: a NON-aliased unknown id still resolves nothing -> exit 2
    assert bounty._pick("a16alias", "oredirect-nonexistent-xyz") is None
    assert bounty.run_bounty(site, check_id="oredirect-nonexistent-xyz") == 2
    # ... and the stored id itself was never touched by the alias
    conn = db.connect()
    try:
        ids2 = [r["check_id"] for r in db.latest_assess(conn, "a16alias")]
    finally:
        conn.close()
    assert "oredir-redirect.php-url" in ids2
    assert "oredirect-redirect.php-url" not in ids2
