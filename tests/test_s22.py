"""A22 tests — bounty 9.0 calibration (contracts/s22.md), offline.

Hermetic by construction (the test_s16/test_s19/test_s21 pattern): findings
are SEEDED straight into the isolated store (``db.replace_assess`` under
the ``home`` fixture) and rendered through ``bounty.run_bounty`` /
``bounty.run_summary``. No live targets, no network:

(i)   D1 — a seeded ssrf finding (CWE-918, its stored ``impact`` string
       carrying the pre-A22 overshoot wording) renders §2 (between
       ``## 2. Business Impact`` and ``## 3. Proof of Concept``) with the
       3 pinned honest bullets byte-exact IN ORDER, the stored impact
       string ABSENT from the render, ``IMDS`` EXACTLY ONCE in the .md
       (on the ``Potential, not demonstrated:`` bullet), the 2 overshoot
       phrases GONE; the §1 headline + the A21 D1 §3.3 pointer + the A18
       C3 §3.6 needles stay intact; a seeded CWE-89 (sqli) finding's §2
       renders ITS stored impact bullet byte-identical (D1 fires ONLY on
       CWE-918 — the control).
(ii)  D2 — seeded findings with EACH of the 5 D2 check_ids render the
       ``## Deduplication`` section with the 2 A21 bullets byte-identical
       followed by the pinned justification bullet (once; md + html),
       while seeded lfi/oredirect/sqli-admin/idor findings render EXACTLY
       the A21 2-bullet section (ZERO ``Same-class overlap acknowledged``
       tokens — the control).
(iii) D3 — a seeded xss finding whose evidence carries
       ``EXECUTION REPLAY PAYLOAD:`` renders the pinned D3.2 paragraph in
       ``## 6. Disclosure Note`` EXACTLY ONCE (md + html); a seeded xss
       finding WITHOUT the line renders the A21 Disclosure byte-identical
       (ZERO ``Known limitation`` tokens); a day dir with rendered
       reports yields an ``ASSESSMENT_SUMMARY.md`` whose
       ``## Limitations`` carries the 4 A21 bullets byte-identical IN
       ORDER followed by the pinned D3.1 bullet exactly once (md + html).
(iv)  A17 C1 / A21 invariants inside the same renders — the seeded
       findings' §1 headlines byte-identical to their A21 shapes
       (8.2 / 9.8 / 9.1 / 7.6), the A21 D1 ssrf §3.3 pointer still
       present, the A21 D2 ``TAG REFLECTION BODY:`` 4-line adjacency
       still holding for an unescaped-verbatim xss seed (D2 body line
       between TAG REFLECTION and EXECUTION REPLAY PAYLOAD) — A22
       changes NOTHING except ssrf §2 / the 5 Dedup sections / the 3
       Disclosure sections / the summary Limitations.
"""
from __future__ import annotations

import re

import pytest  # noqa: F401  (fixture discovery parity with the s16–s21 files)

from cve_hunter import bounty, db, report

TS = "2026-11-30T00:00:00Z"

# ------------------------------------------------------- pinned literals
# (BYTE-EXACT — contracts/s22.md A6.1/A6.2/A6.3; the tests pin them
# against the module constants so a drift in either direction fails
# here first.)
SSRF_BULLETS = [
    "SSRF to loopback addresses — can reach local services on the same "
    "host (localhost admin panels, 127.0.0.1 services); the captured "
    "evidence is a loopback canary hit (127.0.0.1:18099), and that "
    "loopback scope is the demonstrated impact.",
    "Requires no authentication — a single URL with a parameter the "
    "application fetches server-side.",
    "Potential, not demonstrated: if the application were to fetch "
    "non-loopback targets as well, the same unvalidated fetch could "
    "reach internal services, admin interfaces and cloud metadata "
    "endpoints (classic chains: credential theft (IMDS) and internal "
    "pivoting) — the captured canary hit is loopback-only.",
]
# ADJ-2 (verified in the A21 package): the CORRECT endpoints — /api/login
# for jsonsqli (field 'user'), /api/comment for jsonxss (field 'body').
D2_JUSTIFICATION = {
    "sqli-login.php-password": (
        "Same-class overlap acknowledged: this login-form SQL injection "
        "and the JSON API SQL injection (bounty_jsonsqli-api-login-user) "
        "are the same login function reached through two different input "
        "channels — a strict program may consolidate them into one "
        "payout. They are reported separately because the attack "
        "surfaces differ: this finding is the HTML form endpoint /login."
        "php (parameters 'user_name' and 'password', "
        "application/x-www-form-urlencoded); the JSON finding is the API "
        "endpoint /api/login (field 'user', application/json). Distinct "
        "endpoint, distinct parameter, distinct input channel (form POST "
        "vs JSON API); if consolidated, the two reports together document "
        "the full input-channel surface of the same login function."),
    "jsonsqli-api-login-user": (
        "Same-class overlap acknowledged: this JSON API SQL injection "
        "and the login-form SQL injection (bounty_sqli-login.php-password) "
        "are the same login function reached through two different input "
        "channels — a strict program may consolidate them into one "
        "payout. They are reported separately because the attack "
        "surfaces differ: this finding is the JSON API endpoint /api/"
        "login (field 'user', application/json, stateless public access); "
        "the form finding is the HTML endpoint /login.php (parameters "
        "'user_name' and 'password', application/x-www-form-urlencoded). "
        "Distinct endpoint, distinct parameter, distinct input channel "
        "(JSON API vs form POST); if consolidated, the two reports "
        "together document the full input-channel surface of the same "
        "login function."),
    "xss-login.php-password": (
        "Same-class overlap acknowledged: this reflected XSS and the "
        "other XSS findings in this package (bounty_jsonxss-api-comment-"
        "body, vulntarget-auth_bounty_xss-admin.php-name) share the "
        "CWE-79 class — a strict program may consolidate same-class XSS "
        "instances. They are reported separately because each is a "
        "distinct sink: this finding reflects the login form's "
        "'password' parameter on /login.php (application/x-www-"
        "form-urlencoded, anonymous context, reflected immediately); the "
        "JSON finding stores the 'body' field on /api/comment "
        "(application/json) and the companion view /api/comment/view "
        "serves it unescaped (stored-then-reflected); the admin finding "
        "reflects the 'name' parameter on /admin.php (authenticated "
        "member session). Distinct endpoint, distinct parameter, "
        "distinct context for each; if consolidated, the three reports "
        "together document the full reflected-XSS surface."),
    "jsonxss-api-comment-body": (
        "Same-class overlap acknowledged: this JSON API XSS and the other "
        "XSS findings in this package (vulntarget_bounty_xss-login.php-"
        "password, vulntarget-auth_bounty_xss-admin.php-name) share the "
        "CWE-79 class — a strict program may consolidate same-class XSS "
        "instances. They are reported separately because each is a "
        "distinct sink: this finding stores the 'body' field on /api/"
        "comment (application/json) and the companion view /api/comment/"
        "view serves it unescaped (stored-then-reflected, anonymous "
        "context); the login finding reflects the 'password' parameter "
        "on /login.php (application/x-www-form-urlencoded, reflected "
        "immediately); the admin finding reflects the 'name' parameter "
        "on /admin.php (authenticated member session). Distinct "
        "endpoint, distinct parameter, distinct sink behaviour for each; "
        "if consolidated, the three reports together document the full "
        "reflected-XSS surface."),
    "xss-admin.php-name": (
        "Same-class overlap acknowledged: this admin-form reflected XSS "
        "and the other XSS findings in this package "
        "(vulntarget_bounty_xss-login.php-password, "
        "bounty_jsonxss-api-comment-body) share the CWE-79 class — a "
        "strict program may consolidate same-class XSS instances. They "
        "are reported separately because each is a distinct sink: this "
        "finding reflects the 'name' parameter on /admin.php "
        "(authenticated member session — the finding is session-scoped); "
        "the login finding reflects the 'password' parameter on /login."
        "php (application/x-www-form-urlencoded, anonymous, reflected "
        "immediately); the JSON finding stores the 'body' field on /api/"
        "comment (application/json) and the companion view serves it "
        "unescaped (stored-then-reflected). Distinct endpoint, distinct "
        "parameter, distinct authentication context for each; if "
        "consolidated, the three reports together document the full "
        "reflected-XSS surface."),
}
D3_DISCLOSURE_NOTE = (
    "Known limitation: the execution-replay beacon in this report "
    "listens on the fixed literal port 18199 (free-port fallback only on "
    "collision — the actual bound port is written to the port file "
    "immediately before serving). The port is a fixed literal, not "
    "configurable; it is retained as-is and documented as a known "
    "limitation.")
D3_SUMMARY_BULLET = (
    "Known limitation (not fixed): the XSS execution-replay beacon "
    "listens on the fixed literal port 18199 (free-port fallback only on "
    "collision — the actual bound port is written to the port file "
    "immediately before serving). Making the port configurable would "
    "alter the frozen A19 beacon pin; the fixed literal is retained and "
    "documented here as a known limitation.")
# the 2 A21 Dedup bullets (the first is byte-pinned; the second carries a
# context-derived tail — pinned by prefix, the existing suite's style)
DEDUP_BULLET_1 = (
    "Configuration findings (security headers, CSP, TLS) are reported "
    "separately and are not part of this vulnerability report.")
DEDUP_BULLET_2_PREFIX = (
    "This finding is not a re-report of a configuration weakness: it is ")
# the A21 summary ## Limitations bullets (byte-pinned, IN ORDER)
LIMITATIONS_A21 = [
    "Detection-only: findings are demonstrated with inert markers and "
    "verbatim evidence; no exploitation beyond the bounded probes above.",
    "Ephemeral canaries: the SSRF canary and the XSS beacon exist only "
    "for the duration of their replay blocks; the loopback ports close "
    "automatically.",
    "Scope is limited to the declared in-scope targets and their named "
    "endpoints; no out-of-scope hosts, no social-engineering, no "
    "physical testing.",
    "Store-dependent snippets (e.g. the jsonxss view snippet) reflect "
    "the comment-store contents at render time.",
]
# the A21 D2 unescaped-verbatim xss 4-line tail (ADJ-5 pinned order)
XSS_PROBE = "cvehunter_xss_html_7c2d4e<b>x</b>"
ESCAPING_LINE = (
    "ESCAPING CHECK: unescaped-verbatim (execution-capable) — "
    "demonstrated")
TAG_LINE = "TAG REFLECTION: " + XSS_PROBE
BODY_LINE = (
    "TAG REFLECTION BODY: <html><body><div>" + XSS_PROBE +
    "</div></body></html>")
REPLAY_LINE = (
    "EXECUTION REPLAY PAYLOAD: http://127.0.0.1:18199/vh-xssbeacon_6d4e2a")
# the A21 D1 ssrf §3.3 pointer (byte-pinned in test_s21)
SSRF_33_POINTER = (
    "The detection-time canary is ephemeral and closed by now — a replay "
    "curl to it would hit a dead port. The replayable proof is the "
    "SELF-CONTAINED REPLAY in section 3.6 below, which spins up its own "
    "one-shot canary on a free port: run that block EXACTLY AS PRINTED.")


# --------------------------------------------------------------- helpers
def _finding(**kw) -> dict:
    base = {
        "category": "injection",
        "check_id": "x",
        "title": "Finding",
        "severity": "High",
        "cvss_score": 8.2,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        "cwe": "CWE-79",
        "owasp": "A03:2021 Injection",
        "description": "The inert marker was reflected UN-ESCAPED.",
        "impact": "Arbitrary script execution in a victim's browser.",
        "evidence": "",
        "remediation": "Escape output for the HTML context.",
        "references": "https://owasp.org/www-community/attacks/xss/",
        "status": "found",
    }
    base.update(kw)
    return base


def _poc_evidence(url: str, body: str = "", resp_status: str = "200",
                  resp_body: str = "<div>Welcome</div>",
                  detection: str = "marker reflected unescaped in response",
                  cookie: str = "", extra: str = "") -> str:
    """A13-shape PoC evidence block (the ``_parse_poc`` seam's input)."""
    lines = [f"REQUEST: POST {url}"]
    if cookie:
        lines.append(f"REQUEST_HEADER: Cookie: {cookie}")
    if body:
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


def _seed(home, name: str, findings) -> None:
    conn = db.connect()
    try:
        db.replace_assess(conn, name,
                          findings if isinstance(findings, list)
                          else [findings], TS)
    finally:
        conn.close()


def _read(home, name: str, fname: str) -> tuple[str, str]:
    rd = home / "reports" / report.today()
    return ((rd / (fname + ".md")).read_text(encoding="utf-8"),
            (rd / (fname + ".html")).read_text(encoding="utf-8"))


def _section(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


def _dedup_bullets_md(md: str) -> list[str]:
    sec = _section(md, "## Deduplication", "## 6. Disclosure Note")
    return [ln for ln in sec.split("\n") if ln.startswith("- ")]


def _disclosure_md(md: str) -> str:
    return _section(md, "## 6. Disclosure Note", "_Report generated")


def _disclosure_html(html: str) -> str:
    return _section(html, "<h2>6. Disclosure Note</h2>",
                    "Report generated")


# ------------------------------------------------------------ finding seeds
def _ssrf_finding(site_url: str) -> dict:
    return _finding(
        category="ssrf",
        check_id="ssrf-fetch.php-url",
        title="Server-side request forgery on parameter 'url'",
        severity="High", cvss_score=8.2,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        cwe="CWE-918",
        # the pre-A22 overshoot wording (ssrf.py's stored impact string —
        # A22 stops the RENDER layer from rendering it for CWE-918, the
        # store row stays untouched — ADJ-1)
        impact="The server's network position is the attack surface.",
        evidence=(
            f"REQUEST: GET {site_url}/fetch.php"
            "?url=http://127.0.0.1:18099/vh-ssrf-canary\n"
            "---\n"
            "RESPONSE: HTTP/1.1 200 (21 bytes)\n"
            "RESPONSE_BODY (first 1200 bytes):\n"
            "vh_ssrf_canary_5e8a1c\n"
            "---\n"
            "DETECTION: scanner-side loopback canary recorded the "
            "target's request (CWE-918)\n"
            "CANARY HIT: GET /vh-ssrf-canary UA=Python-urllib/3.14 "
            "token=vh_ssrf_canary_5e8a1c reflected=yes"),
    )


def _sqli_finding(site_url: str, check_id: str = "sqli-login.php-password",
                  param: str = "password") -> dict:
    return _finding(
        category="injection",
        check_id=check_id,
        title=f"SQL injection detected on parameter '{param}'",
        severity="Critical", cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-89",
        impact="Potential full database compromise (read/write).",
        evidence=_poc_evidence(
            f"{site_url}/login.php", f"{param}=1%27",
            resp_body="(1064, 'syntax error')",
            detection="database error signature matched 'sql syntax'"),
        remediation="Use parameterised queries.",
    )


def _jsonsqli_finding(site_url: str) -> dict:
    return _finding(
        category="jsonsqli",
        check_id="jsonsqli-api-login-user",
        title="SQL injection in the JSON API login field 'user'",
        severity="Critical", cvss_score=9.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe="CWE-89",
        impact="Potential full database compromise (read/write).",
        evidence=_poc_evidence(
            f"{site_url}/api/login",
            body="{\"user\": \"1'\"}",
            resp_body="{\"error\": \"syntax error near '1'\"}",
            detection="database error signature in the JSON error field"),
        remediation="Use parameterised queries.",
    )


def _xss_finding(site_url: str, check_id: str = "xss-login.php-password",
                 param: str = "password", with_replay: bool = True,
                 cookie: str = "") -> dict:
    extra = ESCAPING_LINE + "\n" + TAG_LINE + "\n" + BODY_LINE
    if with_replay:
        extra += "\n" + REPLAY_LINE
    return _finding(
        category="injection",
        check_id=check_id,
        title=f"Reflected XSS on parameter '{param}'",
        evidence=_poc_evidence(
            f"{site_url}/login.php",
            f"{param}=cvehunter_xss_probe_9f3a2c",
            resp_body=f"<div>Welcome, cvehunter_xss_probe_9f3a2c</div>",
            cookie=cookie, extra=extra),
    )


def _jsonxss_finding(site_url: str) -> dict:
    return _finding(
        category="jsonxss",
        check_id="jsonxss-api-comment-body",
        title="Stored XSS via the JSON API comment field 'body'",
        evidence=_poc_evidence(
            f"{site_url}/api/comment",
            body="{\"body\": \"" + XSS_PROBE + "\"}",
            resp_body="OK",
            extra=REPLAY_LINE),
    )


def _lfi_finding(site_url: str) -> dict:
    return _finding(
        category="lfi",
        check_id="lfi-view.php-page",
        title="Local file inclusion on parameter 'page'",
        cwe="CWE-22",
        evidence=(
            "param=page; payload=..%2f..%2f..%2f..%2fetc%2fpasswd; "
            "verdict=PRIMARY\n"
            f"REQUEST: GET {site_url}/view.php"
            "?page=..%2f..%2f..%2f..%2fetc%2fpasswd\n"
            "---\n"
            "RESPONSE: HTTP/1.1 200 (4128 bytes)\n"
            "MARKER: root:x:0:0:root:/root:/bin/bash\n"
            "DETECTION: primary: 2xx response body matches the pinned "
            "passwd marker root:[^:\\n]*:0:0: — the file-resolution "
            "parameter was joined into a real path"),
    )


def _oredir_finding(site_url: str) -> dict:
    return _finding(
        category="oredir",
        check_id="oredir-redirect.php-url",
        title="Open redirect on parameter 'url'",
        severity="Medium", cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        cwe="CWE-601",
        evidence=(
            "param=url; probe=http://evil.example/\n"
            f"REQUEST: GET {site_url}/redirect.php?url=http://evil.example/\n"
            "---\n"
            "RESPONSE: HTTP/1.1 302 (0 bytes)\n"
            "Location: http://evil.example/\n"
            "DETECTION: first-hop 3xx response whose Location header is "
            "the pinned external origin verbatim (CWE-601)"),
    )


def _sqli_admin_finding(site_url: str) -> dict:
    return _finding(
        category="injection",
        check_id="sqli-admin.php-name",
        title="SQL injection on the admin 'name' field",
        severity="Critical", cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe="CWE-89",
        impact="Potential full database compromise (read/write).",
        evidence=_poc_evidence(
            f"{site_url}/admin.php", "name=1%27",
            resp_body="(1064, 'syntax error')",
            cookie="member=cookievalue",
            detection="database error signature matched 'sql syntax'"),
        remediation="Use parameterised queries.",
    )


def _idor_finding(site_url: str) -> dict:
    return _finding(
        category="idor",
        check_id="idor-invoices",
        title="Broken object-level authorization on /invoices/<id>",
        severity="Critical", cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe="CWE-639",
        evidence=(
            f"REQUEST: GET {site_url}/invoices/1\n"
            "---\n"
            "RESPONSE: HTTP/1.1 200 (312 bytes)\n"
            "BODY: owner: alice; total: 42.00\n"
            "---\n"
            "DETECTION: member B's session reads member A's object "
            "(CWE-639)"),
    )


def _xss_admin_finding(site_url: str) -> dict:
    """A17 C1 cookie-rule seed: stored PR:N vector + a PoC session cookie
    -> the rendered PR:L recompute (7.6) + the A14 batch rating line."""
    return _finding(
        category="injection",
        check_id="xss-admin.php-name",
        title="Reflected XSS on the admin 'name' field",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        evidence=_poc_evidence(
            f"{site_url}/admin.php",
            "name=cvehunter_xss_probe_9f3a2c",
            resp_body="<div>Welcome, cvehunter_xss_probe_9f3a2c</div>",
            cookie="member=cookievalue",
            extra=ESCAPING_LINE + "\n" + TAG_LINE + "\n" + BODY_LINE +
                  "\n" + REPLAY_LINE),
    )


# --------------------------------------------------------- constants guard
def test_constants_pinned_byte_exact():
    """The module constants match the contract literals byte-for-byte —
    a drift in either direction fails here first (the A6.1/A6.2/A6.3
    needles)."""
    assert bounty._SSRF_HONEST_IMPACT == SSRF_BULLETS
    assert set(bounty._DEDUP_JUSTIFICATION) == set(D2_JUSTIFICATION)
    for k, v in D2_JUSTIFICATION.items():
        assert bounty._DEDUP_JUSTIFICATION[k] == v, k
        assert bounty._DEDUP_JUSTIFICATION[k].count(
            "a strict program may consolidate") == 1
    assert bounty._D3_DISCLOSURE_NOTE == D3_DISCLOSURE_NOTE
    assert bounty._D3_SUMMARY_BULLET == D3_SUMMARY_BULLET
    # the honesty fence (A6.4): NO bullet carries a forbidden phrase
    forbidden = ("independent vulnerability", "separate vulnerabilities",
                 "different root cause", "unrelated vulnerability")
    for v in bounty._DEDUP_JUSTIFICATION.values():
        for phrase in forbidden:
            assert phrase not in v
    for v in bounty._DEDUP_JUSTIFICATION.values():
        assert "if consolidated" in v


# ------------------------------------------------------------ (i) D1 ssrf
def test_d1_ssrf_honest_section2(home, monkeypatch):
    """(i) D1: the seeded CWE-918 finding renders §2 with the 3 pinned
    honest bullets byte-exact IN ORDER; the stored overshoot impact +
    the 2 A21 overshoot phrases are ABSENT; IMDS EXACTLY ONCE (on the
    Potential bullet); §1/§3.3/§3.6 stay A21-identical."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    _seed(home, "a22s1", _ssrf_finding("http://127.0.0.1:9981"))
    site = {"name": "a22s1", "url": "http://127.0.0.1:9981/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="ssrf-fetch.php-url") == 0
    md, html = _read(home, "a22s1", "a22s1_bounty_ssrf-fetch.php-url")

    # §2 = the 3 pinned bullets, in order, each on its own '- ' line
    sec2 = _section(md, "## 2. Business Impact", "## 3. Proof of Concept")
    lines = [ln for ln in sec2.split("\n") if ln.startswith("- ")]
    assert lines == [f"- {b}" for b in SSRF_BULLETS]

    # the stored impact string (the pre-A22 overshoot) is ABSENT
    assert "The server's network position is the attack surface." not in md
    assert "The server's network position is the attack surface." not in html
    # the 2 A21 overshoot phrases are ABSENT (A6.1)
    for phrase in ("The application's network position is the attack "
                   "surface",
                   "The server's network position is the foothold"):
        assert phrase not in md
        assert phrase not in html
    # IMDS EXACTLY ONCE in the md, on the Potential bullet (A6.1/A6.4d)
    assert md.count("IMDS") == 1
    imds_line = [ln for ln in md.split("\n") if "IMDS" in ln]
    assert len(imds_line) == 1
    assert imds_line[0].startswith("- Potential, not demonstrated:")
    assert "cloud metadata endpoints" in imds_line[0]
    assert "cloud metadata endpoints" in md and md.count(
        "cloud metadata endpoints") == 1
    assert html.count("IMDS") == 1
    assert html.count("SSRF to loopback addresses") == 1
    assert html.count("Potential, not demonstrated") == 1

    # §1 headline unchanged (A17 C1, derived from the stored vector)
    assert ("**HIGH — CVSS 8.2** (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
            "C:H/I:L/A:N)") in md
    # the A21 D1 §3.3 pointer is still present (A11) — and no 18099 in §3.3
    s33 = _section(md, "### 3.3 Replayable curl", "### 3.4")
    assert SSRF_33_POINTER in s33
    assert "18099" not in s33
    # the A18 C3 §3.6 SELF-CONTAINED REPLAY needles are intact (A11)
    assert "### 3.6 SELF-CONTAINED REPLAY (canary)" in md
    assert "vh_ssrf_canary_5e8a1c" in md
    assert "CANARY HIT: GET /vh-ssrf-canary" in md
    assert "reflected=yes" in md
    assert "Run the block below EXACTLY AS PRINTED" in md
    # §4 remediation unchanged
    assert "## 4. Remediation" in md
    # the D3 gate does NOT fire for the ssrf finding (no beacon line)
    assert "Known limitation" not in md
    assert "Known limitation" not in html
    # the D2 gate does NOT fire either (ssrf is not a D2 key)
    assert "Same-class overlap acknowledged" not in md


def test_d1_cwe89_control_stored_impact_rendered(home, monkeypatch):
    """(i) D1 control: a seeded CWE-89 finding's §2 renders ITS stored
    impact bullet byte-identical — D1 fires ONLY on CWE-918."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    _seed(home, "a22s2", _sqli_finding("http://127.0.0.1:9982",
                                       check_id="sqli-login.php-password"))
    site = {"name": "a22s2", "url": "http://127.0.0.1:9982/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="sqli-login.php-password") == 0
    md, _html = _read(home, "a22s2", "a22s2_bounty_sqli-login.php-password")
    sec2 = _section(md, "## 2. Business Impact", "## 3. Proof of Concept")
    # the stored impact bullet renders (base = impact, rstrip('.'))
    assert ("Potential full database compromise (read/write)") in sec2
    assert ("Potential full database compromise (read/write).") not in sec2
    # D1 wording ABSENT (the gate is CWE-918 only)
    assert "SSRF to loopback addresses" not in md
    assert "Potential, not demonstrated" not in md


# ------------------------------------------------------------- (ii) D2
@pytest.mark.parametrize("name,seed,cid,headline", [
    ("a22d2a",
     lambda u: _sqli_finding(u, check_id="sqli-login.php-password"),
     "sqli-login.php-password",
     ("**CRITICAL — CVSS 9.8** (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
      "C:H/I:H/A:H)")),
    ("a22d2b",
     lambda u: _jsonsqli_finding(u),
     "jsonsqli-api-login-user",
     ("**CRITICAL — CVSS 9.1** (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
      "C:H/I:H/A:N)")),
    ("a22d2c",
     lambda u: _xss_finding(u, check_id="xss-login.php-password"),
     "xss-login.php-password",
     ("**HIGH — CVSS 8.2** (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/"
      "C:H/I:L/A:N)")),
    ("a22d2d",
     lambda u: _jsonxss_finding(u),
     "jsonxss-api-comment-body",
     ("**HIGH — CVSS 8.2** (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/"
      "C:H/I:L/A:N)")),
    ("a22d2e",
     lambda u: _xss_admin_finding(u),
     "xss-admin.php-name",
     ("**HIGH — CVSS 7.6** (CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/"
      "C:H/I:L/A:N)")),
])
def test_d2_five_check_ids_justification(home, monkeypatch, name, seed,
                                         cid, headline):
    """(ii) D2: EACH of the 5 D2 check_ids renders the ## Deduplication
    section with the 2 A21 bullets byte-identical followed by the pinned
    justification bullet (once; md + html); the §1 headline stays the
    A21 shape (iv)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    url = f"http://127.0.0.1:9970/{name}"
    _seed(home, name, seed(url))
    site = {"name": name, "url": url + "/", "permission": "full"}
    assert bounty.run_bounty(site, check_id=cid) == 0
    md, html = _read(home, name, f"{name}_bounty_{cid}")

    # the §1 headline (A17 C1, derived — never pinned)
    assert headline in md

    # the Dedup section: EXACTLY 3 bullets — the 2 A21 bullets (byte-
    # identical / prefix-pinned) + the pinned D2 bullet (last)
    bullets = _dedup_bullets_md(md)
    assert len(bullets) == 3, bullets
    assert bullets[0] == "- " + DEDUP_BULLET_1
    assert bullets[1].startswith("- " + DEDUP_BULLET_2_PREFIX)
    assert bullets[2] == "- " + D2_JUSTIFICATION[cid]
    # once per artifact (md + html)
    assert md.count("Same-class overlap acknowledged") == 1
    assert html.count("Same-class overlap acknowledged") == 1
    assert html.count("<li>" + D2_JUSTIFICATION[cid] + "</li>") == 1
    # honesty fence (A6.4b)
    txt = D2_JUSTIFICATION[cid]
    if cid.startswith("sqli-") or cid.startswith("jsonsqli-"):
        assert "the same login function" in txt
    else:
        assert "each is a distinct sink" in txt
    assert "if consolidated" in txt


def test_d2_controls_two_bullet_section(home, monkeypatch):
    """(ii) D2 control: lfi / oredirect / sqli-admin / idor findings
    render EXACTLY the A21 2-bullet Dedup section (ZERO
    `Same-class overlap acknowledged` tokens — md + html)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    seeds = [
        ("a22ctl1", _lfi_finding("http://127.0.0.1:9983"),
         "lfi-view.php-page"),
        ("a22ctl2", _oredir_finding("http://127.0.0.1:9984"),
         "oredir-redirect.php-url"),
        ("a22ctl3", _sqli_admin_finding("http://127.0.0.1:9985"),
         "sqli-admin.php-name"),
        ("a22ctl4", _idor_finding("http://127.0.0.1:9986"),
         "idor-invoices"),
    ]
    for name, finding, cid in seeds:
        _seed(home, name, finding)
        site = {"name": name, "url": f"http://127.0.0.1:{name[-2:]}/",
                "permission": "full"}
        assert bounty.run_bounty(site, check_id=cid) == 0
        md, html = _read(home, name, f"{name}_bounty_{cid}")
        bullets = _dedup_bullets_md(md)
        assert len(bullets) == 2, (name, bullets)
        assert bullets[0] == "- " + DEDUP_BULLET_1
        assert bullets[1].startswith("- " + DEDUP_BULLET_2_PREFIX)
        assert "Same-class overlap acknowledged" not in md
        assert "Same-class overlap acknowledged" not in html


# ------------------------------------------------------------- (iii) D3
def test_d3_replay_seed_disclosure_note(home, monkeypatch):
    """(iii) D3: a seeded xss finding whose evidence carries
    EXECUTION REPLAY PAYLOAD: renders the pinned D3.2 paragraph in
    ## 6. Disclosure Note EXACTLY ONCE (md + html), AFTER the A21
    disclosure paragraph; the A21 D2 4-line adjacency still holds (iv)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    _seed(home, "a22d3a", _xss_finding("http://127.0.0.1:9987"))
    site = {"name": "a22d3a", "url": "http://127.0.0.1:9987/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="xss-login.php-password") == 0
    md, html = _read(home, "a22d3a", "a22d3a_bounty_xss-login.php-password")

    sec = _disclosure_md(md)
    # the A21 disclosure paragraph is present (byte-identical tail of the
    # section — the D3.2 paragraph comes AFTER it)
    assert D3_DISCLOSURE_NOTE in sec
    assert sec.count(D3_DISCLOSURE_NOTE) == 1
    a21_idx = sec.find("Detection was performed with minimal")
    assert a21_idx != -1
    assert sec.index(D3_DISCLOSURE_NOTE) > a21_idx
    # html twin: the <p> exactly once
    hsec = _disclosure_html(html)
    assert hsec.count(f"<p>{D3_DISCLOSURE_NOTE}</p>") == 1
    assert "Known limitation" in html and html.count("Known limitation") == 1

    # (iv) the A21 D2 4-line adjacency still holds in the SAME render
    ml = md.split("\n")
    i = ml.index(ESCAPING_LINE)
    assert ml[i + 1] == TAG_LINE, "TAG REFLECTION must follow ESCAPING"
    assert ml[i + 2] == BODY_LINE, "BODY must follow TAG REFLECTION"
    assert ml[i + 3] == REPLAY_LINE, "REPLAY must follow BODY"
    assert XSS_PROBE in md
    assert "cvehunter_xss_html_7c2d4e<b>x</b>" not in html
    assert "```" not in html, "literal fence leaked into .html"


def test_d3_no_replay_seed_zero_tokens(home, monkeypatch):
    """(iii) D3 control: a seeded xss finding WITHOUT the
    EXECUTION REPLAY PAYLOAD: line renders the A21 Disclosure
    byte-identical (ZERO `Known limitation` tokens — md + html)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    _seed(home, "a22d3b",
          _xss_finding("http://127.0.0.1:9988", with_replay=False))
    site = {"name": "a22d3b", "url": "http://127.0.0.1:9988/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="xss-login.php-password") == 0
    md, html = _read(home, "a22d3b", "a22d3b_bounty_xss-login.php-password")
    assert "Known limitation" not in md
    assert "Known limitation" not in html
    # the A21 disclosure paragraph is the section's LAST line (byte-
    # identical A13 public-form wording — the A21 render is untouched)
    A21_DISCLOSURE = (
        "Detection was performed with minimal, non-destructive inputs "
        "(single-quote probe / inert marker only). No data was extracted, "
        "no destructive payloads were sent, and no accounts were accessed "
        "beyond the public form.")
    sec = _disclosure_md(md)
    assert A21_DISCLOSURE in sec
    assert sec.strip().endswith(A21_DISCLOSURE)


def test_d3_summary_limitations(home, monkeypatch):
    """(iii) D3: a day dir with rendered reports yields an
    ASSESSMENT_SUMMARY.md whose ## Limitations carries the 4 A21 bullets
    byte-identical IN ORDER followed by the pinned D3.1 bullet exactly
    once (md + html)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    _seed(home, "a22sumA", _xss_finding("http://127.0.0.1:9989"))
    site_a = {"name": "a22sumA", "url": "http://127.0.0.1:9989/",
              "permission": "full"}
    assert bounty.run_bounty(site_a, check_id="xss-login.php-password") == 0
    assert bounty.run_summary() == 0
    rd = home / "reports" / report.today()
    s = (rd / "ASSESSMENT_SUMMARY.md").read_text(encoding="utf-8")
    h = (rd / "ASSESSMENT_SUMMARY.html").read_text(encoding="utf-8")

    sec = _section(s, "## Limitations", "## Disclosure Policy")
    bullets = [ln for ln in sec.split("\n") if ln.startswith("- ")]
    expected = [f"- {b}" for b in LIMITATIONS_A21] + [
        f"- {D3_SUMMARY_BULLET}"]
    assert bullets == expected
    assert s.count(D3_SUMMARY_BULLET) == 1
    assert s.count("Known limitation (not fixed)") == 1

    hsec = _section(h, "<h2>Limitations</h2>", "<h2>Disclosure Policy</h2>")
    lis = re.findall(r"<li>(.*?)</li>", hsec)
    assert len(lis) == 5
    assert lis[:4] == LIMITATIONS_A21
    assert lis[4] == D3_SUMMARY_BULLET
    assert h.count(D3_SUMMARY_BULLET) == 1
    assert h.count("Known limitation (not fixed)") == 1
    # the A21 summary structure is otherwise intact (the A21 plural form
    # is byte-pinned — unchanged by A22)
    assert "## Findings (1 unique weaknesses)" in s
    assert "## Methodology" in s
    assert "## Disclosure Policy" in s
    assert "```" not in h
