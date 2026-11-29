"""A21 tests — bounty 9.0 calibration (contracts/s21.md), offline.

Hermetic by construction (the test_s16/test_s19 pattern): findings are
SEEDED straight into the isolated store (``db.replace_assess`` under the
``home`` fixture) and rendered through ``bounty.run_bounty`` /
``bounty.run_summary``. No live targets, no network:

(i)   D1 — a seeded ssrf finding renders §3.3 with the pinned pointer
       paragraph and NO 18099 in the §3.3 block; §3.6 keeps the FROZEN
       A18 C3 block; the 18099 historical captures in §3.2/§3.5 remain;
       a non-ssrf finding's §3.3 curl stays byte-identical (control).
(ii)  D2 — a seeded xss finding whose evidence carries the
       ``TAG REFLECTION BODY:`` line renders the pinned 4-line order
       (ESCAPING -> TAG REFLECTION -> TAG REFLECTION BODY -> EXECUTION
       REPLAY PAYLOAD) in the .md (raw ``<b>x</b>``) and the ESCAPED
       body in the .html (raw ``<b>x</b>`` ABSENT); a seeded
       escaped-branch finding renders ZERO ``TAG REFLECTION BODY``
       tokens (precision over recall).
(iii) D3 — the four identity constants are pinned byte-exact, present
       exactly once each in md + html, and ``verified by human review``
       / ``human-verified`` are ABSENT from the rendered artifacts.
(iv)  D5 — a TWO-site hermetic seed (two sites registered via
       ``sites.add_site``, both with a twin check_id ``found`` row)
       renders ONE ``bounty_{cid}.md`` with both ``#### Instance``
       blocks + both instances' evidence lines + the
       ``**Affected instances:**`` line + the stale twin files DELETED
       (ADJ-8); a ONE-site seed renders the A20 single-instance shape
       (the merge gate does not fire).
(v)   D4 — a day dir with N rendered findings yields an
       ``ASSESSMENT_SUMMARY.md`` with an N-row table, each row's
       severity/score/vector verbatim from the report's own §1 line
       (zero re-derivation), the D3 identity block, and exactly ONE
       ``action='summary'`` audit row; the html twin carries the
       ESCAPED table with ZERO literal triple-backticks.

Plus the D6 shapes: the merged sqli-login file (BOTH affected
parameters in the title + the pinned ``**Affected parameters:`` meta
line + the derived 9.8 headline) and the xss-admin SINGLE file (A13
shape, the D2 body line, the derived 8.2 headline — the hermetic seed
carries NO session cookie, so the A17 C1 cookie rule does not fire
here; the live vulntarget-auth xss-admin PoC DOES carry a cookie and
renders 7.6 PR:L — the adjudicated contract pin, A11).
"""
from __future__ import annotations

import json
import re

import pytest

from cve_hunter import bounty, db, report, sites

# ------------------------------------------------------- pinned literals
# (BYTE-EXACT — contracts/s21.md D1/D3; the tests pin them against the
# module constants so a drift in either direction fails here first.)
SSRF_33_POINTER = (
    "The detection-time canary is ephemeral and closed by now — a replay "
    "curl to it would hit a dead port. The replayable proof is the "
    "SELF-CONTAINED REPLAY in section 3.6 below, which spins up its own "
    "one-shot canary on a free port: run that block EXACTLY AS PRINTED.")
IDENTITY_PREPARED_BY = (
    "CVE Hunter — automated, detection-only security assessment "
    "(no manual exploitation)")
IDENTITY_ENGAGEMENT = (
    "authorized assessment of the declared in-scope targets; "
    "detection-only, non-destructive, bounded probes; each finding ships "
    "a self-contained replay block for operator verification")
IDENTITY_ASSESSOR = (
    "CVE Hunter — automated scanner (detection-only, non-destructive); "
    "replay blocks are self-contained and operator-run")
IDENTITY_FOOTER = (
    "by CVE Hunter — automated, detection-only assessment; replay blocks "
    "are self-contained and operator-run.")
XSS_PROBE = "cvehunter_xss_html_7c2d4e<b>x</b>"
BODY_LINE = (
    "TAG REFLECTION BODY: <html><body><div>" + XSS_PROBE +
    "</div></body></html>")
ESCAPING_LINE = (
    "ESCAPING CHECK: unescaped-verbatim (execution-capable) — "
    "demonstrated")
TAG_LINE = "TAG REFLECTION: " + XSS_PROBE
REPLAY_LINE = ("EXECUTION REPLAY PAYLOAD: "
               "http://127.0.0.1:18199/vh-xssbeacon_6d4e2a")
TS = "2026-11-30T00:00:00Z"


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


def _poc_evidence(url: str, body: str, resp_status: str = "200",
                  resp_body: str = "<div>Welcome</div>",
                  detection: str = "marker reflected unescaped in response",
                  extra: str = "") -> str:
    """A13-shape PoC evidence block (the ``_parse_poc`` seam's input)."""
    lines = [f"REQUEST: POST {url}"]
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


def _day_dir(home):
    rd = home / "reports" / report.today()
    rd.mkdir(parents=True, exist_ok=True)
    return rd


def _read(home, name: str, fname: str) -> tuple[str, str]:
    rd = home / "reports" / report.today()
    return ((rd / (fname + ".md")).read_text(encoding="utf-8"),
            (rd / (fname + ".html")).read_text(encoding="utf-8"))


def _grant_auth(home: Path, name: str) -> None:
    """Attach a flat auth profile to the site (-> 'authenticated
    context' via ``sites.profile_map``)."""
    from pathlib import Path
    p = home / "sites.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    for s in data:
        if s.get("name") == name:
            s["auth"] = {"login_url": s["url"] + "login.php",
                         "username": "member", "password": "***"}
    p.write_text(json.dumps(data, indent=2), encoding="utf-8")


# ------------------------------------------------------------ finding seeds
def _ssrf_finding(site_url: str) -> dict:
    return _finding(
        category="ssrf",
        check_id="ssrf-fetch.php-url",
        title="Server-side request forgery on parameter 'url'",
        severity="High", cvss_score=8.2,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        cwe="CWE-918",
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


def _oredir_finding(site_url: str) -> dict:
    return _finding(
        category="oredir",
        check_id="oredir-redirect.php-url",
        title="Open redirect on parameter 'url'",
        severity="Medium", cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        cwe="CWE-601",
        owasp="A05:2021 Security Misconfiguration",
        evidence=(
            "param=url; probe=http://evil.example/\n"
            f"REQUEST: GET {site_url}/redirect.php?url=http://evil.example/\n"
            "---\n"
            "RESPONSE: HTTP/1.1 302 (0 bytes)\n"
            "Location: http://evil.example/\n"
            "DETECTION: first-hop 3xx response whose Location header is "
            "the pinned external origin verbatim (CWE-601); the header "
            "was analysed only, never followed"),
    )


def _lfi_finding(site_url: str) -> dict:
    return _finding(
        category="lfi",
        check_id="lfi-view.php-page",
        title="Local file inclusion on parameter 'page'",
        severity="High", cvss_score=8.2,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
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
            "parameter was joined into a real path; the matched line "
            "only was recorded"),
    )


def _sqli_finding(site_url: str, param: str) -> dict:
    return _finding(
        category="injection",
        check_id=f"sqli-login.php-{param}",
        title=f"SQL injection detected on parameter '{param}'",
        severity="Critical", cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-89",
        description=(f"Submitting a quote token to '{param}' produced a "
                     "database error signature (matched 'sql syntax') "
                     "not present in the baseline response."),
        impact="Potential full database compromise (read/write).",
        evidence=_poc_evidence(
            f"{site_url}/login.php",
            f"{param}=1%27",
            resp_body="(1064, 'syntax error')",
            detection="database error signature matched 'sql syntax'"),
        remediation=("Use parameterised queries.\n\n"
                     "```python\n"
                     "cur.execute(\"SELECT 1 WHERE user=?\", (user,))\n"
                     "```\n"
                     "\n"
                     "Additionally: validate inputs."),
    )


def _xss_finding(site_url: str, check_id: str = "xss-login.php-password",
                 param: str = "password", with_body: bool = True) -> dict:
    extra = ESCAPING_LINE + "\n" + TAG_LINE
    if with_body:
        extra += "\n" + BODY_LINE
    extra += "\n" + REPLAY_LINE
    return _finding(
        category="injection",
        check_id=check_id,
        title=f"Reflected XSS on parameter '{param}'",
        evidence=_poc_evidence(
            f"{site_url}/login.php",
            f"{param}=cvehunter_xss_probe_9f3a2c",
            resp_body="<div>Welcome, cvehunter_xss_probe_9f3a2c</div>",
            extra=extra),
    )


# ------------------------------------------------------- (i) D1 — ssrf §3.3
def test_d1_ssrf_33_pointer_and_36_intact(home, monkeypatch):
    """(i) D1: a seeded ssrf finding renders §3.3 with the pinned pointer
    paragraph and NO 18099 in the §3.3 block; §3.6 keeps the FROZEN A18
    C3 block; the 18099 historical captures in §3.2/§3.5 REMAIN."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    # the constant is the byte-exact pinned paragraph
    assert bounty._SSRF_33_POINTER == SSRF_33_POINTER
    _seed(home, "a21s1", _ssrf_finding("http://127.0.0.1:9991"))
    site = {"name": "a21s1", "url": "http://127.0.0.1:9991/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="ssrf-fetch.php-url") == 0
    md, html = _read(home, "a21s1", "a21s1_bounty_ssrf-fetch.php-url")
    # §3.3 = the pointer paragraph ONLY (heading stays; no curl, no 18099)
    s33 = md.split("### 3.3 Replayable curl", 1)[1].split("### 3.4", 1)[0]
    assert SSRF_33_POINTER in s33
    assert "18099" not in s33
    # no dead-port curl COMMAND (the pinned paragraph mentions the word
    # 'curl' itself — the A-item is the absence of the command/fence)
    assert "curl -sS" not in s33
    assert "```" not in s33
    # the FROZEN A18 C3 SELF-CONTAINED REPLAY block is intact
    assert "### 3.6 SELF-CONTAINED REPLAY (canary)" in md
    assert "vh_ssrf_canary_5e8a1c" in md
    assert "CANARY HIT: GET /vh-ssrf-canary" in md
    assert "reflected=yes" in md
    assert "Run the block below EXACTLY AS PRINTED" in md
    # the 18099 historical captures in §3.2/§3.5 REMAIN
    s32 = md.split("### 3.2 Exact request", 1)[1].split("### 3.3", 1)[0]
    assert "18099" in s32
    s35 = md.split("### 3.5 Class evidence", 1)[1]
    assert "18099" in s35
    # html: the pointer is present (escaped) in §3.3's region
    assert SSRF_33_POINTER in html


def test_d1_non_ssrf_curl_unchanged(home, monkeypatch):
    """(i) D1 control: a non-ssrf finding's §3.3 curl stays byte-identical
    (the pointer fires for the ssrf category ONLY)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    _seed(home, "a21s2", _oredir_finding("http://127.0.0.1:9992"))
    site = {"name": "a21s2", "url": "http://127.0.0.1:9992/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="oredir-redirect.php-url") == 0
    md, _html = _read(home, "a21s2", "a21s2_bounty_oredir-redirect.php-url")
    s33 = md.split("### 3.3 Replayable curl", 1)[1].split("### 3.4", 1)[0]
    assert "```bash" in s33
    assert ("curl -sS -i 'http://127.0.0.1:9992/redirect.php"
            "?url=http://evil.example/'") in s33
    assert SSRF_33_POINTER not in md


# ------------------------------------------------------- (ii) D2 — xss §3.4
def test_d2_xss_body_line_render_md_and_html(home, monkeypatch):
    """(ii) D2: a seeded xss finding whose evidence carries the
    TAG REFLECTION BODY line renders the pinned 4-line order (ESCAPING
    -> TAG REFLECTION -> TAG REFLECTION BODY -> EXECUTION REPLAY
    PAYLOAD) in the .md (raw <b>x</b>) and the ESCAPED body in the
    .html (raw <b>x</b> ABSENT)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    _seed(home, "a21x1", _xss_finding("http://127.0.0.1:9993"))
    site = {"name": "a21x1", "url": "http://127.0.0.1:9993/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="xss-login.php-password") == 0
    md, html = _read(home, "a21x1", "a21x1_bounty_xss-login.php-password")
    # exactly ONE body line at column 0 (the A6.2 grep -c pin)
    assert len(re.findall(r"^TAG REFLECTION BODY: ", md, re.M)) == 1
    # the pinned 4-line adjacency
    ml = md.split("\n")
    i = ml.index(ESCAPING_LINE)
    assert ml[i + 1] == TAG_LINE, "TAG REFLECTION must follow ESCAPING"
    assert ml[i + 2] == BODY_LINE, "BODY must follow TAG REFLECTION"
    assert ml[i + 3] == REPLAY_LINE, "REPLAY must follow BODY"
    # raw probe in the md
    assert XSS_PROBE in md
    # html twin: the body line is ESCAPED (the raw marker ABSENT)
    assert "cvehunter_xss_html_7c2d4e&lt;b&gt;x&lt;/b&gt;" in html
    assert "cvehunter_xss_html_7c2d4e<b>x</b>" not in html
    assert "```" not in html, "literal fence leaked into .html"


def test_d2_escaped_branch_zero_body_tokens(home, monkeypatch):
    """(ii) D2 control: a seeded escaped-branch finding (no body line in
    the stored evidence) renders ZERO TAG REFLECTION BODY tokens —
    precision over recall."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    f = _xss_finding("http://127.0.0.1:9994", with_body=False)
    # the escaped branch: the ESCAPING CHECK line is the escaped verdict,
    # NO TAG REFLECTION / BODY / REPLAY lines at all
    f["evidence"] = _poc_evidence(
        "http://127.0.0.1:9994/login.php",
        "password=cvehunter_xss_probe_9f3a2c",
        resp_body="<div>Welcome, cvehunter_xss_probe_9f3a2c</div>",
        extra="ESCAPING CHECK: escaped (marker served HTML-escaped)")
    _seed(home, "a21x2", f)
    site = {"name": "a21x2", "url": "http://127.0.0.1:9994/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="xss-login.php-password") == 0
    md, html = _read(home, "a21x2", "a21x2_bounty_xss-login.php-password")
    assert "TAG REFLECTION BODY" not in md
    assert "TAG REFLECTION BODY" not in html
    # the A20 three-line shape never appears — the escaped branch gains
    # nothing (the TAG REFLECTION / REPLAY lines stay absent too)
    assert "TAG REFLECTION: " not in md
    assert "EXECUTION REPLAY PAYLOAD" not in md


# ------------------------------------------------------- (iii) D3 identity
def test_d3_identity_constants_pinned_and_rendered(home, monkeypatch):
    """(iii) D3: the four identity constants are pinned byte-exact,
    present exactly once each in md + html, and the ungrounded
    'verified by human review' / 'human-verified' claims are ABSENT."""
    assert bounty.IDENTITY_PREPARED_BY == IDENTITY_PREPARED_BY
    assert bounty.IDENTITY_ENGAGEMENT == IDENTITY_ENGAGEMENT
    assert bounty.IDENTITY_ASSESSOR == IDENTITY_ASSESSOR
    assert bounty.IDENTITY_FOOTER == IDENTITY_FOOTER
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    _seed(home, "a21d3", _sqli_finding("http://127.0.0.1:9995", "password"))
    site = {"name": "a21d3", "url": "http://127.0.0.1:9995/",
            "permission": "full"}
    assert bounty.run_bounty(site, check_id="sqli-login.php-password") == 0
    md, html = _read(home, "a21d3", "a21d3_bounty_sqli-login.php-password")
    # md: each constant exactly once (the label-count A7 pins)
    assert md.count(IDENTITY_PREPARED_BY) == 1
    assert md.count(IDENTITY_ENGAGEMENT) == 1
    assert md.count(IDENTITY_ASSESSOR) == 1
    assert md.count(IDENTITY_FOOTER) == 1
    assert "- **Prepared by:** " + IDENTITY_PREPARED_BY in md
    assert "- **Engagement:** " + IDENTITY_ENGAGEMENT in md
    assert "- **Assessor:** " + IDENTITY_ASSESSOR in md
    assert md.count("- **Target:**") == 1
    assert md.count("- **Date:**") == 1
    assert md.count("- **Assessor:**") == 1
    # html: each constant exactly once
    assert html.count(IDENTITY_PREPARED_BY) == 1
    assert html.count(IDENTITY_ENGAGEMENT) == 1
    assert html.count(IDENTITY_ASSESSOR) == 1
    assert html.count(IDENTITY_FOOTER) == 1
    # the ungrounded human-review claims are DROPPED (ADJ-7)
    for art in (md, html):
        assert "verified by human review" not in art
        assert "human-verified" not in art


# ------------------------------------------------------- (iv) D5 merge
def test_d5_two_site_merge_and_stale_deletion(home, monkeypatch):
    """(iv) D5: a TWO-site hermetic seed (both sites registered via
    sites.add_site, both with the twin check_id found row) renders ONE
    bounty_{cid}.md with both #### Instance blocks + both instances'
    evidence lines + the **Affected instances:** line, and DELETES the
    stale per-site twin files (ADJ-8)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    sites.add_site("http://127.0.0.1:9901/", "a21twinA", "full", "public")
    sites.add_site("http://127.0.0.1:9902/", "a21twinB", "full", "member")
    _grant_auth(home, "a21twinB")
    _seed(home, "a21twinA", _lfi_finding("http://127.0.0.1:9901"))
    _seed(home, "a21twinB", _lfi_finding("http://127.0.0.1:9902"))
    site_a = sites.find_site(sites.load_sites(), "a21twinA")
    # the stale per-site twin files pre-exist in the day dir (A20 state,
    # slugified name — exactly what the A20 generator wrote)
    rd = _day_dir(home)
    (rd / "a21twina_bounty_lfi-view.php-page.md").write_text(
        "stale", encoding="utf-8")
    (rd / "a21twina_bounty_lfi-view.php-page.html").write_text(
        "stale", encoding="utf-8")
    assert bounty.run_bounty(site_a, check_id="lfi-view.php-page") == 0
    rd = home / "reports" / report.today()
    # the merged pair exists (site-neutral naming, ADJ-1)
    assert (rd / "bounty_lfi-view.php-page.md").exists()
    assert (rd / "bounty_lfi-view.php-page.html").exists()
    # the stale twin files are GONE (ADJ-8)
    assert not (rd / "a21twina_bounty_lfi-view.php-page.md").exists()
    assert not (rd / "a21twina_bounty_lfi-view.php-page.html").exists()
    md = (rd / "bounty_lfi-view.php-page.md").read_text(encoding="utf-8")
    # the pinned skeleton: title, meta, affected instances (DERIVED
    # context labels — A is public, B carries an auth profile)
    assert ("# [HIGH] Local file inclusion on parameter 'page' — "
            "affected on http://127.0.0.1:9901/ and "
            "http://127.0.0.1:9902/") in md
    assert ("- **Affected instances:** http://127.0.0.1:9901/ "
            "(unauthenticated context) · http://127.0.0.1:9902/ "
            "(authenticated context)") in md
    # per-instance subheaders + BOTH instances' evidence (ADJ-12: the
    # s16 pin generalized per-instance — exactly 2 lines matching
    # `root:[^:\n]*:0:0:`, one per instance's captured marker)
    assert ("#### Instance 1 — http://127.0.0.1:9901/ "
            "(unauthenticated context)") in md
    assert ("#### Instance 2 — http://127.0.0.1:9902/ "
            "(authenticated context)") in md
    assert len(re.findall(r"root:[^:\n]*:0:0:", md)) == 2
    assert "daemon:" not in md and "nobody:" not in md
    # the shared sections render once (first instance, ADJ-3)
    assert md.count("## 4. Remediation") == 1
    assert md.count("## 5. References") == 1
    assert md.count("## Deduplication") == 1
    assert md.count("## 6. Disclosure Note") == 1
    assert md.count("**CRITICAL — CVSS") == 0
    assert "**HIGH — CVSS 8.2**" in md
    # html twin: escaped, both instance subheaders, no literal fences
    html = (rd / "bounty_lfi-view.php-page.html").read_text(encoding="utf-8")
    assert "Instance 1" in html and "Instance 2" in html
    assert "```" not in html
    # exactly ONE audit row for the merge
    conn = db.connect()
    try:
        n = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='bounty' "
            "AND result='written_merged'").fetchone()[0]
    finally:
        conn.close()
    assert n == 1


def test_d5_one_site_single_render_gate_not_fired(home, monkeypatch):
    """(iv) D5 control: a ONE-site seed renders the A20 single-instance
    shape (the merge gate does not fire — the merged file is NOT
    written)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    sites.add_site("http://127.0.0.1:9903/", "a21solo", "full", "solo")
    sites.add_site("http://127.0.0.1:9904/", "a21empty", "full", "no rows")
    _seed(home, "a21solo", _lfi_finding("http://127.0.0.1:9903"))
    site = sites.find_site(sites.load_sites(), "a21solo")
    assert bounty.run_bounty(site, check_id="lfi-view.php-page") == 0
    rd = home / "reports" / report.today()
    assert (rd / "a21solo_bounty_lfi-view.php-page.md").exists()
    assert not (rd / "bounty_lfi-view.php-page.md").exists()
    md = (rd / "a21solo_bounty_lfi-view.php-page.md").read_text(
        encoding="utf-8")
    assert ("# [HIGH] Local file inclusion on parameter 'page' — "
            "http://127.0.0.1:9903/") in md
    assert "#### Instance" not in md
    assert "**Affected instances:**" not in md
    # the A16 single-instance §3.5 block renders verbatim (the A20 shape)
    assert "### 3.5 Class evidence (captured verbatim)" in md
    assert "root:x:0:0:root:/root:/bin/bash" in md


# ------------------------------------------------------- D6 shapes
def test_d6_sqli_login_merged_title_and_params(home, monkeypatch):
    """D6.1: the merged sqli-login file carries BOTH affected parameters
    in the header (the title + the pinned **Affected parameters:** meta
    line), the derived 9.8 headline, and BOTH instances' §3 blocks."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    sites.add_site("http://127.0.0.1:9905/", "a21lgA", "full", "login A")
    sites.add_site("http://127.0.0.1:9906/", "a21lgB", "full", "login B")
    # the store's REAL spelling: sqli-login.php-user-name (hyphen) on both
    # sites — the canonical render must still be user_name (form-field
    # name, D6.1) in form order
    _seed(home, "a21lgA", [_sqli_finding("http://127.0.0.1:9905", "password"),
                           _sqli_finding("http://127.0.0.1:9905",
                                         "user-name")])
    _seed(home, "a21lgB", [_sqli_finding("http://127.0.0.1:9906", "password"),
                           _sqli_finding("http://127.0.0.1:9906",
                                         "user-name")])
    site_a = sites.find_site(sites.load_sites(), "a21lgA")
    # the stale per-site twin files pre-exist in the day dir (A20 state,
    # slugified name) and must be DELETED by the merge (ADJ-8)
    rd = _day_dir(home)
    (rd / "a21lga_bounty_sqli-login.php-password.md").write_text(
        "stale", encoding="utf-8")
    (rd / "a21lga_bounty_sqli-login.php-password.html").write_text(
        "stale", encoding="utf-8")
    assert bounty.run_bounty(site_a,
                             check_id="sqli-login.php-password") == 0
    rd = home / "reports" / report.today()
    assert (rd / "bounty_sqli-login.php-password.md").exists()
    md = (rd / "bounty_sqli-login.php-password.md").read_text(encoding="utf-8")
    # the D4-pinned title (BOTH parameters) as the first line
    assert md.startswith(
        "# [CRITICAL] SQL injection in the login form "
        "(parameters 'user_name' and 'password') — affected on "
        "http://127.0.0.1:9905/ and http://127.0.0.1:9906/")
    # the pinned meta line (the A3.3 needle)
    assert "- **Affected parameters:** user_name, password" in md
    # the derived 9.8 headline (A17 C1: stored vector, never pinned here)
    assert ("**CRITICAL — CVSS 9.8** (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
            "C:H/I:H/A:H)") in md
    # BOTH instances' §3 blocks (the D5 honesty invariant)
    assert "#### Instance 1 — http://127.0.0.1:9905/ (unauthenticated context)" in md
    assert "#### Instance 2 — http://127.0.0.1:9906/ (unauthenticated context)" in md
    assert md.count("curl -sS -i") == 2
    # the user_name parameter is NOT rendered as its own report
    assert not (rd / "bounty_sqli-login.php-user_name.md").exists()
    # the stale twin files are GONE (ADJ-8)
    assert not (rd / "a21lga_bounty_sqli-login.php-password.md").exists()
    assert not (rd / "a21lga_bounty_sqli-login.php-password.html").exists()


def test_d6_xss_admin_single_render(home, monkeypatch):
    """D6.2: xss-admin renders as ONE single file (the A13 shape — the
    merge never fires for a single-site finding), with the D3 identity,
    the D2 body line (generic over unescaped-verbatim xss) and the
    derived 8.2 headline."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    sites.add_site("http://127.0.0.1:9907/", "a21adm", "full", "member area")
    _grant_auth(home, "a21adm")
    _seed(home, "a21adm",
          _xss_finding("http://127.0.0.1:9907",
                       check_id="xss-admin.php-name", param="name"))
    site = sites.find_site(sites.load_sites(), "a21adm")
    assert bounty.run_bounty(site, check_id="xss-admin.php-name") == 0
    rd = home / "reports" / report.today()
    assert (rd / "a21adm_bounty_xss-admin.php-name.md").exists()
    assert not (rd / "bounty_xss-admin.php-name.md").exists()
    md, html = _read(home, "a21adm", "a21adm_bounty_xss-admin.php-name")
    assert ("# [HIGH] Reflected XSS on parameter 'name' — "
            "http://127.0.0.1:9907/") in md
    assert ("**HIGH — CVSS 8.2** (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/"
            "C:H/I:L/A:N)") in md
    # the D2 body line renders (A6.2 D6 xss-admin)
    assert len(re.findall(r"^TAG REFLECTION BODY: ", md, re.M)) == 1
    assert "cvehunter_xss_html_7c2d4e<b>x</b>" not in html
    assert "```" not in html


# ------------------------------------------------------- (v) D4 summary
def test_d4_summary_view_over_package(home, monkeypatch):
    """(v) D4: a day dir with N rendered findings yields an
    ASSESSMENT_SUMMARY.md with an N-row table — each row's
    severity/score/vector verbatim from the report's own §1 line (zero
    re-derivation), the D3 identity block, the score-descending
    check_id-ascending order — and exactly ONE action='summary'
    audit row; the html twin carries the ESCAPED table with ZERO
    literal triple-backticks."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    sites.add_site("http://127.0.0.1:9911/", "a21sumA", "full", "")
    sites.add_site("http://127.0.0.1:9912/", "a21sumB", "full", "")
    _seed(home, "a21sumA", [_sqli_finding("http://127.0.0.1:9911",
                                          "password"),
                            _xss_finding("http://127.0.0.1:9911")])
    _seed(home, "a21sumB", _oredir_finding("http://127.0.0.1:9912"))
    site_a = sites.find_site(sites.load_sites(), "a21sumA")
    site_b = sites.find_site(sites.load_sites(), "a21sumB")
    assert bounty.run_bounty(site_a, check_id="sqli-login.php-password") == 0
    assert bounty.run_bounty(site_a, check_id="xss-login.php-password") == 0
    assert bounty.run_bounty(site_b, check_id="oredir-redirect.php-url") == 0
    # exactly ONE summary audit row
    assert bounty.run_summary() == 0
    rd = home / "reports" / report.today()
    assert (rd / "ASSESSMENT_SUMMARY.md").exists()
    assert (rd / "ASSESSMENT_SUMMARY.html").exists()
    s = (rd / "ASSESSMENT_SUMMARY.md").read_text(encoding="utf-8")
    # the pinned structure (A6.4)
    assert f"# Security Assessment Summary — {report.today()}" in s
    assert "## Findings (3 unique weaknesses)" in s
    assert ("| # | Finding | Severity | CVSS (vector) | "
            "Affected instances | Report |") in s
    assert "## Methodology" in s
    assert "## Limitations" in s
    assert "## Disclosure Policy" in s
    # the D3 identity block (the F-2 Assessor line)
    assert "- **Prepared by:** " + IDENTITY_PREPARED_BY in s
    assert "- **Engagement:** " + IDENTITY_ENGAGEMENT in s
    assert "- **Assessor:** " + IDENTITY_ASSESSOR in s
    # row order 9.8 -> 8.2 -> 6.1, cells VERBATIM from each report's §1
    # (report filenames as DELIVERED — slugified site names)
    assert (
        "| 1 | SQL injection detected on parameter 'password' | "
        "CRITICAL | 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) | "
        "http://127.0.0.1:9911/ (unauthenticated context) | "
        "a21suma_bounty_sqli-login.php-password.md |") in s
    assert (
        "| 2 | Reflected XSS on parameter 'password' | HIGH | 8.2 "
        "(CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N) | "
        "http://127.0.0.1:9911/ (unauthenticated context) | "
        "a21suma_bounty_xss-login.php-password.md |") in s
    assert (
        "| 3 | Open redirect on parameter 'url' | MEDIUM | 6.1 "
        "(CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N) | "
        "http://127.0.0.1:9912/ (unauthenticated context) | "
        "a21sumb_bounty_oredir-redirect.php-url.md |") in s
    # the scope line (distinct delivered instances, context-labelled)
    assert ("- **Scope:** http://127.0.0.1:9911/ (unauthenticated context) "
            "· http://127.0.0.1:9912/ (unauthenticated context)") in s
    # the html twin: escaped table, ZERO literal triple-backticks,
    # and the A6.3-pinned <li><b>Assessor:</b> line
    h = (rd / "ASSESSMENT_SUMMARY.html").read_text(encoding="utf-8")
    assert "```" not in h
    assert "<li><b>Assessor:</b> " + IDENTITY_ASSESSOR + "</li>" in h
    assert "<li><b>Prepared by:</b> " + IDENTITY_PREPARED_BY + "</li>" in h
    assert h.count(IDENTITY_ASSESSOR) == 1
    assert h.count(IDENTITY_PREPARED_BY) == 1
    assert h.count(IDENTITY_ENGAGEMENT) == 1
    assert h.count(IDENTITY_FOOTER) == 1
    assert "verified by human review" not in h
    assert "human-verified" not in h
    assert "<td>9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)</td>" in h
    assert "- **Assessor:**" not in h
    # exactly ONE audit row for the summary
    conn = db.connect()
    try:
        n = conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='summary' "
            "AND result='written'").fetchone()[0]
    finally:
        conn.close()
    assert n == 1
    # the finding reports' bytes are UNALTERED by the summary (A5-safe):
    # re-read one and check its timestamp footer is intact
    one = (rd / "a21suma_bounty_sqli-login.php-password.md").read_text(
        encoding="utf-8")
    assert IDENTITY_FOOTER in one
