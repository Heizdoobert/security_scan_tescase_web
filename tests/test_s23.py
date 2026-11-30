"""A23 tests — Data-Extract SQLi (contracts/s23.md), offline.

Hermetic by construction (the test_s22 pattern): the D1 probe logic is
exercised against a monkeypatched ``injection._probe_once`` (the test_s13
seam); the D3 render is exercised on findings SEEDED straight into the
isolated store (``db.replace_assess`` under the ``home`` fixture) and
rendered through ``bounty.run_bounty`` / ``bounty.run_summary``. No live
targets, no network:

(i)    D1 escalated — the real ``_detect_sql_i`` with the fake whose
       canary is CONFIRMED (200 body carrying the computed values
       987654322/987654323) and whose extract is a clean 200 with the
       users rows: ``n == 4``, the pinned D1 title/description/impact
       BYTE-EXACT, the ``ESCALATION_MARKER`` + both PoC notes in the
       evidence, the users rows captured, the detection-only phrase
       ABSENT from the description.
(ii)   D1 unconfirmed (the precision control) — the same fake with the
       canary → innocuous 200 (NO canary values): ``n == 3``, the call
       log carries the canary but NOT the extract, and the finding is
       the A13-era detection-only shape BYTE-IDENTICAL (ZERO escalation
       tokens).
(iii)  D3 render — a SEEDED escalated finding (evidence carrying the
       gate string + the users rows) renders §2 with the pinned D3.1
       bullet EXACTLY ONCE (md + html) AFTER the 2 A22 class bullets,
       the §6 disclosure = the pinned D3.2 text EXACTLY ONCE with the
       A13 ``No data was extracted, no destructive payloads`` phrase
       ABSENT, the Scope & Assets / Dedup bullets = the pinned D3.3
       texts (md + html); a SEEDED detection-only finding (NO marker)
       renders the A13 disclosure BYTE-IDENTICAL with ZERO A23 tokens
       (the control).
(iv)   summary order — a day dir with the escalated report + a seeded
       9.8 ``sqli-login.php-password`` twin renders an
       ``ASSESSMENT_SUMMARY.md`` whose table has the control row FIRST
       and the escalated row SECOND (the 9.8 tie, check_id-asc — F9).
(v)    A22 invariants inside the same renders — the seeded findings'
       §1 headlines byte-identical to their A22 shapes (9.8 / 8.2), the
       A22 D2 Dedup bullet + the A22 D3 paragraph render intact for the
       matching seeds (A23 changes NOTHING for non-gated findings).
"""
from __future__ import annotations

import urllib.parse

import pytest  # noqa: F401  (fixture discovery parity with the s13–s22 files)

from cve_hunter import bounty, db, injection, report

TS = "2026-11-30T00:00:00Z"

# ------------------------------------------------------- pinned literals
# (BYTE-EXACT — contracts/s23.md D1/D3; the tests pin them against the
# module constants so a drift in either direction fails here first.)
D1_TITLE = ("SQL injection on parameter 'q' — demonstrated data "
            "extraction (users table)")
D1_DESCRIPTION = (
    "Submitting a quote token to 'q' produced a database error signature "
    "(matched 'sql syntax') not present in the baseline response; the "
    "injection was then ESCALATED — a UNION SELECT payload returned live "
    "rows and the users table (3 credential pairs) was extracted from "
    "the response. Extraction was confirmed by a numeric canary "
    "(987654322/987654323 served; DB-computed, not an input echo).")
D1_IMPACT = (
    "Demonstrated data extraction: the users table (3 credential pairs) "
    "was extracted live; full database compromise (read/write) and, in "
    "many stacks, remote code execution remain available.")
ESCALATION_MARKER = (
    "SQLi ESCALATION: UNION SELECT extraction CONFIRMED — canary values "
    "987654322/987654323 served (DB-computed, not an input echo); the "
    "users table was then extracted (rows captured verbatim below)")
UNION_CANARY = "1' UNION SELECT 987654321+1, 987654321+2 --"
UNION_EXTRACT = "1' UNION SELECT user_name, password FROM users --"
CANARY_NOTE = "UNION SELECT canary served — extraction demonstrated"
EXTRACT_NOTE = "users table extracted — data extraction demonstrated"
D3_GATE = "SQLi ESCALATION: UNION SELECT extraction CONFIRMED"
D3_BULLET = (
    "Demonstrated data extraction: a UNION SELECT payload returned live "
    "rows — the users table (3 credential pairs: admin, alice, bob) was "
    "extracted and is captured verbatim in section 3.5. Extraction was "
    "confirmed by a numeric canary (987654321+1 / 987654321+2 → "
    "987654322 / 987654323 served — DB-computed, not an input echo); the "
    "CRITICAL rating rests on demonstrated extraction, not on the "
    "syntax-error detection alone.")
D3_DISCLOSURE = (
    "Detection was performed first with a single-quote probe (minimal, "
    "non-destructive input). After the SQLi was confirmed, a bounded "
    "UNION SELECT escalation ran: a numeric canary, then one SELECT of "
    "the users table. Data was extracted: the users table rows (3 "
    "credential pairs) are captured verbatim in section 3.5. The "
    "escalation sent only read-only SELECT statements — no stacked "
    "queries, no writes, no destructive payloads, and no accounts were "
    "accessed beyond the public form.")
D3_SCOPE = (
    "only the public form on /search.php — the 'q' field and the "
    "endpoint it submits to. No other pages, endpoints or accounts were "
    "in scope.")
D3_DEDUP = ("a distinct injection vulnerability in a functional "
            "endpoint (/search.php).")
# the A13 public-form disclosure (byte-pinned in test_s22.py:716-717 —
# the control seed's §6 must render this EXACTLY, with ZERO A23 tokens)
A13_DISCLOSURE = (
    "Detection was performed with minimal, non-destructive inputs "
    "(single-quote probe / inert marker only). No data was extracted, "
    "no destructive payloads were sent, and no accounts were accessed "
    "beyond the public form.")
A13_DETECT_ONLY = "Detection only — no data was extracted."
# the A22 class bullets for a public CWE-89 finding (byte-pinned by the
# A13–A22 pins — the 3-bullet §2 of every non-gated sqli render)
CLASS_BULLETS = [
    "Requires no authentication and no special tooling — a plain form "
    "submission from any browser.",
    "Typical chain: data dump (credentials, PII) -> account takeover -> "
    "lateral movement; in many stacks, remote code execution.",
]
# the A22 D3 beacon known-limitation paragraph (test_s22's pinned text —
# the (v) A22 invariant on the matching xss seed)
XSS_PROBE = "cvehunter_xss_probe_9f3a2c"
REPLAY_LINE = (
    "EXECUTION REPLAY PAYLOAD: http://127.0.0.1:18199/vh-xssbeacon_6d4e2a")

# the A23 zero-A23-token set (A6.4(b) — the detection-only control)
A23_TOKENS = ("SQLi ESCALATION", "Demonstrated data extraction",
              "987654322")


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
        "description": "d",
        "impact": "i",
        "evidence": "",
        "remediation": "r",
        "references": "https://owasp.org/www-community/attacks/xss/",
        "status": "found",
    }
    base.update(kw)
    return base


def _poc_block(url: str, status: int, resp_body: str,
               detection: str) -> str:
    """A13-shape PoC evidence block (the ``_parse_poc`` seam's input)."""
    return "\n".join([
        f"REQUEST: GET {url}",
        "---",
        f"RESPONSE: HTTP/1.1 {status} ({len(resp_body)} bytes)",
        "RESPONSE_BODY (first 1200 bytes):",
        resp_body,
        "---",
        f"DETECTION: {detection}",
    ])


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


def _render(home, monkeypatch, name: str, base_url: str,
            finding: dict, cid: str) -> tuple[str, str]:
    _seed(home, name, finding)
    site = {"name": name, "url": base_url + "/", "permission": "full"}
    assert bounty.run_bounty(site, check_id=cid) == 0
    return _read(home, name, f"{name}_bounty_{cid}")


# ------------------------------------------------------- finding seeds
def _escalated_seed(base_url: str) -> dict:
    """The A23 escalated finding seed — the D1 evidence shape (the A13
    detection block + the pinned ESCALATION_MARKER + the canary/extract
    PoC blocks, the users-table rows verbatim) + the D1 pinned fields."""
    q = urllib.parse.quote("1'", safe="")
    canary = urllib.parse.quote(UNION_CANARY, safe="")
    extract = urllib.parse.quote(UNION_EXTRACT, safe="")
    det = ("param=q; baseline=200; probe '1' -> 500; signature=sql "
           "syntax\n"
           + _poc_block(
               f"{base_url}/search.php?q={q}", 500,
               "<html><body><h3>Search error</h3><pre>You have an error "
               "in your SQL syntax; check the manual that corresponds to "
               "your MySQL server version.\\nQuery: SELECT name, "
               "description FROM products WHERE name LIKE '%1'''\\n"
               "(unrecognized token)</pre></body></html>",
               "sql syntax"))
    can = _poc_block(
        f"{base_url}/search.php?q={canary}", 200,
        "<html><body><h1>Search results</h1><table><tr><td>987654322"
        "</td><td>987654323</td></tr></table></body></html>",
        CANARY_NOTE)
    ext = _poc_block(
        f"{base_url}/search.php?q={extract}", 200,
        "<html><body><h1>Search results</h1><table>"
        "<tr><td>admin</td><td>admin123</td></tr>"
        "<tr><td>alice</td><td>alice123</td></tr>"
        "<tr><td>bob</td><td>bob123</td></tr></table></body></html>",
        EXTRACT_NOTE)
    return _finding(
        category="injection",
        check_id="sqli-search.php-q",
        title=D1_TITLE,
        severity="Critical", cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-89",
        description=D1_DESCRIPTION,
        impact=D1_IMPACT,
        evidence=det + "\n" + ESCALATION_MARKER + "\n" + can + "\n" + ext,
        remediation="Stop concatenating user input into SQL. Use "
                    "parameterised queries / prepared statements (cur."
                    "execute) so the value is bound by the driver.",
        references="https://owasp.org/www-community/attacks/SQL_Injection",
    )


def _donly_seed(base_url: str) -> dict:
    """The A13-era detection-only sqli seed (NO escalation marker — the
    A23 gate is FALSE for it; the control)."""
    q = urllib.parse.quote("1'", safe="")
    return _finding(
        category="injection",
        check_id="sqli-search.php-q",
        title="SQL injection detected on parameter 'q'",
        severity="Critical", cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-89",
        description=("Submitting a quote token to 'q' produced a database "
                     "error signature (matched 'sql syntax') not present "
                     "in the baseline response. " + A13_DETECT_ONLY),
        impact="Potential full database compromise (read/write) and, in "
               "many stacks, remote code execution.",
        evidence=("param=q; baseline=200; probe '1' -> 500; signature="
                  "sql syntax\n"
                  + _poc_block(
                      f"{base_url}/search.php?q={q}", 500,
                      "<h3>Member error</h3><pre>SQL syntax error</pre>",
                      "sql syntax")),
        remediation="Use parameterised queries (cur.execute).",
        references="https://owasp.org/www-community/attacks/SQL_Injection",
    )


def _sqli98_seed(base_url: str) -> dict:
    """The A22-shaped 9.8 sqli-login twin (the (iv) summary-order
    control — the A22 D2 Dedup justification applies to its check_id)."""
    q = urllib.parse.quote("1'", safe="")
    return _finding(
        category="injection",
        check_id="sqli-login.php-password",
        title="SQL injection detected on parameter 'password'",
        severity="Critical", cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe="CWE-89",
        impact="Potential full database compromise (read/write).",
        evidence=("param=password; baseline=200; probe '1' -> 500; "
                  "signature=sql syntax\n"
                  + _poc_block(
                      f"{base_url}/login.php?q={q}", 500,
                      "(1064, 'syntax error')",
                      "database error signature matched 'sql syntax'")),
        remediation="Use parameterised queries.",
    )


def _xss82_seed(base_url: str) -> dict:
    """The A22-shaped 8.2 xss seed carrying the A19 replay line (the
    (v) A22 D3-paragraph control)."""
    return _finding(
        category="injection",
        check_id="xss-login.php-password",
        title="Reflected XSS on parameter 'password'",
        severity="High", cvss_score=8.2,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        cwe="CWE-79",
        impact="Arbitrary script execution in a victim's browser.",
        evidence=("param=password; status=200; marker reflected verbatim "
                  "(unescaped)\n"
                  + _poc_block(
                      f"{base_url}/login.php"
                      f"?q={urllib.parse.quote(XSS_PROBE, safe='')}", 200,
                      f"<div>Welcome, {XSS_PROBE}</div>",
                      "marker reflected unescaped in response")
                  + "\n" + REPLAY_LINE),
        remediation="Escape output for the HTML context.",
    )


# ------------------------------------------------------- constants guard
def test_constants_pinned_byte_exact():
    """The A23 module constants match the contract literals
    byte-for-byte — a drift in either direction fails here first (the
    A6.1/A8 needles)."""
    # D1 — injection.py
    assert injection.UNION_CANARY == UNION_CANARY
    assert injection.UNION_CANARY_A == "987654322"
    assert injection.UNION_CANARY_B == "987654323"
    assert injection.UNION_EXTRACT == UNION_EXTRACT
    assert injection.ESCALATION_MARKER == ESCALATION_MARKER
    assert injection.MAX_PROBES == 24
    # echo-safety (F7): the computed values are NOT substrings of the
    # payload literals — an echo-only target can never confirm.
    for lit in (injection.UNION_CANARY, injection.UNION_EXTRACT):
        assert "987654322" not in lit
        assert "987654323" not in lit
    # D3 — bounty.py
    assert bounty._SQLI_ESCALATION_GATE == D3_GATE
    assert bounty._SQLI_ESCALATION_BULLET == D3_BULLET
    assert bounty._SQLI_ESCALATION_DISCLOSURE == D3_DISCLOSURE
    # the gate is the ESCALATION_MARKER's prefix through 'CONFIRMED'
    assert ESCALATION_MARKER.startswith(D3_GATE)


# ------------------------------------------------------------ (i) D1 esc
def test_d1_escalated_confirmed(monkeypatch):
    """(i) D1: the real ``_detect_sql_i`` with a CONFIRMED canary (200
    body carrying the computed values) + a clean extract (200 with the
    users rows): ``n == 4``, the pinned D1 title/description/impact
    BYTE-EXACT, the marker + both PoC notes in the evidence, the users
    rows captured, the detection-only phrase ABSENT from the
    description."""
    log: list[str] = []

    def fake_probe(cand, value, sess=None):
        log.append(value)
        meta = {"method": "GET",
                "url": f"http://127.0.0.1:9991/search.php?q={value}",
                "body": "", "headers": {"User-Agent": "test"}}
        if value == "1":
            r = {"kind": "http", "status": 200, "headers": [],
                 "body": b"<h1>Search results</h1><p>no rows</p>"}
        elif value == "1'":
            r = {"kind": "http", "status": 500, "headers": [],
                 "body": (b"<b>Warning</b>: You have an error in your "
                          b"SQL syntax; the query was rejected")}
        elif value == UNION_CANARY:
            r = {"kind": "http", "status": 200, "headers": [],
                 "body": (b"<table><tr><td>987654322</td>"
                          b"<td>987654323</td></tr></table>")}
        elif value == UNION_EXTRACT:
            r = {"kind": "http", "status": 200, "headers": [],
                 "body": (b"<table><tr><td>admin</td><td>admin123</td>"
                          b"</tr><tr><td>alice</td><td>alice123</td></tr>"
                          b"<tr><td>bob</td><td>bob123</td></tr></table>")}
        else:
            r = {"kind": "http", "status": 200, "headers": [],
                 "body": b"<p>No results.</p>"}
        return r, meta

    monkeypatch.setattr(injection, "_probe_once", fake_probe)
    cand = {"url": "http://127.0.0.1:9991/search.php", "method": "GET",
            "param": "q"}
    f, n = injection._detect_sql_i(cand, [])
    assert n == 4
    assert f is not None
    assert f["title"] == D1_TITLE
    assert f["description"] == D1_DESCRIPTION
    assert f["impact"] == D1_IMPACT
    # unchanged from the detection-only finding (ADJ-1: derived 9.8,
    # the stored vector, CWE-89, the A13 remediation)
    assert f["severity"] == "Critical" and f["cvss_score"] == 9.8
    assert f["cvss_vector"] == ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
                                "C:H/I:H/A:H")
    assert f["cwe"] == "CWE-89"
    assert f["check_id"] == "sqli-search.php-q"
    assert "cur.execute" in f["remediation"]
    # the A13 detection evidence BYTE-IDENTICAL at the head + the pinned
    # marker + both PoC notes (the A6.1 needles) + the users rows
    assert f["evidence"].startswith(
        "param=q; baseline=200; probe '1' -> 500; signature=sql syntax\n")
    assert ESCALATION_MARKER in f["evidence"]
    assert f["evidence"].count(ESCALATION_MARKER) == 1
    assert CANARY_NOTE in f["evidence"]
    assert EXTRACT_NOTE in f["evidence"]
    assert "admin123" in f["evidence"] and "alice123" in f["evidence"] \
        and "bob123" in f["evidence"]
    # the honesty fence: the detection-only phrase is ABSENT from the
    # escalated description (and the whole finding carries the
    # demonstrated-extraction framing)
    assert "Detection only — no data was extracted" not in f["description"]
    # probe order: baseline + quote, THEN canary, THEN extract
    assert log == ["1", "1'", UNION_CANARY, UNION_EXTRACT]


# --------------------------------------------------- (ii) D1 unconfirmed
def test_d1_unconfirmed_precision_control(monkeypatch):
    """(ii) D1: the same fake with the canary → innocuous 200 (NO
    canary values): ``n == 3``, the call log carries the canary but NOT
    the extract (the extract is never sent), and the finding is the
    A13-era detection-only shape BYTE-IDENTICAL (ZERO escalation
    tokens)."""
    log: list[str] = []

    def fake_probe(cand, value, sess=None):
        log.append(value)
        meta = {"method": "GET",
                "url": f"http://127.0.0.1:9992/login.php?q={value}",
                "body": "", "headers": {"User-Agent": "test"}}
        if value == "1'":
            r = {"kind": "http", "status": 500, "headers": [],
                 "body": (b"<b>Warning</b>: You have an error in your "
                          b"SQL syntax; the query was rejected")}
        else:
            r = {"kind": "http", "status": 200, "headers": [],
                 "body": b"Member Login form"}
        return r, meta

    monkeypatch.setattr(injection, "_probe_once", fake_probe)
    cand = {"url": "http://127.0.0.1:9992/login.php", "method": "GET",
            "param": "q"}
    f, n = injection._detect_sql_i(cand, [])
    assert n == 3
    assert f is not None
    # the canary was sent (the A23 escalation ran), the extract was NOT
    assert UNION_CANARY in log
    assert UNION_EXTRACT not in log
    # the A13-era detection-only shape, BYTE-IDENTICAL (F6): same fields
    assert f["title"] == "SQL injection detected on parameter 'q'"
    assert A13_DETECT_ONLY in f["description"]
    assert f["description"] == (
        "Submitting a quote token to 'q' produced a database error "
        "signature (matched 'sql syntax') not present in the baseline "
        "response. Detection only — no data was extracted.")
    assert f["impact"] == ("Potential full database compromise "
                           "(read/write) and, in many stacks, remote "
                           "code execution.")
    assert "cur.execute" in f["remediation"]
    # ZERO escalation evidence attached (a clean binary — F7): the
    # marker, the canary values and the canary note are all absent
    assert "SQLi ESCALATION" not in f["evidence"]
    assert "987654322" not in f["evidence"]
    assert "987654323" not in f["evidence"]
    assert CANARY_NOTE not in f["evidence"]
    assert EXTRACT_NOTE not in f["evidence"]


# -------------------------------------------------------------- (iii) D3
def test_d3_render_escalated_seed(home, monkeypatch):
    """(iii) D3: a SEEDED escalated finding renders §2 with the pinned
    D3.1 bullet EXACTLY ONCE (md + html) AFTER the 2 A22 class
    bullets, the §6 disclosure = the pinned D3.2 text EXACTLY ONCE with
    the A13 detection-only phrase ABSENT from the §6 section, the Scope
    & Assets / Dedup bullets = the pinned D3.3 texts, and §3.5 carries
    the D1 evidence verbatim (the users rows + the marker EXACTLY
    ONCE)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    base = "http://127.0.0.1:9993"
    md, html = _render(home, monkeypatch, "a23r1", base,
                       _escalated_seed(base), "sqli-search.php-q")

    # H1 + §1 headline + the pinned D1 description line (A6.1)
    assert (f"# [CRITICAL] {D1_TITLE} — {base}/" in md)
    assert ("**CRITICAL — CVSS 9.8** (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
            "C:H/I:H/A:H)") in md
    assert f"- Description: {D1_DESCRIPTION}" in md

    # §2 = the 4 pinned bullets IN ORDER (D1 impact + the 2 A22 class
    # bullets + the D3.1 bullet LAST)
    sec2 = _section(md, "## 2. Business Impact", "## 3. Proof of Concept")
    lines = [ln for ln in sec2.split("\n") if ln.startswith("- ")]
    assert lines == [
        f"- {D1_IMPACT.rstrip('.')}",
        f"- {CLASS_BULLETS[0]}",
        f"- {CLASS_BULLETS[1]}",
        f"- {D3_BULLET}",
    ]
    # EXACTLY ONCE (md + html) — and the A6.1 'Demonstrated data
    # extraction:' count (bullet 1 + the D3.1 bullet, both in §2)
    assert md.count(D3_BULLET) == 1
    assert html.count(f"<li>{D3_BULLET}</li>") == 1
    assert md.count("Demonstrated data extraction:") == 2

    # §3.5 — the D1 evidence verbatim (the A6.1 needles)
    s35 = _section(md, "### 3.5 Class evidence", "## 4. Remediation")
    assert "param=q; baseline=200; probe '1' -> 500; signature=" \
        "sql syntax" in s35
    assert ESCALATION_MARKER in s35
    assert md.count(D3_GATE) == 1
    assert CANARY_NOTE in s35
    assert EXTRACT_NOTE in s35
    assert "admin123" in s35
    assert "<td>987654322</td><td>987654323</td>" in s35
    # §4 — the A13 remediation, unchanged (cur.execute)
    assert "cur.execute" in md.split("## 4. Remediation", 1)[1]
    # html twin: same needles (escaped), ZERO literal triple-backticks
    assert html.count(ESCALATION_MARKER) == 1
    assert "&lt;td&gt;987654322&lt;/td&gt;&lt;td&gt;987654323" in html
    assert "```" not in html

    # Scope & Assets / Dedup — the pinned D3.3 texts (md + html)
    assert (f"- **In-scope assets:** {D3_SCOPE}" in md)
    assert (f"<li><b>In-scope assets:</b> {D3_SCOPE}</li>" in html)
    assert ("it is a distinct injection vulnerability in a functional "
            "endpoint (/search.php)." in md)
    assert (f"it is a distinct injection vulnerability in a functional "
            f"endpoint (/search.php)." in html)

    # §6 — the pinned D3.2 disclosure EXACTLY ONCE, the A13 phrase ABSENT
    sec6 = _section(md, "## 6. Disclosure Note", "_Report generated")
    assert D3_DISCLOSURE in sec6
    assert sec6.count(D3_DISCLOSURE) == 1
    assert "No data was extracted, no destructive payloads" not in sec6
    assert "<p>" + D3_DISCLOSURE + "</p>" in html
    assert "No data was extracted, no destructive payloads" not in html
    # the A22 D3 beacon note does NOT fire (no replay line)
    assert "Known limitation" not in md


def test_d3_render_detection_only_control(home, monkeypatch):
    """(iii) D3 control: a SEEDED detection-only finding (NO marker)
    renders the A13 disclosure BYTE-IDENTICAL with ZERO A23 tokens —
    and the §2 stays the A22 3 bullets (the gate is false)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    base = "http://127.0.0.1:9994"
    md, html = _render(home, monkeypatch, "a23r2", base,
                       _donly_seed(base), "sqli-search.php-q")

    sec2 = _section(md, "## 2. Business Impact", "## 3. Proof of Concept")
    lines = [ln for ln in sec2.split("\n") if ln.startswith("- ")]
    assert lines == [
        "- Potential full database compromise (read/write) and, in many "
        "stacks, remote code execution",
        f"- {CLASS_BULLETS[0]}",
        f"- {CLASS_BULLETS[1]}",
    ]
    # §6 — the A13 disclosure BYTE-IDENTICAL, the section's last line
    sec6 = _section(md, "## 6. Disclosure Note", "_Report generated")
    assert A13_DISCLOSURE in sec6
    assert sec6.strip().endswith(A13_DISCLOSURE)
    # ZERO A23 tokens (md + html — the A6.4(b) control)
    for token in A23_TOKENS:
        assert token not in md, token
        assert token not in html, token
    # the A23 §3.5 block does NOT fire for the non-gated finding
    assert "### 3.5 Class evidence" not in md
    assert "3.5 Class evidence" not in html
    # the A13 claims are kept (the A13–A22 pins — gate false)
    assert "only the public login form" in md
    assert "it is a distinct injection vulnerability in a functional " \
        "endpoint (the login form)." in md


# --------------------------------------------------------- (iv) summary
def test_summary_order_control_then_escalated(home, monkeypatch):
    """(iv) summary order: a day dir with the escalated report + a
    seeded 9.8 ``sqli-login.php-password`` twin renders an
    ``ASSESSMENT_SUMMARY.md`` whose table has the control row FIRST and
    the escalated row SECOND (the 9.8 tie, check_id-asc — F9)."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    base_a = "http://127.0.0.1:9995"
    base_b = "http://127.0.0.1:9996"
    _render(home, monkeypatch, "a23sma", base_a, _sqli98_seed(base_a),
            "sqli-login.php-password")
    _render(home, monkeypatch, "a23smb", base_b, _escalated_seed(base_b),
            "sqli-search.php-q")
    assert bounty.run_summary() == 0
    rd = home / "reports" / report.today()
    s = (rd / "ASSESSMENT_SUMMARY.md").read_text(encoding="utf-8")
    h = (rd / "ASSESSMENT_SUMMARY.html").read_text(encoding="utf-8")

    row1 = [ln for ln in s.split("\n") if ln.startswith("| 1 |")]
    row2 = [ln for ln in s.split("\n") if ln.startswith("| 2 |")]
    assert len(row1) == 1 and len(row2) == 1
    # the control row FIRST (sqli-login — check_id-asc on the 9.8 tie)
    assert "SQL injection detected on parameter 'password'" in row1[0]
    assert "CRITICAL" in row1[0] and "9.8" in row1[0]
    assert "a23sma_bounty_sqli-login.php-password.md" in row1[0]
    # the escalated row SECOND
    assert ("SQL injection on parameter 'q' — demonstrated data "
            "extraction (users table)") in row2[0]
    assert "CRITICAL" in row2[0] and "9.8" in row2[0]
    assert "a23smb_bounty_sqli-search.php-q.md" in row2[0]
    assert "## Findings (2 unique weaknesses)" in s
    assert "Findings (2 unique weaknesses)" in h
    # both rows carry the same derived vector (ADJ-1 — zero re-derivation)
    assert row1[0].count("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 1
    assert row2[0].count("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 1


# ------------------------------------------------- (v) A22 invariants
def test_a22_invariants_inside_same_renders(home, monkeypatch):
    """(v) A22 invariants inside the same renders: the seeded findings'
    §1 headlines byte-identical to their A22 shapes (9.8 / 8.2), the
    A22 D2 Dedup bullet + the A22 D3 paragraph render intact for the
    matching seeds — A23 changes NOTHING for non-gated findings."""
    monkeypatch.setattr(bounty, "utc_now_iso", lambda: TS)
    base_a = "http://127.0.0.1:9997"
    base_x = "http://127.0.0.1:9998"
    md98, html98 = _render(home, monkeypatch, "a23ina", base_a,
                           _sqli98_seed(base_a), "sqli-login.php-password")
    md82, html82 = _render(home, monkeypatch, "a23inx", base_x,
                           _xss82_seed(base_x), "xss-login.php-password")

    # the §1 headlines — byte-identical to the A22 shapes (9.8 / 8.2)
    # (md: markdown bold; html: <b> + <code> — the A17 C1 line render)
    assert ("**CRITICAL — CVSS 9.8** (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
            "C:H/I:H/A:H)") in md98
    assert ("**HIGH — CVSS 8.2** (CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/"
            "C:H/I:L/A:N)") in md82
    assert ("<b>CRITICAL — CVSS 9.8</b> <code>CVSS:3.1/AV:N/AC:L/PR:N/"
            "UI:N/S:U/C:H/I:H/A:H</code>") in html98
    assert ("<b>HIGH — CVSS 8.2</b> <code>CVSS:3.1/AV:N/AC:L/PR:N/"
            "UI:R/S:C/C:H/I:L/A:N</code>") in html82

    # the A22 D2 Dedup bullet renders intact for the matching seed
    # (sqli-login.php-password — the _DEDUP_JUSTIFICATION gate)
    just = bounty._DEDUP_JUSTIFICATION["sqli-login.php-password"]
    dedup = _section(md98, "## Deduplication", "## 6. Disclosure Note")
    assert f"- {just}" in dedup
    assert md98.count("Same-class overlap acknowledged") == 1
    assert html98.count("Same-class overlap acknowledged") == 1
    # ZERO A23 tokens (md + html — the A6.4(b) control, the A23 gate is
    # false for this seed: no ESCALATION_MARKER in the evidence)
    for token in A23_TOKENS:
        assert token not in md98, token
        assert token not in html98, token

    # the A22 D3 paragraph (beacon known-limitation) renders intact for
    # the matching xss seed (the _d3_gate replay-line gate)
    note = bounty._D3_DISCLOSURE_NOTE
    sec82 = _section(md82, "## 6. Disclosure Note", "_Report generated")
    assert note in sec82
    assert md82.count(note) == 1
    assert html82.count(f"<p>{note}</p>") == 1


def test_a23_honesty_fence_no_overclaim(home, monkeypatch):
    """A6.4 inheritance: the A23 D3 texts carry no overclaimed
    distinctness / destructive-exploitation phrase."""
    forbidden = ("independent vulnerability", "separate vulnerabilities",
                 "different root cause", "unrelated vulnerability")
    for text in (D3_BULLET, D3_DISCLOSURE, D3_SCOPE, D3_DEDUP):
        for phrase in forbidden:
            assert phrase not in text, (text[:40], phrase)
    # bounded read-only attestation (A6.4(d))
    assert "no stacked queries, no writes, no destructive payloads" \
        in D3_DISCLOSURE
