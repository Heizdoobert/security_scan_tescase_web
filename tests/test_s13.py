"""A13 tests — bounty submission engine + replayable PoC evidence (offline).

No live network: the PoC parser/renderer is exercised against a captured
evidence block built with ``injection._poc_evidence`` (the exact writer used
at detection time), the bounty engine is exercised end-to-end against a
seeded ``assess_runs`` row, and ``_probe_once`` is exercised for its
GET/POST request construction with ``_request`` monkeypatched (no sockets).
"""
from __future__ import annotations

import re

import pytest

from cve_hunter import bounty, db, injection, sites


# ---------------------------------------------------------------- helpers
def _evidence_for(kind: str = "sqli") -> str:
    meta = {
        "method": "POST",
        "url": "http://127.0.0.1:9999/login.php",
        "body": "user_name=1%27",
        "headers": {"Content-Type": "application/x-www-form-urlencoded",
                     "User-Agent": "CVEHunter/1.0"},
    }
    resp = {"kind": "http", "status": 200, "headers": [],
            "body": b"<b>Warning</b>: You have an error in your SQL syntax; "}
    note = "syntax error" if kind == "sqli" else "marker reflected unescaped"
    head = (f"param=user_name; baseline=200; probe '1' -> 200; "
            f"signature={note}\n")
    return head + injection._poc_evidence(meta, resp, "1'", note)


def _finding(**over) -> dict:
    base = {
        "category": "injection",
        "check_id": "sqli-login-user-name",
        "title": "SQL injection detected on parameter 'user_name'",
        "severity": "Critical",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "description": "Quote token produced a DB error signature.",
        "impact": "Full database compromise (read/write).",
        "evidence": _evidence_for(),
        "remediation": "Use parameterized queries.",
        "references": "https://owasp.org/wiki/SQL_Injection; "
                       "https://cwe.mitre.org/data/definitions/89.html",
        "status": "found",
    }
    base.update(over)
    return base


def _seed_site(home, name="bt", url="http://127.0.0.1:9999/", perm="full"):
    sites.add_site(url, name, perm, "a13 test")


# ------------------------------------------------------------------ parser
def test_parse_poc_roundtrip():
    ev = _evidence_for()
    poc = bounty._parse_poc(ev)
    assert poc["method"] == "POST"
    assert poc["url"] == "http://127.0.0.1:9999/login.php"
    assert poc["body"] == "user_name=1%27"
    assert poc["status"] == "200"
    assert "SQL syntax" in poc["resp_body"]
    assert poc["detection"] == "syntax error"
    param, value = bounty._param_and_value(poc)
    assert (param, value) == ("user_name", "1'")


def test_parse_poc_empty_evidence():
    poc = bounty._parse_poc("")
    assert poc["method"] == "" and poc["url"] == ""
    c = bounty._curl(poc)
    assert c.startswith("curl -sS -i ") and "<target>" in c


def test_curl_renders_post_with_data():
    poc = bounty._parse_poc(_evidence_for())
    c = bounty._curl(poc)
    assert "-X POST" in c and "--data" in c
    assert "user_name=1%27" in c
    assert "Content-Type: application/x-www-form-urlencoded" in c


# -------------------------------------------------------------------- steps
def test_steps_sql_concrete():
    f = _finding()
    poc = bounty._parse_poc(f["evidence"])
    steps = bounty._steps("http://127.0.0.1:9999/", f, poc)
    assert len(steps) == 3
    assert "user_name" in steps[1] and "1'" in steps[1]
    assert "database error" in steps[2]


# --------------------------------------------------------------------- run
def test_run_bounty_writes_md_and_html(home):
    _seed_site(home)
    conn = db.connect()
    try:
        db.replace_assess(conn, "bt", [_finding()], "2026-01-01T00:00:00Z")
    finally:
        conn.close()
    rc = bounty.run_bounty({"name": "bt", "url": "http://127.0.0.1:9999/",
                             "permission": "full"})
    assert rc == 0
    day = __import__("cve_hunter.report", fromlist=["today"]).today()
    out = home / "reports" / day
    mds = sorted(out.glob("bt_bounty_*.md"))
    hts = sorted(out.glob("bt_bounty_*.html"))
    assert len(mds) == 1 and len(hts) == 1
    md = mds[0].read_text(encoding="utf-8")
    for needle in ("[CRITICAL]", "SQL injection", "CVSS 9.8",
                   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                   "CWE-89", "A03:2021 Injection",
                   "## Scope & Assets",
                   "only the public login form",
                   "detection-only, non-destructive",
                   "## 2. Business Impact",
                   "### 3.1 Steps to reproduce",
                   "### 3.2 Exact request",
                   "### 3.3 Replayable curl",
                   "SQL syntax",  # verbatim response fragment
                   "## 4. Remediation",
                   "https://owasp.org/wiki/SQL_Injection",
                   "## Deduplication",
                   "not a re-report",
                   "## 6. Disclosure Note",
                   "single-quote probe"):
        assert needle in md, f"missing in md: {needle}"
    html = hts[0].read_text(encoding="utf-8")
    for needle in ("CRITICAL", "Proof of Concept", "curl", "SQL syntax",
                   "Disclosure Note", "CONFIDENTIAL",
                   "Scope & Assets",
                   "only the public login form",
                   "Deduplication",
                   "not a re-report"):
        assert needle in html, f"missing in html: {needle}"
    assert "```" not in html  # no raw fence leakage into .html
    # audit row written exactly once for this call
    conn = db.connect()
    try:
        n = conn.execute(
            "SELECT count(*) FROM audit_log WHERE action='bounty' "
            "AND target='bt'").fetchone()[0]
    finally:
        conn.close()
    assert n == 1


def test_run_bounty_no_finding_exit1(home):
    _seed_site(home)
    rc = bounty.run_bounty({"name": "bt", "url": "http://127.0.0.1:9999/"})
    assert rc == 1


def test_run_bounty_check_id_filter(home, capsys):
    _seed_site(home)
    low = _finding(
        check_id="xss-login-password",
        title="Reflected XSS on parameter 'password'",
        severity="High", cvss_score=7.5, cwe="CWE-79",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N")
    conn = db.connect()
    try:
        db.replace_assess(conn, "bt", [_finding(), low], "2026-01-01T00:00:00Z")
    finally:
        conn.close()
    # default -> top (Critical SQLi)
    rc = bounty.run_bounty({"name": "bt", "url": "http://127.0.0.1:9999/"})
    assert rc == 0
    # explicit low-severity finding
    rc = bounty.run_bounty({"name": "bt", "url": "http://127.0.0.1:9999/"},
                           check_id="xss-login-password")
    assert rc == 0
    day = __import__("cve_hunter.report", fromlist=["today"]).today()
    p = home / "reports" / day / "bt_bounty_xss-login-password.md"
    assert p.exists()
    md = p.read_text(encoding="utf-8")
    assert "[HIGH]" in md and "CWE-79" in md
    # A13-R: new sections present in the XSS report too
    for needle in ("## Scope & Assets", "only the public login form",
                   "## Deduplication", "not a re-report"):
        assert needle in md, f"missing in xss md: {needle}"
    # unknown check_id -> exit 2
    rc = bounty.run_bounty({"name": "bt", "url": "http://127.0.0.1:9999/"},
                           check_id="nope")
    assert rc == 2


# --------------------------------------------- XSS code example (A13-R A10/A11)
def test_xss_remediation_code_example_in_md_and_html(home, monkeypatch):
    """The XSS finding's remediation carries a fenced code example with
    'escape(' (parity with the SQLi cur.execute example); .md keeps the fence,
    .html renders it in a <pre> with no literal ``` sequences (A10/A11)."""
    def fake_probe_once(candidate, value):
        meta = {"method": "POST", "url": "http://127.0.0.1:9999/login.php",
                "body": f"password={value}",
                "headers": {"Content-Type": "application/x-www-form-urlencoded"}}
        resp = {"kind": "http", "status": 200, "headers": [],
                "body": f"<div>Welcome, {value}</div>".encode()}
        return resp, meta

    monkeypatch.setattr(injection, "_probe_once", fake_probe_once)
    cand = {"url": "http://127.0.0.1:9999/login.php", "method": "POST",
            "param": "password"}
    f, n = injection._detect_xss(cand)
    assert f is not None and n == 1
    meta = {"method": "POST", "url": "http://127.0.0.1:9999/login.php",
            "body": f"password={injection.XSS_MARKER}",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"}}
    resp = {"kind": "http", "status": 200, "headers": [],
            "body": f"<div>Welcome, {injection.XSS_MARKER}</div>".encode()}
    f["evidence"] = (f"param=password; status=200; marker reflected verbatim\n"
                     + injection._poc_evidence(
                         meta, resp, injection.XSS_MARKER,
                         "marker reflected unescaped in response"))
    _seed_site(home)
    conn = db.connect()
    try:
        db.replace_assess(conn, "bt", [f], "2026-01-01T00:00:00Z")
    finally:
        conn.close()
    rc = bounty.run_bounty({"name": "bt", "url": "http://127.0.0.1:9999/"})
    assert rc == 0
    day = __import__("cve_hunter.report", fromlist=["today"]).today()
    out = home / "reports" / day
    md = (out / "bt_bounty_xss-login.php-password.md").read_text(encoding="utf-8")
    html = (out / "bt_bounty_xss-login.php-password.html").read_text(encoding="utf-8")

    # .md: fenced code block inside the Remediation section, content has
    # 'escape(' (or '&lt;') — parity with the SQLi cur.execute fenced example
    rem = md.split("## 4. Remediation", 1)[1]
    m = re.search(r"```[a-zA-Z]*\n(.*?)```", rem, re.S)
    assert m, "no fenced code block in XSS Remediation (.md)"
    assert ("escape(" in m.group(1)) or ("&lt;" in m.group(1))
    # A10/A11: new sections in both artifacts for this finding
    for needle in ("## Scope & Assets", "only the public login form",
                   "## Deduplication", "not a re-report",
                   injection.XSS_MARKER):
        assert needle in md, f"missing in xss md: {needle}"
    for needle in ("Scope & Assets", "only the public login form",
                   "Deduplication", "not a re-report"):
        assert needle in html, f"missing in xss html: {needle}"
    # .html: code example inside a <pre>, and NO literal ``` anywhere
    pres = re.findall(r"<pre>.*?</pre>", html, re.S)
    assert pres, "no <pre> blocks in xss html"
    assert any(("escape(" in p) or ("&lt;" in p) for p in pres), \
        "no <pre> in xss html contains the escape() example"
    assert "```" not in html, "raw ``` leaked into xss html"

    # same guarantee for the SQLi report (fenced cur.execute example) —
    # build the finding via the real detector so the remediation text is the
    # production one
    def fake_probe_sql(candidate, value):
        meta = {"method": "POST", "url": "http://127.0.0.1:9999/login.php",
                "body": f"user_name={value}",
                "headers": {"Content-Type": "application/x-www-form-urlencoded"}}
        if value == "1'":
            resp = {"kind": "http", "status": 500, "headers": [],
                    "body": (b"<b>Warning</b>: You have an error in your SQL "
                             b"syntax; the query was rejected")}
        else:
            resp = {"kind": "http", "status": 200, "headers": [],
                    "body": b"Member Login form"}
        return resp, meta

    monkeypatch.setattr(injection, "_probe_once", fake_probe_sql)
    f2, n2 = injection._detect_sql_i(cand, [])
    assert f2 is not None and n2 == 2
    assert "cur.execute" in f2["remediation"]
    conn = db.connect()
    try:
        db.replace_assess(conn, "bt", [f2], "2026-01-01T00:00:00Z")
    finally:
        conn.close()
    rc = bounty.run_bounty({"name": "bt", "url": "http://127.0.0.1:9999/"})
    assert rc == 0
    sql_name = "bt_bounty_" + f2["check_id"]
    sql_md = (out / (sql_name + ".md")).read_text(encoding="utf-8")
    sql_html = (out / (sql_name + ".html")).read_text(encoding="utf-8")
    rem2 = sql_md.split("## 4. Remediation", 1)[1]
    m2 = re.search(r"```[a-zA-Z]*\n(.*?)```", rem2, re.S)
    assert m2 and "cur.execute" in m2.group(1)
    for needle in ("## Scope & Assets", "only the public login form",
                   "## Deduplication", "not a re-report"):
        assert needle in sql_md, f"missing in sqli md: {needle}"
    for needle in ("Scope & Assets", "only the public login form",
                   "Deduplication", "not a re-report"):
        assert needle in sql_html, f"missing in sqli html: {needle}"
    assert "```" not in sql_html


# ------------------------------------------------- probe construction (unit)
def test_probe_once_builds_get_and_post(monkeypatch):
    seen = []

    def fake_request(method, url, body=None):
        seen.append((method, url, body))
        return ({"kind": "http", "status": 200, "headers": [], "body": b""},
                {"method": method, "url": url,
                 "body": (body or b"").decode(), "headers": {}})

    monkeypatch.setattr(injection, "_request", fake_request)
    post = {"url": "http://x/login.php", "method": "POST", "param": "u"}
    r, m = injection._probe_once(post, "1'")
    assert seen[-1][0] == "POST"
    assert seen[-1][2] == b"u=1%27"
    get = {"url": "http://x/s?q=1", "method": "GET", "param": "q"}
    r, m = injection._probe_once(get, "a b")
    assert seen[-1][0] == "GET"
    assert "q=a%20b" in seen[-1][1]
