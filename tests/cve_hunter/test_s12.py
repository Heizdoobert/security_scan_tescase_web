"""S12 tests — "cover more" checks + professional report (offline by design).

No live network: the config-check logic is exercised with fake response
dicts, the injection gate is exercised for its deny path, and the professional
report is rendered from a DB fixture. The DB helpers are tested directly.
"""
from __future__ import annotations

import json

import pytest

from cve_hunter import assess, checks, cli, db, injection, proreport, sites


# ---------------------------------------------------------------- fixtures
def _seed_site(home, name="demo", url="http://127.0.0.1:9999/", perm="full"):
    sites.add_site(url, name, perm, "s12 test")
    conn = db.connect()
    try:
        # a fingerprint so report/proreport don't exit NO FINGERPRINTS
        now = sites.utc_now_iso()
        conn.execute(
            "INSERT INTO fingerprints (site, started, tech, version, evidence) "
            "VALUES (?, ?, 'nginx', '1.18.0', 'Server: nginx/1.18.0')",
            (name, now),
        )
        # one kept CVE finding
        conn.execute(
            "INSERT INTO findings (site, cve_id, matched_tech, matched_version, "
            "ecosystem, affected_pkg, range_min, range_max, severity, cvss_score, "
            "kev, confidence, status, reason, \"references\", detected_at) "
            "VALUES (?, 'CVE-2021-23017', 'nginx', '1.18.0', 'nginx', 'nginx', "
            "'<1.20.1', '', 'critical', 7.7, 1, 'high', 'kept', 'test', '', ?)",
            (name, now),
        )
        conn.commit()
    finally:
        conn.close()


# --------------------------------------------------------------------- DB
def test_replace_and_latest_assess(home):
    _seed_site(home)
    conn = db.connect()
    try:
        rows = [
            {"category": "config", "check_id": "missing-csp", "title": "Missing CSP",
             "severity": "Medium", "cvss_score": 4.3, "cwe": "CWE-79",
             "owasp": "A05:2021 Security Misconfiguration",
             "description": "d", "impact": "i", "evidence": "e",
             "remediation": "r", "references": "x", "status": "found"},
            {"category": "config", "check_id": "missing-csp", "title": "DUP",
             "severity": "Low", "status": "found"},  # duplicate id -> deduped
            {"category": "injection", "check_id": "sqli-id", "title": "SQLi",
             "severity": "Critical", "cvss_score": 9.8, "status": "found"},
        ]
        n = db.replace_assess(conn, "demo", rows, "2026-01-01T00:00:00Z")
        assert n == 2  # dup dropped
        got = db.latest_assess(conn, "demo")
        assert [g["check_id"] for g in got] == ["sqli-id", "missing-csp"]
        assert got[0]["severity"] == "Critical"
        # re-run replaces (authoritative latest)
        db.replace_assess(conn, "demo", [
            {"check_id": "a", "title": "A", "severity": "Low", "status": "found"}
        ], "2026-01-02T00:00:00Z")
        got2 = db.latest_assess(conn, "demo")
        assert len(got2) == 1 and got2[0]["check_id"] == "a"
    finally:
        conn.close()


# ------------------------------------------------------------------- checks
def _resp(headers, body=b"", status=200):
    return {"kind": "http", "status": status, "headers": headers, "body": body}


def test_checks_missing_headers_flagged(home, monkeypatch):
    # no CSP, no X-Content-Type-Options, no X-Frame-Options, no Referrer-Policy
    fake = _resp([("Server", "nginx/1.18.0")])
    calls = []

    def fake_fetch(url, ua, to, cap):
        calls.append(url)
        # sensitive-path + error probes return 404 (no disclosure)
        if "cve-hunter-probe-404" in url or url.rstrip("/").endswith(
                (".git/HEAD", ".env", ".DS_Store")):
            return _resp([], status=404)
        return fake

    monkeypatch.setattr(checks, "_fetch", fake_fetch)
    site = {"name": "demo", "url": "http://127.0.0.1:9999", "permission": "safe"}
    n, findings, note = checks.run_checks(site)
    ids = {f["check_id"] for f in findings}
    assert "missing-csp" in ids
    assert "missing-x-content-type-options" in ids
    assert "clickjacking" in ids
    assert "missing-referrer-policy" in ids
    assert "server-header-disclosure" in ids
    # safe permission: injection is a separate module; checks are passive
    assert n >= 1


def test_checks_sensitive_file_flagged(home, monkeypatch):
    def fake_fetch(url, ua, to, cap):
        if url.rstrip("/").endswith(".env"):
            return _resp([("Content-Type", "text/plain")], b"SECRET=1", status=200)
        if "cve-hunter-probe-404" in url:
            return _resp([], status=404)
        return _resp([("Server", "nginx/1.18.0")])

    monkeypatch.setattr(checks, "_fetch", fake_fetch)
    site = {"name": "demo", "url": "http://127.0.0.1:9999", "permission": "safe"}
    _n, findings, _note = checks.run_checks(site)
    ids = {f["check_id"] for f in findings}
    assert any(i.startswith("sensitive-file") for i in ids)


def test_checks_transport_error_is_clean(home, monkeypatch):
    def fake_fetch(url, ua, to, cap):
        return {"kind": "transport_error", "reason": "refused"}

    monkeypatch.setattr(checks, "_fetch", fake_fetch)
    site = {"name": "demo", "url": "http://127.0.0.1:9999", "permission": "safe"}
    n, findings, note = checks.run_checks(site)
    assert "transport" in note
    assert findings[0]["status"] == "not_applicable"


# ---------------------------------------------------------------- injection
def test_injection_gate_deny_under_safe(home, monkeypatch):
    site = {"name": "demo", "url": "http://127.0.0.1:9999", "permission": "safe"}
    called = {}

    def boom(*a, **k):
        called["yes"] = True
        raise AssertionError("must not fetch under safe")

    monkeypatch.setattr(injection, "_fetch", boom)
    n, findings, note = injection.run_injection(site)
    assert n == 0 and findings == []
    assert "gate deny" in note
    assert "yes" not in called


def test_injection_detects_xss_reflection(home, monkeypatch):
    site = {"name": "demo", "url": "http://127.0.0.1:9999", "permission": "full"}

    def fake_fetch(url, ua, to, cap):
        # discovery: one form on the base page
        return _resp(
            [], body=b"<form action='/login' method='post'>"
                     b"<input name='user'></form>", status=200)

    def fake_request(method, url, body=None):
        body_s = (body or b"").decode("utf-8", "replace")
        # the XSS marker is reflected verbatim (unescaped) in the response
        if injection.XSS_MARKER in body_s:
            r = _resp([], body=b"<html>echo " + injection.XSS_MARKER.encode()
                      + b"</html>", status=200)
        else:
            r = _resp([], body=b"<html>ok</html>", status=200)
        meta = {"method": method, "url": url,
                "body": body_s,
                "headers": {"Content-Type": "application/x-www-form-urlencoded"}}
        return r, meta

    monkeypatch.setattr(injection, "_fetch", fake_fetch)
    monkeypatch.setattr(injection, "_request", fake_request)
    n, findings, note = injection.run_injection(site)
    assert any(f["check_id"].startswith("xss-") for f in findings)
    xss = next(f for f in findings if f["check_id"].startswith("xss-"))
    assert xss["severity"] == "High"
    assert xss["owasp"].startswith("A03")
    # the finding now carries a replayable PoC block
    assert "REQUEST:" in xss["evidence"]
    assert "RESPONSE_BODY" in xss["evidence"]


# ---------------------------------------------------------------- proreport
def test_proreport_renders_md_and_html(home, cli):
    _seed_site(home)
    # seed an assessment finding so it appears in the report
    conn = db.connect()
    try:
        db.replace_assess(conn, "demo", [
            {"category": "config", "check_id": "missing-csp", "title": "Missing CSP",
             "severity": "Medium", "cvss_score": 4.3, "cwe": "CWE-79",
             "owasp": "A05:2021 Security Misconfiguration", "description": "d",
             "impact": "i", "evidence": "e", "remediation": "r",
             "references": "https://owasp.org", "status": "found"}
        ], "2026-01-01T00:00:00Z")
    finally:
        conn.close()

    r = cli("proreport", "demo")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "PROREPORT demo:" in r.stdout
    day = r.stdout.split("day=")[1].split()[0]
    md = (home / "reports" / day / "demo_pro.md").read_text()
    html = (home / "reports" / day / "demo_pro.html").read_text()
    # executive summary + risk + OWASP + methodology + RoE + roadmap
    assert "Executive Summary" in md
    assert "Overall Risk Rating:" in md
    assert "OWASP Top 10" in md
    assert "Methodology" in md
    assert "Rules of Engagement" in md
    assert "Remediation Roadmap" in md
    # the CVE finding + the config finding both appear
    assert "CVE-2021-23017" in md
    assert "Missing CSP" in md
    assert "VULN-001" in md
    # html is a full doc with styling
    assert html.startswith("<!doctype html>")
    assert "Vulnerability Assessment Report" in html
    assert "Missing CSP" in html
    assert "CVSS" in html


def test_proreport_no_fingerprints_exits_1(home, cli):
    sites.add_site("http://127.0.0.1:9998/", "nofp", "full", "")
    r = cli("proreport", "nofp")
    assert r.returncode == 1
    assert "NO FINGERPRINTS" in r.stdout


# ---------------------------------------------------------------------- CLI
def test_cli_registers_new_commands(home, cli):
    r = cli("--help")
    assert "assess" in r.stdout
    assert "proreport" in r.stdout


def test_assess_unknown_site(home, cli):
    r = cli("assess", "nope")
    assert r.returncode == 1
    assert "UNKNOWN SITE" in r.stdout
