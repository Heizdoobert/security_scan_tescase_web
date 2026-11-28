"""S5 contract tests (contracts/s5.md): agent core — AI hunt loop (F9).

Offline by construction: every test drives the pinned transport seam
(``cve_hunter.agent.agent_call`` / ``agent.run_hunt(transport=...)``) with a
scripted fake, or points the real urllib transport at a 127.0.0.1
``http.server`` fake. Zero LAN, zero Ollama — the live LLM is only ever
exercised by the acceptance block.

The 7 pinned tests:
  1 test_agent_protocol_payload   5 test_hunt_gate
  2 test_parse_strict             6 test_hunt_no_fingerprints
  3 test_hunt_end_to_end_fake     7 test_real_transport_shape
  4 test_hunt_llm_failure
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from cve_hunter import agent, db

REPO_ROOT = Path(__file__).resolve().parent.parent

#: A valid pinned decision (confidence 0.87 keeps the conf=<x.xx> line distinct).
DECISION = {
    "verdict": "exploitable",
    "confidence": 0.87,
    "rationale": "express 4.16.0 sits inside the affected range of CVE-2022-42920",
    "next_probe": "version_probe",
}


def _wrapper(content) -> dict:
    """Full OpenAI-compatible response wrapper (content is a STRING)."""
    return {"choices": [{"message": {"content": content}}]}


def _db(home: Path) -> sqlite3.Connection:
    return sqlite3.connect(str(home / "data" / "hunter.db"))


def _write_site(home: Path, name: str, permission: str) -> None:
    entry = {
        "url": f"http://{name}.test/",
        "name": name,
        "permission": permission,
        "notes": "",
        "added_at": "2026-01-01T00:00:00Z",
    }
    (home / "sites.json").write_text(json.dumps([entry], indent=2) + "\n", encoding="utf-8")


def _seed(
    home: Path,
    site: str,
    permission: str,
    fingerprints: list[tuple],
    findings: list[tuple],
) -> dict:
    """Seed sites.json + fingerprints + findings via direct SQL (S4-style).

    ``fingerprints``: (tech, version, evidence); ``findings``: (cve_id,
    matched_tech, matched_version, ecosystem, affected_pkg, range_min,
    range_max, severity, cvss_score, kev, confidence, status, reason).
    """
    _write_site(home, site, permission)
    conn = db.connect()  # creates data/hunter.db with the full schema
    try:
        conn.executemany(
            "INSERT INTO fingerprints (site, started, tech, version, evidence) "
            "VALUES (?, '2026-01-01T00:00:00Z', ?, ?, ?)",
            [(site, tech, version, evidence) for tech, version, evidence in fingerprints],
        )
        conn.executemany(
            "INSERT INTO findings (site, cve_id, matched_tech, matched_version, "
            "ecosystem, affected_pkg, range_min, range_max, severity, cvss_score, "
            "kev, confidence, status, reason, \"references\", detected_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', "
            "'2026-01-01T00:00:00Z')",
            [(site,) + row for row in findings],
        )
        conn.commit()
    finally:
        conn.close()
    return {"url": f"http://{site}.test/", "name": site, "permission": permission}


def _agent_runs(home: Path, site: str | None = None) -> list[tuple]:
    """(site, verdict, confidence, rationale, next_probe, model, prompt_hash)"""
    conn = _db(home)
    try:
        if site is None:
            rows = conn.execute(
                "SELECT site, verdict, confidence, rationale, next_probe, model, "
                "prompt_hash FROM agent_runs ORDER BY rowid"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT site, verdict, confidence, rationale, next_probe, model, "
                "prompt_hash FROM agent_runs WHERE site = ? ORDER BY rowid",
                (site,),
            ).fetchall()
    finally:
        conn.close()
    return rows


def _findings_snapshot(home: Path, site: str) -> list[tuple]:
    conn = _db(home)
    try:
        return conn.execute(
            "SELECT site, cve_id, matched_tech, matched_version, severity, "
            "cvss_score, kev, confidence, status, reason, detected_at "
            "FROM findings WHERE site = ? ORDER BY rowid",
            (site,),
        ).fetchall()
    finally:
        conn.close()


# ----------------------------------------------------------------------- 1
def test_agent_protocol_payload(home, monkeypatch):
    """Recording transport: pinned url/body/headers, pinned context shape."""
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:1/v1")  # never dialed
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "qwen3.8:27b-256k")

    captured: dict = {}

    def fake(url, body, headers):
        captured.update(url=url, body=body, headers=headers)
        return _wrapper(json.dumps(DECISION))

    # deliberately unsorted fingerprints + findings: the context must pin the orders
    fps = [("zeta", "1.0", "z-evidence"), ("alpha", "", "a-evidence")]
    findings = [
        {"cve_id": "CVE-2001-1", "matched_tech": "alpha", "matched_version": "1.0",
         "severity": "LOW", "cvss_score": None, "kev": 0, "confidence": "keyword",
         "status": "kept", "reason": "r-low"},
        {"cve_id": "CVE-2001-2", "matched_tech": "alpha", "matched_version": "1.0",
         "severity": "MEDIUM", "cvss_score": 5.3, "kev": 1, "confidence": "version",
         "status": "kept", "reason": "r-med"},
    ]
    context = agent.build_context("demo", "safe", fps, findings)
    out = agent.agent_call(context, fake)
    assert out == _wrapper(json.dumps(DECISION))

    assert captured["url"] == "http://127.0.0.1:1/v1/chat/completions"
    assert captured["url"].endswith("/chat/completions")
    assert captured["headers"]["Authorization"] == "Bearer test-key"
    assert captured["headers"]["Content-Type"] == "application/json"

    body = captured["body"]
    assert body["model"] == "qwen3.8:27b-256k"
    assert body["temperature"] == 0.2
    assert body["max_tokens"] == 4096
    assert body["response_format"] == {"type": "json_object"}
    msgs = body["messages"]
    assert len(msgs) == 2
    assert msgs[0]["role"] == "system"
    assert msgs[0]["content"] == (
        "You are a bug-bounty triage agent. Return ONLY a JSON object with exactly "
        "these keys: verdict, confidence, rationale, next_probe. verdict must be "
        "exactly one of: exploitable, probably_not, inconclusive. confidence must "
        "be a number between 0 and 1. rationale must be a non-empty string. "
        "next_probe must be exactly one of: none, version_probe, header_probe, "
        "path_probe. Never emit prose outside JSON."
    )
    assert msgs[1]["role"] == "user"
    assert msgs[1]["content"].startswith("JSON:")
    embedded = json.loads(msgs[1]["content"][len("JSON:"):])

    assert set(embedded) == {"site", "permission", "fingerprints", "findings", "gate"}
    assert embedded["site"] == "demo"
    assert embedded["permission"] == "safe"
    # fingerprint entries exactly {tech, version, marker}; sorted by tech ascending
    assert embedded["fingerprints"] == [
        {"tech": "alpha", "version": "", "marker": "a-evidence"},
        {"tech": "zeta", "version": "1.0", "marker": "z-evidence"},
    ]
    for f in embedded["findings"]:
        assert set(f) == {"cve_id", "severity", "cvss_score", "kev",
                          "confidence", "status", "reason"}
    # findings in the S4 pinned total rank order: MEDIUM/kev=1 first
    assert [f["cve_id"] for f in embedded["findings"]] == ["CVE-2001-2", "CVE-2001-1"]
    assert embedded["findings"][0]["cvss_score"] == 5.3
    assert embedded["findings"][1]["cvss_score"] == 0  # null cvss -> 0
    # no timestamp key may appear anywhere in the context
    blob = json.dumps(embedded, sort_keys=True)
    for ts in ("detected_at", "started", "started_at"):
        assert f'"{ts}"' not in blob
    # gate.probes_allowed pinned per permission
    assert embedded["gate"] == {"probes_allowed": []}
    ctx_full = agent.build_context("demo", "full", fps, findings)
    assert ctx_full["gate"]["probes_allowed"] == [
        "version_probe", "header_probe", "path_probe"
    ]


# ----------------------------------------------------------------------- 2
def _obj(**overrides) -> str:
    base = {"verdict": "exploitable", "confidence": 1, "rationale": "r",
            "next_probe": "none"}
    base.update(overrides)
    return json.dumps(base)


PARSE_CASES = [
    ("clean json object", json.dumps(DECISION), DECISION),
    ("json in fences", "```json\n" + json.dumps(DECISION) + "\n```", DECISION),
    ("leading prose", f"my assessment:\n{json.dumps(DECISION)}", DECISION),
    ("first candidate invalid + later valid (no rescan)",
     "{bad: json} then " + json.dumps(DECISION), None),
    ("no candidate", "plain text, no braces at all", None),
    ("none content", None, None),
    ("empty content", "", None),
    ("missing verdict",
     json.dumps({"confidence": 1, "rationale": "r", "next_probe": "none"}), None),
    ("missing rationale",
     json.dumps({"verdict": "exploitable", "confidence": 1, "next_probe": "none"}),
     None),
    ("verdict maybe", _obj(verdict="maybe"), None),
    ("confidence 0.9 string", _obj(confidence="0.9"),
     {"verdict": "exploitable", "confidence": 0.9, "rationale": "r",
      "next_probe": "none"}),
    ("confidence 1 int", _obj(confidence=1),
     {"verdict": "exploitable", "confidence": 1.0, "rationale": "r",
      "next_probe": "none"}),
    ("confidence true", _obj(confidence=True), None),
    ("confidence high", _obj(confidence="high"), None),
    ("next probe xss", _obj(next_probe="xss"), None),
]


@pytest.mark.parametrize("case_name, content, expected", PARSE_CASES)
def test_parse_strict(case_name, content, expected):
    if expected is None:
        with pytest.raises(agent.LLMError):
            agent.parse_decision(content)
    else:
        assert agent.parse_decision(content) == expected


# ----------------------------------------------------------------------- 3
def test_hunt_end_to_end_fake(home, monkeypatch, capsys):
    """Full wrapper-extraction path offline: exit 0, pinned lines, agent_runs."""
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:1/v1")  # never dialed
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "qwen3.8:27b-256k")

    site = _seed(
        home, "demo5", "full",
        fingerprints=[("express", "4.16.0", "X-Powered-By: Express/4.16.0")],
        findings=[
            ("CVE-2022-42920", "express", "4.16.0", "npm", "express",
             "4.16.0", "4.18.2", "MEDIUM", 5.4, 0, "version", "kept",
             "kept: version match for express 4.16.0 in 4.16.0..4.18.2; sev=MEDIUM, kev=0"),
            ("CVE-2020-29652", "express", "4.16.0", "npm", "express",
             "", "", "LOW", None, 0, "keyword", "dropped",
             "dropped: below triage floor (sev < MEDIUM, kev=0)"),
        ],
    )
    bodies: list[str] = []

    def fake(url, body, headers):
        bodies.append(json.dumps(body))
        return _wrapper(json.dumps(DECISION))

    assert agent.run_hunt(site, transport=fake) == 0
    out = capsys.readouterr().out
    assert (
        f"AGENT {DECISION['verdict']} conf={DECISION['confidence']:.2f} "
        f"next={DECISION['next_probe']} — {DECISION['rationale']}"
    ) in out
    assert "HUNT demo5: fingerprints=1 findings=2 agent=ok model=qwen3.8:27b-256k" in out

    rows = _agent_runs(home, "demo5")
    assert len(rows) == 1
    row = rows[0]
    assert row[1] == DECISION["verdict"]
    assert abs(row[2] - 0.87) < 1e-9
    assert row[3] == DECISION["rationale"]
    assert row[4] == DECISION["next_probe"]
    assert row[5] == "qwen3.8:27b-256k"
    assert row[6] == hashlib.sha256(bodies[0].encode("utf-8")).hexdigest()

    # prompt_hash stable across two runs with identical context
    assert agent.run_hunt(site, transport=fake) == 0
    capsys.readouterr()
    rows = _agent_runs(home, "demo5")
    assert len(rows) == 2
    assert rows[0][6] == rows[1][6]
    assert rows[0][6] == hashlib.sha256(bodies[1].encode("utf-8")).hexdigest()

    # fake returning {"choices": []} -> LLMError path, exit 3, no traceback
    def empty(url, body, headers):
        return {"choices": []}

    assert agent.run_hunt(site, transport=empty) == 3
    captured = capsys.readouterr()
    assert "agent=ERROR" in captured.out
    assert "Traceback" not in captured.out and "Traceback" not in captured.err
    # one pinned error row per failed attempt; DB otherwise in pre-hunt state
    rows = _agent_runs(home, "demo5")
    assert len(rows) == 3
    assert rows[2][1] == "error" and rows[2][2] == 0 and rows[2][4] == "none"


# ----------------------------------------------------------------------- 4
def test_hunt_llm_failure(home, capsys):
    """Transport raises LLMError -> exit 3, pinned ERROR line, pinned error row."""
    site = _seed(
        home, "demo", "safe",
        fingerprints=[("nginx", "1.25.3", "Server: nginx/1.25.3")],
        findings=[
            ("CVE-2021-23017", "nginx", "1.25.3", "npm", "nginx",
             "1.25.0", "1.25.3", "HIGH", 7.7, 1, "version", "kept",
             "kept: version match for nginx 1.25.3 in 1.25.0..1.25.3; sev=HIGH, kev=1"),
        ],
    )
    before = _findings_snapshot(home, "demo")

    def broken(url, body, headers):
        raise agent.LLMError("connection refused (10.69.0.217:11436)")

    assert agent.run_hunt(site, transport=broken) == 3
    captured = capsys.readouterr()
    assert (
        "HUNT demo: fingerprints=1 findings=1 "
        "agent=ERROR connection refused (10.69.0.217:11436)"
    ) in captured.out
    assert "Traceback" not in captured.out and "Traceback" not in captured.err

    rows = _agent_runs(home, "demo")
    assert len(rows) == 1
    assert rows[0][1] == "error"
    assert rows[0][2] == 0
    assert rows[0][3] == "connection refused (10.69.0.217:11436)"
    assert rows[0][4] == "none"
    assert _findings_snapshot(home, "demo") == before  # findings unchanged


# ----------------------------------------------------------------------- 5
def test_hunt_gate(home, capsys):
    """safe -> [] probes; full -> 3 pinned classes; yolo -> DENY exit 2."""
    fps = [("express", "4.16.0", "X-Powered-By: Express/4.16.0")]
    findings = [
        ("CVE-2022-42920", "express", "4.16.0", "npm", "express",
         "4.16.0", "4.18.2", "MEDIUM", 5.4, 0, "version", "kept",
         "kept: version match for express 4.16.0 in 4.16.0..4.18.2; sev=MEDIUM, kev=0"),
    ]

    bodies: list[str] = []

    def rec(url, body, headers):
        bodies.append(json.dumps(body))
        return _wrapper(json.dumps(DECISION))

    def _gate_from_last_body() -> list:
        payload = json.loads(bodies[-1])
        user = payload["messages"][1]["content"]
        return json.loads(user[len("JSON:"):])["gate"]["probes_allowed"]

    site_safe = _seed(home, "demo-safe", "safe", fps, findings)
    assert agent.run_hunt(site_safe, transport=rec) == 0
    capsys.readouterr()
    assert _gate_from_last_body() == []

    site_full = _seed(home, "demo-full", "full", fps, findings)
    assert agent.run_hunt(site_full, transport=rec) == 0
    capsys.readouterr()
    assert _gate_from_last_body() == ["version_probe", "header_probe", "path_probe"]

    # malformed permission -> DENY: exit 2, pinned line, ONE audit denied row,
    # zero NEW agent_runs rows, transport never invoked
    _seed(home, "demo-yolo", "yolo", fps, findings)
    rows_before = _agent_runs(home)
    calls = {"n": 0}

    def not_called(url, body, headers):
        calls["n"] += 1
        raise AssertionError("transport must not be invoked on gate DENY")

    site_yolo = {"url": "http://demo-yolo.test/", "name": "demo-yolo",
                 "permission": "yolo"}
    assert agent.run_hunt(site_yolo, transport=not_called) == 2
    captured = capsys.readouterr()
    assert "GATE DENY demo-yolo" in captured.out
    assert calls["n"] == 0
    assert _agent_runs(home) == rows_before  # DENY attempt added zero rows
    conn = _db(home)
    denied = conn.execute(
        "SELECT action, result FROM audit_log "
        "WHERE action = 'hunt' AND result = 'denied'"
    ).fetchall()
    conn.close()
    assert len(denied) == 1


# ----------------------------------------------------------------------- 6
def test_hunt_no_fingerprints(home, capsys):
    site = _seed(
        home, "demo-empty", "safe",
        fingerprints=[],
        findings=[
            ("CVE-2020-1", "zeta", "1.0", "npm", "zeta", "", "",
             "LOW", None, 0, "keyword", "kept", "kept: keyword match"),
        ],
    )

    def not_called(url, body, headers):
        raise AssertionError("transport must not be invoked without fingerprints")

    assert agent.run_hunt(site, transport=not_called) == 1
    out = capsys.readouterr().out
    assert "NO FINGERPRINTS for demo-empty" in out


# ----------------------------------------------------------------------- 7
def test_real_transport_shape():
    """The real urllib transport, exercised ONLY against a 127.0.0.1 fake."""
    from cve_hunter.agent import LLMError, real_transport

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 (http.server API)
            n = int(self.headers.get("Content-Length", 0))
            _ = self.rfile.read(n)
            if self.path.endswith("/chat/completions"):
                payload = json.dumps(
                    {"choices": [{"message": {"content": "ok-content"}}]}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                body = b"{}"
                self.send_response(500)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, *args):  # silence request logging
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}/v1"
        body = {"model": "m", "messages": []}
        headers = {"Authorization": "Bearer k", "Content-Type": "application/json"}

        resp = real_transport(base + "/chat/completions", body, headers)
        assert resp == {"choices": [{"message": {"content": "ok-content"}}]}

        with pytest.raises(LLMError):
            real_transport(base + "/boom", body, headers)
    finally:
        server.shutdown()
        server.server_close()
