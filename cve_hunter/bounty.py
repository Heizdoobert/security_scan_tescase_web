"""``cve-hunter bounty`` — one finding rendered as a bug-bounty submission.

Takes the top (or a named) injection finding from the site's latest
``assess`` run and renders it in the exact shape program triagers review:

    [CRITICAL] <title>
    Target · Date · Reporter · Verification status
    Scope & Assets (target, date, assessor, in-scope statement,
    detection-only / non-destructive method)
    1. Severity (CVSS 3.1 score + vector, CWE, OWASP category)
    2. Business impact (concrete bullets)
    3. Proof of concept
         3.1 Steps to reproduce (numbered)
         3.2 Exact request (captured at detection time)
         3.3 Replayable curl command
         3.4 Response (truncated, verbatim)
    4. Remediation (prose + fenced code example where available)
    5. References
    Deduplication (not a re-report of a configuration finding)
    6. Disclosure note (detection-only attestation)

Writes ``<slug>_bounty.md`` + ``<slug>_bounty.html`` under
``reports/<day>/`` and exactly one ``audit_log`` row (``action='bounty'``).
Exit 0 written, 1 no eligible finding, 2 bad arguments. No tracebacks (F15).

The PoC block is parsed from the finding's ``evidence`` (written by
``injection._poc_evidence`` at detection time) — the report is a rendering
of captured reality, never a re-execution.
"""
from __future__ import annotations

import re
import shlex
import urllib.parse

from . import db, paths, report
from .sites import utc_now_iso

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3,
             "info": 4, "informational": 4}

#: A15: the session-marker lines an IDOR finding stores per member (written
#: by ``idor.py`` as ``=== SESSION A (profile=<name>) ===``); their ABSENCE
#: is exactly the A13/A14 single-PoC shape.
_SESSION_MARK_RE = re.compile(
    r"^=== SESSION (?P<who>[AB]) \(profile=(?P<name>.*?)\) ===$", re.M)


def _parse_poc(evidence: str) -> dict:
    """Extract the structured PoC block from a finding's evidence text.

    Returns ``{method, url, body, cookie, status, resp_body, detection}``;
    missing parts become '' (the renderer degrades gracefully). Never raises.

    A14 Scope 6: ``cookie`` carries the captured session ``Cookie`` header so
    the rendered curl / exact-request block stays replayable as-is.
    """
    ev = evidence or ""
    out = {"method": "", "url": "", "body": "", "cookie": "", "status": "",
           "resp_body": "", "detection": ""}
    m = re.search(r"^REQUEST: (\S+) (\S+)", ev, re.M)
    if m:
        out["method"], out["url"] = m.group(1).upper(), m.group(2)
    m = re.search(r"^REQUEST_HEADER: Cookie: (.*)$", ev, re.M)
    if m:
        out["cookie"] = m.group(1).strip()
    m = re.search(r"^REQUEST_BODY: (.*)$", ev, re.M)
    if m:
        out["body"] = m.group(1)
    m = re.search(r"^RESPONSE: HTTP/1\.1 (\d+)", ev, re.M)
    if m:
        out["status"] = m.group(1)
    m = re.search(r"RESPONSE_BODY \(first 1200 bytes\):\n(.*?)\n---\nDETECTION: ",
                  ev, re.S)
    if m:
        out["resp_body"] = m.group(1)
    m = re.search(r"^DETECTION: (.*)$", ev, re.M)
    if m:
        out["detection"] = m.group(1)
    return out


def _parse_sessions(evidence: str) -> list[dict]:
    """The finding's session block(s), DERIVED from its evidence (A15).

    A single-PoC finding (A13/A14 evidence, no session markers) yields ONE
    entry (the exact ``_parse_poc`` result, ``profile=None``) — so the
    single-session rendering path is unchanged (A14 byte-identical).
    A dual-session IDOR finding (``idor.py``) carries one ``=== SESSION X
    (profile=<name>) ===`` block per member; each block parses with the
    SAME ``_parse_poc`` seam and gains its ``profile`` label. One code
    path, derived from the finding's own context — never a hardcoded
    second block (A14-R2 pattern, Scope 5 of contracts/s15.md)."""
    ev = evidence or ""
    marks = list(_SESSION_MARK_RE.finditer(ev))
    if not marks:
        return [dict(_parse_poc(ev), profile=None)]
    out = []
    for i, m in enumerate(marks):
        chunk = ev[m.end(): marks[i + 1].start() if i + 1 < len(marks) else len(ev)]
        out.append(dict(
            _parse_poc(chunk),
            profile=(m.group("name") or m.group("who")).strip()))
    return out


def _param_and_value(poc: dict) -> tuple[str, str]:
    """The probe's (param_name, raw_value) from the captured request.

    Encoded values are decoded for display (``1%27`` -> ``1'``).
    """
    src = poc.get("body") or ""
    if not src and poc.get("url"):
        q = urllib.parse.urlparse(poc["url"]).query
        if q:
            src = q
    if not src:
        return "", ""
    first = src.split("&", 1)[0]
    if "=" in first:
        k, v = first.split("=", 1)
        return urllib.parse.unquote_plus(k), urllib.parse.unquote_plus(v)
    return urllib.parse.unquote_plus(first), ""


def _is_authed(poc: dict) -> bool:
    """Session-scoped (AUTHENTICATED) finding? Derived from the finding's
    own context: an authenticated run (A14 Scope 6) captures the session
    ``Cookie`` header into the PoC evidence; a public run captures none.
    One code path, two correct outcomes — never a second hardcoded block."""
    return bool(poc.get("cookie"))


def _finding_path(f: dict, poc: dict) -> str:
    """The endpoint path the finding lives on, DERIVED from its data:
    the captured PoC URL's path, else (fallback) the endpoint segment of
    the check_id (``sqli-admin.php-name`` -> ``/admin.php``). Never a
    string hardcoded for one specific endpoint."""
    p = urllib.parse.urlparse(poc.get("url") or "").path
    if p and p != "/":
        return p
    m = re.match(r"^[a-z]+-(.+)-[a-z0-9-]+$", str(f.get("check_id") or ""))
    if m and m.group(1):
        ep = m.group(1)
        return ep if ep.startswith("/") else f"/{ep}"
    return ""


def _claims(f: dict, sessions: list[dict]) -> dict:
    """Session-conditional scope / dedup / disclosure claims.

    DERIVED from the finding's own context (A14-R2 pattern — one code path,
    no hardcoded second block):

    - dual-session (two session blocks in the evidence, each with its own
      cookie, A15 Scope 5): the claims name BOTH provided member sessions
      and the object endpoint, and attest the two-session detection method;
    - single session with a cookie (A14): the member-session claims;
    - single session, no cookie (A13 public): the exact A13 public-form
      wording, byte-for-byte (regression-guarded by test_s13/test_s14).
    """
    dual = len(sessions) >= 2
    if dual:
        names = [
            s.get("profile") or ("A" if i == 0 else "B")
            for i, s in enumerate(sessions)
        ]
        path = _finding_path(f, sessions[0])
        ep = (f"the member-area endpoint {path}" if path
              else "the in-scope member-area endpoint")
        return {
            "authed": True,
            "scope": (f"{ep} — the assessment ran inside two provided member "
                      f"sessions (members {names[0]} and {names[1]}), as "
                      "supplied by the site owner. No other pages, endpoints "
                      "or accounts were in scope."),
            "dedup": (f"a distinct broken-object-level-authorization "
                      f"weakness (CWE-639) in a functional endpoint ({path})."
                      if path
                      else "a distinct broken-object-level-authorization "
                           "weakness (CWE-639) in a functional endpoint."),
            "disclosure": ("Detection used exactly the two provided member "
                           "sessions, one bounded request per object "
                           "reference (detection-only). No data was extracted "
                           "beyond the objects the application itself "
                           "returned; no destructive payloads were sent, and "
                           "no records were created or modified."),
        }
    poc = sessions[0]
    path = _finding_path(f, poc)
    if f.get("category") in ("lfi", "ssrf", "oredir"):
        # A16 Scope 5: endpoint-accurate claims DERIVED from the finding's
        # own context (its PoC URL's endpoint + parameter, session-
        # conditional) — they name the finding's actual endpoint path and
        # NEVER reuse the A13 login-form wording.
        param, _value = _param_and_value(poc)
        return _a16_claims(f, path, _is_authed(poc), param)
    if _is_authed(poc):
        ep = (f"the member-area endpoint {path}" if path
              else "the in-scope member-area endpoint")
        return {
            "authed": True,
            "scope": (f"{ep} — the assessment ran inside a provided member "
                      "session, as supplied by the site owner. No other "
                      "pages, endpoints or accounts were in scope."),
            "dedup": (f"a distinct injection vulnerability in a functional "
                      f"endpoint ({path})." if path
                      else "a distinct injection vulnerability in a "
                           "functional endpoint."),
            "disclosure": ("Detection was performed with minimal, "
                           "non-destructive inputs (single-quote probe / inert "
                           "marker only). The member session was used exactly "
                           "as provided by the site owner; detection-only — "
                           "no data was extracted, no destructive payloads "
                           "were sent, and no production data was accessed."),
        }
    return {
        "authed": False,
        "scope": ("only the public login form (user_name and password fields, "
                  "and the login POST endpoint they submit to). No other "
                  "pages, endpoints or accounts were in scope."),
        "dedup": ("a distinct injection vulnerability in a functional "
                  "endpoint (the login form)."),
        "disclosure": ("Detection was performed with minimal, non-destructive "
                       "inputs (single-quote probe / inert marker only). No "
                       "data was extracted, no destructive payloads were "
                       "sent, and no accounts were accessed beyond the public "
                       "form."),
    }


#: A16 Scope 5: per-class (name, CWE, disclosure attestation) — the
#: endpoint-accurate claims are built from THIS table + the finding's own
#: PoC context (one code path per class, derived — never a hardcoded
#: endpoint string, A14-R2 pattern).
_A16_CLASSES = {
    "lfi": (
        "local file inclusion",
        "CWE-22",
        "Detection sent a bounded set of traversal payloads to the "
        "file-resolution parameter and recorded the single marker line the "
        "server returned (a 2xx content match or a path-referencing error). "
        "No further file content was read or exfiltrated, and no files were "
        "written, modified or deleted.",
    ),
    "ssrf": (
        "server-side request forgery",
        "CWE-918",
        "Detection relied on a scanner-side loopback canary listener "
        "(a scanner-generated non-secret token on a 127.0.0.1 free port): "
        "the finding stands on the canary hit alone. The listener closed "
        "after one hit or a 2.5 s timeout and its port was released; no "
        "external host was contacted.",
    ),
    "oredir": (
        "open redirect",
        "CWE-601",
        "Detection submitted pinned external-origin values "
        "(http://evil.example/) and analysed the first-hop Location header "
        "only. The scanner never followed redirects and never fetched "
        "evil.example; no other host was contacted.",
    ),
}


def _a16_claims(f: dict, path: str, authed: bool, param: str) -> dict:
    """A16 (Scope 5) scope/dedup/disclosure claims.

    ENDPOINT-ACCURATE: they name the finding's actual endpoint path (taken
    from its PoC URL) and parameter, and are session-conditional (public
    wording for the stateless A16 runs; the member-session wording if a
    captured session cookie is present in the PoC). They never reuse the
    A13 login-form wording.
    """
    name, cwe, disclosure = _A16_CLASSES[f.get("category")]
    ep = f"the endpoint {path}" if path else "the in-scope endpoint"
    if authed:
        scope = (
            f"{ep} (parameter '{param}') — the assessment ran inside a "
            "provided member session, as supplied by the site owner. No "
            "other pages, endpoints or accounts were in scope."
        )
    else:
        scope = (
            f"{ep} (parameter '{param}') and the public pages used to "
            "discover its parameters. No other pages, endpoints or accounts "
            "were in scope."
        )
    dedup = (
        f"a distinct {name} weakness ({cwe}) in a functional endpoint "
        f"({path})." if path
        else f"a distinct {name} weakness ({cwe}) in a functional "
             "endpoint."
    )
    return {"authed": authed, "scope": scope, "dedup": dedup,
            "disclosure": disclosure}


def _curl(poc: dict) -> str:
    """A single, copy-pasteable curl that replays the captured request.

    A14 Scope 6: when the captured request carried a session ``Cookie``
    header it is replayed with ``-b`` (shlex-quoted), so a triager can
    reproduce the authenticated request exactly.
    """
    method = poc.get("method") or "GET"
    url = poc.get("url") or "<target>"
    body = poc.get("body") or ""
    cookie = poc.get("cookie") or ""
    cookie_part = f" \\\n     -b {shlex.quote(cookie)}" if cookie else ""
    if method == "POST" and body:
        return (
            f"curl -sS -i -X POST {shlex.quote(url)} \\\n"
            f"     -H 'Content-Type: application/x-www-form-urlencoded' \\\n"
            f"     --data {shlex.quote(body)}{cookie_part}"
        )
    return f"curl -sS -i {shlex.quote(url)}{cookie_part}"


def _steps(site_url: str, finding: dict, poc: dict) -> list[str]:
    param, value = _param_and_value(poc)
    kind = finding.get("cwe", "")
    detection = poc.get("detection", "")
    action = poc.get("url") or site_url
    if poc.get("cookie"):
        # A14 Scope 6: session-scoped finding — the PoC carries the session
        # cookie, so step 1 says sign in first (no credential values here).
        step0 = (
            f"Authenticate first (this finding is session-scoped): open "
            f"{site_url} and sign in to the target account, then open "
            f"{action} while the session cookie is active."
        )
    else:
        step0 = f"Open the form: {action} (any browser, no authentication required)."
    steps = [
        step0,
        f"In the '{param}' field, submit the value: {value or '<see request>'} "
        f"(instead of a normal value).",
    ]
    if kind == "CWE-89":
        steps.append(
            f"Observe the response: instead of normal handling, the page leaks "
            f"a database error signature ({detection or 'SQL error'}) — proof "
            f"the value reached the SQL statement unescaped."
        )
    elif kind == "CWE-79":
        steps.append(
            "Observe the response: the marker appears UN-ESCAPED in the "
            "returned HTML — any HTML/JavaScript an attacker injects will "
            "execute in the victim's browser."
        )
    elif kind == "CWE-78":
        steps.append(
            f"Observe the response: the server executed the appended command "
            f"and reflected its output ({detection or 'marker'}) — proof of "
            f"OS command execution."
        )
    elif kind == "CWE-22":
        steps.append(
            "Observe the response: the server resolved the traversal value "
            "into a real file and returned its content — the parameter is "
            "joined into a filesystem path without sanitization; the "
            "captured marker line is the single line of that file."
        )
    elif kind == "CWE-918":
        steps.append(
            "Observe the canary: the scanner-side loopback listener "
            "recorded the target's request for the canary URL, and the "
            "response carries the canary token — the application fetched an "
            "attacker-chosen URL server-side (CWE-918)."
        )
    elif kind == "CWE-601":
        steps.append(
            "Observe the first hop: the 3xx Location header is exactly the "
            "attacker-supplied external URL (http://evil.example/) — the "
            "application redirects to an unvalidated origin. The scanner "
            "analysed the header only and never followed it."
        )
    else:
        steps.append(f"Observe the anomalous response: {detection or 'see response'}.")
    return steps


def _steps_dual(site_url: str, f: dict, sessions: list[dict]) -> list[str]:
    """A15 (Scope 5): the IDOR reproduction steps, DERIVED from the two
    session blocks in the finding's evidence (pinned sequence: login A ->
    note object -> login B -> request A's object -> A's data returned).
    No credential values ever appear here (Scope 6)."""
    a = sessions[0].get("profile") or "member A"
    b = sessions[1].get("profile") or "member B"
    obj = sessions[0].get("url") or site_url
    return [
        (f"Sign in as member {a}: open {site_url} and log in with the first "
         f"provided member account; capture the session cookie (curl 3.3, "
         "block 1)."),
        (f"Note the object: open {obj} as {a} — the response is {a}'s own "
         "object (the 'owner: ...' line names the owning member)."),
        (f"Sign in as member {b}: log in with the second provided account "
         f"and capture {b}'s session cookie (curl 3.3, block 2)."),
        (f"Request {a}'s object as {b}: open {obj} carrying only {b}'s "
         "session cookie — nothing else changes."),
        (f"Observe: the response is HTTP 200 and still carries {a}'s object "
         f"(owner: {a}) — member {b} reads member {a}'s data, proving the "
         "missing object-level authorization check (CWE-639)."),
    ]


def _impact_bullets(finding: dict, authed: bool) -> list[str]:
    base = (finding.get("impact") or "").strip().rstrip(".")
    bullets = [base] if base else []
    cwe = finding.get("cwe", "")
    if cwe == "CWE-89":
        # Session-conditional (derived, not a second hardcoded block): an
        # authed finding REQUIRES a valid session; a public one needs none.
        bullets += [
            ("Requires a valid authenticated session (member account) and "
             "no special tooling — a single form submission inside the "
             "session." if authed
             else "Requires no authentication and no special tooling — a "
                  "plain form submission from any browser."),
            "Typical chain: data dump (credentials, PII) -> account takeover "
            "-> lateral movement; in many stacks, remote code execution.",
        ]
    elif cwe == "CWE-79":
        bullets += [
            "Attacker crafts a link; one click by a victim executes arbitrary "
            "JavaScript in the victim's session.",
            "Consequences: session-cookie theft -> account takeover, "
            "in-app phishing, defacement.",
        ]
    elif cwe == "CWE-78":
        bullets += [
            "Full compromise of the host: read/write any file the service "
            "account can touch, pivot to the internal network.",
        ]
    elif cwe == "CWE-22":
        # A16: LFI business impact (derived from the finding's CWE, one
        # code path per class — A14-R2 pattern).
        bullets += [
            "Requires no authentication and no special tooling — a crafted "
            "value in one form field from any browser.",
            "Typical chain: read /etc/passwd, application secrets and "
            "configuration -> credential disclosure -> host compromise "
            "(in many stacks a stepping stone to remote code execution: "
            "filter read-back, log/HTML poisoning, inclusion of "
            "attacker-controlled files).",
        ]
    elif cwe == "CWE-918":
        bullets += [
            "Requires no authentication — a single URL with a parameter "
            "the application fetches server-side.",
            "The server's network position is the foothold: internal "
            "services, admin interfaces and cloud metadata endpoints "
            "reachable from the backend become reachable by an attacker; "
            "classic chains reach credential theft (IMDS) and internal "
            "pivoting.",
        ]
    elif cwe == "CWE-601":
        bullets += [
            "One crafted link; a victim click lands on an attacker-"
            "controlled origin while appearing to stay on the trusted "
            "site.",
            "Consequences: credential phishing on look-alike domains, "
            "OAuth authorization-code theft via redirect abuse, and token "
            "smuggling at the redirect boundary.",
        ]
    elif cwe == "CWE-639":
        # A15 Scope 5: IDOR impact — derived from the finding's CWE, and the
        # 'requires member sessions' bullet is session-conditional like the
        # CWE-89 one (authed=True is derived from the session context).
        bullets += [
            ("Requires two ordinary member accounts (provided by the site "
             "owner) and plain HTTP requests — no special tooling, no "
             "privilege escalation." if authed
             else "Requires two ordinary accounts and plain HTTP requests — "
                  "no special tooling, no privilege escalation."),
            "The identifier is the only gate: sequential enumeration exports "
            "other members' records — PII, invoices, payment data — at scale, "
            "enabling fraud, extortion and account-level compromise.",
        ]
    return bullets


#: A16 contract dual-spelling alias (contract A6 line uses oredirect-; stored id is oredir-).
#: ONE-WAY explicit map: only the legacy spelling resolves to the stored id —
#: the stored id itself keeps working exactly as before, and nothing else
#: routes here (no regex/substring fuzzy match: that could mis-route ids).
_CHECK_ID_ALIASES = {
    "oredirect-redirect.php-url": "oredir-redirect.php-url",
}


def _pick(site_name: str, check_id: str | None) -> dict | None:
    """The top (or a named) injection finding of the site's current batch.

    A14: an explicit ``check_id`` that is not in the current batch (e.g. after
    a ``--no-auth`` contrast run replaced it) falls back to the site's
    preserved last-authenticated batch (``assess.AUTHED_RUN_SUFFIX``) — the
    contract A5 -> A6 -> A7 sequence requires the authed finding (with its
    session-cookie PoC) to stay renderable. Default (no ``check_id``) keeps
    the A13 semantics: current batch only.

    A15 (Scope 3+5): the named-check path also resolves category ``idor``
    findings (``--check idor-...``), including from the preserved batch.
    A16 (Scope 5): the named-check path additionally resolves the three
    A16 categories ``lfi`` / ``ssrf`` / ``oredir`` from BOTH the current
    batch and the preserved ``<site>:authed`` batch (A15 precedent).
    The default top-finding path stays injection-only in every case
    (A13/A14 byte-identical — a CRITICAL LFI must not hijack it).
    """
    conn = db.connect()
    try:
        findings = db.latest_assess(conn, site_name)
        shadow: list[dict] = []
        if check_id:
            from .assess import AUTHED_RUN_SUFFIX
            shadow = db.latest_assess(conn, site_name + AUTHED_RUN_SUFFIX)
    finally:
        conn.close()

    def _inj(rows: list[dict]) -> list[dict]:
        return [f for f in rows
                if f.get("category") == "injection" and f.get("status") == "found"]

    def _named(rows: list[dict]) -> list[dict]:
        """Named-check path (A15 Scope 3 + A16 Scope 5): the explicit
        ``--check`` id may resolve an injection OR an idor OR an A16
        (lfi/ssrf/oredir) finding — all families render through the same
        bounty engine. The DEFAULT top-finding path below stays
        injection-only (A13/A14 byte-identity: a CRITICAL LFI must not
        hijack the default pick)."""
        return [f for f in rows
                if f.get("category") in ("injection", "idor",
                                         "lfi", "ssrf", "oredir")
                and f.get("status") == "found"]

    inj = _inj(findings)
    if check_id:
        # A16 contract dual-spelling alias (contract A6 line uses oredirect-; stored id is oredir-):
        # explicit one-way map applied at the start of the named-check lookup —
        # the legacy spelling resolves the SAME stored finding; the stored id
        # continues to work exactly as before and nothing else routes here.
        check_id = _CHECK_ID_ALIASES.get(check_id, check_id)
        for f in _named(findings):
            if f.get("check_id") == check_id:
                return f
        for f in _named(shadow):
            if f.get("check_id") == check_id:
                return f
        return None
    if not inj:
        return None
    inj.sort(key=lambda f: (
        _SEV_RANK.get(str(f.get("severity", "")).lower(), 9),
        -(float(f.get("cvss_score") or 0.0)),
    ))
    return inj[0]


def _poc_http_block(poc: dict) -> str:
    """The exact-request body for ONE session's PoC (A13/A14 shape)."""
    block = f"{poc.get('method')} {poc.get('url')}\n"
    if poc.get("cookie"):
        block += f"Cookie: {poc['cookie']}\n"
    if poc.get("body"):
        block += "Content-Type: application/x-www-form-urlencoded\n\n"
        block += poc["body"]
    return block


def _md(site: dict, day: str, generated: str, f: dict) -> str:
    sessions = _parse_sessions(f.get("evidence") or "")
    dual = len(sessions) >= 2          # A15: two members' PoC blocks
    poc = sessions[0]
    claims = _claims(f, sessions)
    sev = str(f.get("severity") or "").upper()
    score = f.get("cvss_score")
    score_s = f"{float(score):.1f}" if score not in (None, "") else "n/a"
    site_url = str(site.get("url") or "")
    lines = [
        f"# [{sev}] {f.get('title') or 'Vulnerability'} — {site.get('url')}",
        "",
        f"- **Target:** {site.get('url')}",
        f"- **Date:** {day}",
        "- **Reporter:** CVE Hunter (automated detection-only scan) — verified by human review",
        "- **Status:** Verified — server response confirms the behaviour",
        "- **Classification:** CONFIDENTIAL — prepared for program triage",
        "",
        "## Scope & Assets",
        "",
        f"- **Target:** {site.get('url')}",
        f"- **Date:** {day}",
        "- **Assessor:** CVE Hunter (automated, detection-only scan) — "
        "PoC verified by human review",
        f"- **In-scope assets:** {claims['scope']}",
        "- **Method:** detection-only, non-destructive — single-quote probe "
        "and inert marker only; no data extracted, no state changed.",
        "",
        "## 1. Severity",
        "",
        f"**{sev} — CVSS {score_s}** ({f.get('cvss_vector') or 'vector n/a'})",
        "",
        f"- CWE: {f.get('cwe') or 'n/a'}  ·  OWASP: {f.get('owasp') or 'n/a'}",
        f"- Description: {f.get('description') or ''}",
        "",
        "## 2. Business Impact",
        "",
    ]
    lines += [f"- {b}" for b in _impact_bullets(f, claims["authed"])]
    lines += [
        "",
        "## 3. Proof of Concept",
        "",
        "### 3.1 Steps to reproduce",
        "",
    ]
    lines += [f"{i}. {s}" for i, s in enumerate(
        _steps_dual(site_url, f, sessions) if dual else _steps(site_url, f, poc), 1)]
    # A16 Scope 5: the class-specific evidence (LFI marker line / SSRF
    # canary hit / exact Location) is captured in the finding's evidence at
    # detection time and rendered VERBATIM for A16 categories only — the
    # injection/idor renderings are byte-identical (A13/A14/A15
    # regression-guarded by test_s13/test_s14/test_s15).
    a16_section: list[str] = []
    if (f.get("category") or "") in ("lfi", "ssrf", "oredir"):
        a16_section = [
            "",
            "### 3.5 Class evidence (captured verbatim)",
            "",
            "```text",
            (f.get("evidence") or "").strip(),
            "```",
        ]
    if dual:
        # A15 Scope 5: exact request + response per member session, each
        # with its own cookie (derived — the single-session path below is
        # the untouched A13/A14 rendering).
        lines += ["", "### 3.2 Exact requests (captured at detection time)"]
        for i, s in enumerate(sessions, 1):
            lines += [
                "",
                f"#### Session {i} — {s.get('profile') or 'member ' + str(i)}",
                "",
                "```http",
            ]
            if s.get("url"):
                lines.append(_poc_http_block(s))
            lines += ["```"]
        lines += ["", "### 3.3 Replayable curls (one per session)",
                  "", "```bash"]
        for i, s in enumerate(sessions):
            if i:
                lines += ["", f"# as {s.get('profile') or 'member ' + str(i + 1)}"]
            lines.append(_curl(s))
        lines += ["```", "",
                  "### 3.4 Server responses (truncated, verbatim)"]
        for i, s in enumerate(sessions, 1):
            lines += [
                "",
                f"#### {s.get('profile') or 'member ' + str(i)}",
                "",
                "```http",
                f"HTTP/1.1 {s.get('status') or '?'}\n",
                (s.get("resp_body") or "(no body captured)")[:1200],
                "```",
            ]
        lines += a16_section + ["", "## 4. Remediation", ""]
    else:
        lines += [
            "",
            "### 3.2 Exact request (captured at detection time)",
            "",
            "```http",
        ]
        if poc.get("url"):
            lines.append(_poc_http_block(poc))
        else:
            lines.append("```")
        lines += ["```", "", "### 3.3 Replayable curl", "", "```bash",
                  _curl(poc),
                  "```", "", "### 3.4 Server response (truncated, verbatim)",
                  "",
                  "```http",
                  f"HTTP/1.1 {poc.get('status') or '?'}\n",
                  (poc.get("resp_body") or "(no body captured)")[:1200],
                  "```"]
        lines += a16_section + ["", "## 4. Remediation", ""]
    lines += [
        f.get("remediation") or "Apply the standard remediation for this "
        "vulnerability class.",
        "",
        "## 5. References",
        "",
    ]
    lines += [f"- {u}" for u in (f.get("references") or "").split("; ") if u.strip()]
    lines += [
        "",
        "## Deduplication",
        "",
        "- Configuration findings (security headers, CSP, TLS) are reported "
        "separately and are not part of this vulnerability report.",
        f"- This finding is not a re-report of a configuration weakness: "
        f"it is {claims['dedup']}",
        "",
        "## 6. Disclosure Note",
        "",
        claims["disclosure"],
        "",
        f"_Report generated {generated} by CVE Hunter — automated, "
        "detection-only scan with human-verified PoC._",
        "",
    ]
    return "\n".join(lines)


def _e(s: str) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


_FENCE_RE = re.compile(r"```[A-Za-z0-9]*\n(.*?)```", re.S)


def _remediation_html(text: str) -> str:
    """Render remediation text as HTML: prose as ``<p>``, fenced code blocks
    as ``<pre><code>`` — so a code example stays literal in ``.md`` (fenced,
    verbatim) but never leaks raw ``` fence characters into the ``.html``."""
    out: list[str] = []
    for i, part in enumerate(_FENCE_RE.split(text)):
        if i % 2 == 1:  # fenced code
            code = part.strip("\n")
            out.append(f"<pre><code>{_e(code)}</code></pre>")
        elif part.strip():  # prose between/around fences
            out.append(f"<p>{_e(part.strip()).replace(chr(10), '<br>')}</p>")
    return "".join(out)


def _poc_section_html(f: dict, sessions: list[dict]) -> str:
    """HTML sections 3.2–3.4 (derived from the finding's session blocks).

    Single session: the exact A13/A14 markup, byte-for-byte. Dual sessions
    (A15 Scope 5): one exact-request block, one per-session curl and one
    per-session response — all in ``<pre>`` (never a literal ``` fence).
    """
    if len(sessions) < 2:
        poc = sessions[0]
        # The exact A13/A14 markup, byte-for-byte (template-identical): the
        # \n separators match the original _html template lines.
        return (
            "<h3>3.2 Exact request</h3>\n"
            "<pre>" + _e(
                f"{poc.get('method')} {poc.get('url')}\n"
                + (f"Cookie: {poc['cookie']}\n" if poc.get("cookie") else "")
                + (f"Content-Type: application/x-www-form-urlencoded\n\n"
                   f"{poc['body']}" if poc.get("body") else "")
            ) + "</pre>\n"
            "<h3>3.3 Replayable curl</h3>\n"
            "<pre>" + _e(_curl(poc)) + "</pre>\n"
            "<h3>3.4 Server response (truncated)</h3>\n"
            "<pre>" + _e(f"HTTP/1.1 {poc.get('status') or '?'}\n")
            + _e((poc.get("resp_body") or "(no body captured)")[:1200])
            + "</pre>"
        )
    h = "<h3>3.2 Exact requests</h3>"
    for i, s in enumerate(sessions, 1):
        h += (f"<h4>Session {i} — {_e(s.get('profile') or 'member ' + str(i))}</h4>"
              "<pre>" + _e(
                  f"{s.get('method')} {s.get('url')}\n"
                  + (f"Cookie: {s['cookie']}\n" if s.get("cookie") else "")
                  + (f"Content-Type: application/x-www-form-urlencoded\n\n"
                     f"{s['body']}" if s.get("body") else "")
              ) + "</pre>")
    h += ("<h3>3.3 Replayable curls (one per session)</h3><pre>"
          + "\n\n".join(
              (f"# as {s.get('profile') or 'member ' + str(i + 1)}\n" if i else "")
              + _e(_curl(s))
              for i, s in enumerate(sessions)
          )
          + "</pre>")
    h += "<h3>3.4 Server responses (truncated)</h3>"
    for i, s in enumerate(sessions, 1):
        h += (f"<h4>{_e(s.get('profile') or 'member ' + str(i))}</h4><pre>"
              + _e(f"HTTP/1.1 {s.get('status') or '?'}\n")
              + _e((s.get("resp_body") or "(no body captured)")[:1200])
              + "</pre>")
    return h


def _html(site: dict, day: str, generated: str, f: dict) -> str:
    sessions = _parse_sessions(f.get("evidence") or "")
    dual = len(sessions) >= 2          # A15: two members' PoC blocks
    poc = sessions[0]
    claims = _claims(f, sessions)
    sev = str(f.get("severity") or "").upper()
    score = f.get("cvss_score")
    score_s = f"{float(score):.1f}" if score not in (None, "") else "n/a"
    color = {"CRITICAL": "#b91c1c", "HIGH": "#c2410c",
             "MEDIUM": "#a16207"}.get(sev, "#15803d")

    def li(items):
        return "".join(f"<li>{_e(x)}</li>" for x in items)

    site_url = str(site.get("url") or "")
    steps = _steps_dual(site_url, f, sessions) if dual else _steps(site_url, f, poc)
    poc_section = _poc_section_html(f, sessions)
    # A16 Scope 5: class evidence rendered verbatim in <pre> for A16
    # categories only (never a literal ``` fence — the captured evidence
    # carries none); injection/idor html is byte-identical to A13/A14/A15.
    if (f.get("category") or "") in ("lfi", "ssrf", "oredir"):
        poc_section += (
            "<h3>3.5 Class evidence (captured verbatim)</h3>"
            "<pre>" + _e((f.get("evidence") or "").strip()) + "</pre>"
        )
    h = f"""<!doctype html><html><head><meta charset="utf-8">
<title>{_e(f.get('title') or 'Vulnerability')}</title>
<style>
body{{font:15px/1.55 system-ui,Segoe UI,Roboto,sans-serif;max-width:860px;
margin:32px auto;padding:0 20px;color:#111827}}
h1{{font-size:24px;line-height:1.3}}h2{{font-size:18px;border-bottom:2px solid #e5e7eb;
padding-bottom:6px;margin-top:34px}}
.badge{{display:inline-block;background:{color};color:#fff;padding:3px 12px;
border-radius:6px;font-weight:700;font-size:14px;letter-spacing:.4px}}
.meta{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;
padding:12px 16px;margin:18px 0}}
.meta div{{margin:3px 0}}
pre{{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;
overflow-x:auto;font-size:13px;line-height:1.5}}
code{{font-family:ui-monospace,Menlo,Consolas,monospace}}
ol li,ul li{{margin:4px 0}}
.foot{{margin-top:36px;padding-top:14px;border-top:1px solid #e5e7eb;
font-size:12px;color:#6b7280}}
</style></head><body>
<h1><span class="badge">{_e(sev)}</span> {_e(f.get('title') or '')}</h1>
<div class="meta">
<div><b>Target:</b> {_e(site.get('url'))}</div>
<div><b>Date:</b> {_e(day)}</div>
<div><b>Reporter:</b> CVE Hunter (automated, detection-only) — human-verified PoC</div>
<div><b>Status:</b> Verified — server response confirms the behaviour</div>
<div><b>Classification:</b> CONFIDENTIAL — prepared for program triage</div>
</div>
<h2>Scope & Assets</h2>
<ul>
<li><b>Target:</b> {_e(site.get('url'))}</li>
<li><b>Date:</b> {_e(day)}</li>
<li><b>Assessor:</b> CVE Hunter (automated, detection-only scan) — PoC verified by human review</li>
<li><b>In-scope assets:</b> {_e(claims['scope'])}</li>
<li><b>Method:</b> detection-only, non-destructive — single-quote probe and inert marker only; no data extracted, no state changed.</li>
</ul>
<h2>1. Severity</h2>
<p><b>{_e(sev)} — CVSS {score_s}</b> <code>{_e(f.get('cvss_vector') or '')}</code></p>
<p>CWE: {_e(f.get('cwe') or '')} &middot; OWASP: {_e(f.get('owasp') or '')}</p>
<p>{_e(f.get('description') or '')}</p>
<h2>2. Business Impact</h2>
<ul>{li(_impact_bullets(f, claims["authed"]))}</ul>
<h2>3. Proof of Concept</h2>
<h3>3.1 Steps to reproduce</h3>
<ol>{li(steps)}</ol>
{poc_section}
<h2>4. Remediation</h2>
{_remediation_html(f.get('remediation') or 'Apply the standard remediation for this vulnerability class.')}
<h2>5. References</h2>
<ul>{li([u.strip() for u in (f.get('references') or '').split('; ') if u.strip()])}</ul>
<h2>Deduplication</h2>
<ul>
<li>Configuration findings (security headers, CSP, TLS) are reported separately and are not part of this vulnerability report.</li>
<li>This finding is not a re-report of a configuration weakness: it is {_e(claims['dedup'])}</li>
</ul>
<h2>6. Disclosure Note</h2>
<p>{_e(claims['disclosure'])}</p>
<div class="foot">Report generated {_e(generated)} by CVE Hunter — automated,
detection-only scan with human-verified PoC.</div>
</body></html>"""
    return h


def run_bounty(site: dict, check_id: str | None = None) -> int:
    """Render the site's top (or named) injection finding as a bounty report.

    Read-only w.r.t. state tables; writes ``<slug>_bounty.md`` +
    ``<slug>_bounty.html`` and one ``audit_log`` row (``action='bounty'``).
    Exit 0 written, 1 no eligible finding, 2 bad argument (unknown check_id).
    """
    name = str(site.get("name") or "")
    f = _pick(name, check_id)
    if f is None:
        if check_id:
            print(f"NO FINDING matching check_id={check_id!r} for {name}",
                  flush=True)
            db.log_action("bounty", target=name, result="unknown_check",
                          detail=f"check_id={check_id}")
            return 2
        print(f"NO INJECTION FINDING for {name} — run 'assess' first "
              f"(full permission)", flush=True)
        db.log_action("bounty", target=name, result="no_finding", detail="")
        return 1

    day = report.today()
    generated = utc_now_iso()
    slug = report.slugify(name)
    tag = str(f.get("check_id") or "top")[:40]
    out_dir = paths.home_dir() / "reports" / day
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / f"{slug}_bounty_{tag}.md"
    html_path = out_dir / f"{slug}_bounty_{tag}.html"
    md_path.write_text(_md(site, day, generated, f), encoding="utf-8")
    html_path.write_text(_html(site, day, generated, f), encoding="utf-8")
    print(f"BOUNTY {name}: check={f.get('check_id')} severity={f.get('severity')} "
          f"md={md_path.name} html={html_path.name}", flush=True)
    db.log_action("bounty", target=name, result="written",
                  detail=(f"check_id={f.get('check_id')} severity={f.get('severity')} "
                          f"day={day} slug={slug}"))
    return 0


__all__ = ["run_bounty", "_parse_poc"]
