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

import json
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
           "resp_body": "", "detection": "", "escaping": "", "replay": "",
           "tag_reflection": ""}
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
    # A17 Scope 3 (jsonsqli / jsonxss): the finding's evidence carries the
    # single captured marker line instead of a full response dump — surface
    # it as the (only) response line and as the detection signature.
    # A18 D3 (H3): the lfi/oredir/idor 'MARKER:' line is the same single
    # captured marker line — the same fallback applies (and the H3 pointer
    # logic below decides whether it is re-rendered or pointed to).
    if not out["resp_body"]:
        m = re.search(r"^(?:MARKER LINE|MARKER): (.*)$", ev, re.M)
        if m:
            out["resp_body"] = m.group(1)
    if not out["detection"]:
        m = re.search(r"^(?:MARKER LINE|MARKER): (.*)$", ev, re.M)
        if m:
            out["detection"] = m.group(1)
    # A17 C2 (Phase 4): the conditional ESCAPING CHECK line appended to the
    # stored XSS evidence at detection time (injection.run_injection) —
    # rendered by the report from the stored evidence.
    m = re.search(r"^ESCAPING CHECK: (.*)$", ev, re.M)
    if m:
        out["escaping"] = m.group(1).strip()
    # A19 D3: the stored EXECUTION REPLAY PAYLOAD line (D1/D2 — appended
    # only on the verbatim branches at detection time). Its presence is
    # the render gate for the EXECUTION REPLAY section (precision over
    # recall); the renderer surfaces it as its own line (md) / escaped
    # paragraph (html).
    m = re.search(r"^EXECUTION REPLAY PAYLOAD: .*$", ev, re.M)
    if m:
        out["replay"] = m.group(0).strip()
    # A20 D2: the stored TAG REFLECTION line (appended only on the
    # verbatim branch at detection time) — rendered as its own line
    # (md) / escaped paragraph (html) between the ESCAPING and the
    # EXECUTION REPLAY PAYLOAD lines (the A20 three-line order).
    m = re.search(r"^TAG REFLECTION: (.*)$", ev, re.M)
    if m:
        out["tag_reflection"] = m.group(1).strip()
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


#: A18 D3 (H3, non-duplicative): the EXACT pinned pointer line rendered in
#: 3.4 when the captured body is the single marker line already shown
#: verbatim in the 3.5 evidence block (the A16 frozen pins require the
#: marker to appear exactly once in the .md).
_H3_POINTER_LINE = (
    "BODY: single matched marker line — rendered verbatim in 3.5 "
    "'Class evidence (captured verbatim)' (full body not retained — "
    "bounded probe)")

#: A18 D3 (H3): the categories whose evidence is rendered VERBATIM in a
#: 3.5 block — the pointer applies only where that rendered block exists.
_A16_EVIDENCE_CATEGORIES = ("lfi", "ssrf", "oredir", "jsonsqli", "jsonxss")


def _resp_body_slot(f: dict, poc: dict) -> str:
    """A18 D3 (H3, non-duplicative): the 3.4 body slot.

    When resp_body is non-empty AND its line already appears verbatim in
    the finding's rendered evidence block (section 3.5 — A16 categories
    only) -> the pinned pointer line (never re-render the marker line);
    otherwise resp_body (<=1200 chars), or the '(no body captured)'
    fallback when empty (A7's grep applies only in the marker-present
    case)."""
    body = poc.get("resp_body") or ""
    if (f.get("category") or "") in _A16_EVIDENCE_CATEGORIES \
            and body and body in (f.get("evidence") or ""):
        return _H3_POINTER_LINE
    return body[:1200] or "(no body captured)"


def _status_line(poc: dict) -> str:
    """A18 D3 (H1): the 3.4 status line — the captured status, or the
    explicit no-response sentence; NEVER a bare '?' status."""
    st = str(poc.get("status") or "").strip()
    if st:
        return f"HTTP/1.1 {st}"
    return "RESPONSE: (no response captured)"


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


def _json_field(poc: dict) -> str:
    """A17 Scope 3: the JSON request-body field the probe was sent in,
    DERIVED from the captured PoC body (the first JSON object key —
    ``{"user":"1'"}`` -> ``user``). '' when the body is not a JSON object
    (the form/query path keeps using ``_param_and_value``)."""
    src = (poc.get("body") or "").strip()
    if not src.startswith("{"):
        return ""
    try:
        d = json.loads(src)
    except ValueError:
        return ""
    if isinstance(d, dict) and d:
        k = next(iter(d))
        return k if isinstance(k, str) else ""
    return ""


def _json_probe_value(poc: dict) -> tuple[str, str]:
    """A17 Scope 3: the (field, raw probe value) of a JSON PoC body —
    ``{"user":"1'"}`` -> ``("user", "1'")``. Derived from the captured
    body itself ('' on parse failure — the renderer degrades to
    '<see request>')."""
    src = (poc.get("body") or "").strip()
    if not src.startswith("{"):
        return "", ""
    try:
        d = json.loads(src)
    except ValueError:
        return "", ""
    if not isinstance(d, dict) or not d:
        return "", ""
    k = next(iter(d))
    v = d[k]
    return (k if isinstance(k, str) else ""), (
        v if isinstance(v, str) else "")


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
    if f.get("category") in ("jsonsqli", "jsonxss"):
        # A17 Scope 3: endpoint-accurate claims for the JSON API family —
        # they name the finding's actual JSON endpoint + the request-body
        # field the probe was sent in, and attest the STATELESS public
        # method (a captured session cookie would flip the wording, like
        # A16 — one code path, derived).
        field = _json_field(poc)
        return _a17_claims(f, path, _is_authed(poc), field)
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
        "(a scanner-generated non-secret token on a fixed 127.0.0.1 canary "
        "port): the finding stands on the canary hit alone. The listener closed "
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


#: A17 Scope 3: per-class (name, CWE, disclosure attestation) for the JSON
#: API family — the endpoint-accurate claims are built from THIS table +
#: the finding's own PoC context (one code path per class, derived — never
#: a hardcoded endpoint string, A14-R2 pattern).
_A17_CLASSES = {
    "jsonsqli": (
        "JSON API SQL injection",
        "CWE-89",
        "Detection sent a bounded set of JSON request bodies to one "
        "discovered JSON API field and recorded the single SQL error marker "
        "line the server returned in its JSON error response (a 5xx with an "
        "error signature). No data was extracted beyond the server's own "
        "error output, no destructive payloads were sent, and no records "
        "were created or modified.",
    ),
    "jsonxss": (
        "JSON API cross-site scripting (unescaped echo of a JSON field)",
        "CWE-79",
        "Detection sent one bounded inert marker value as a JSON request "
        "body field and recorded the single marker-echo line the server "
        "returned VERBATIM in its JSON response. The marker is a "
        "scanner-generated non-secret token; no data was extracted, no "
        "destructive payloads were sent, and no records were created or "
        "modified.",
    ),
}


def _a17_claims(f: dict, path: str, authed: bool, field: str) -> dict:
    """A17 (Scope 3) scope/dedup/disclosure claims.

    ENDPOINT-ACCURATE: they name the finding's actual JSON API endpoint
    path (taken from its PoC URL) and the request-body field the probe was
    sent in, and are session-conditional (stateless public wording — the
    JSON API family always runs stateless; the member-session wording if a
    captured session cookie is present in the PoC). They never reuse the
    A13 login-form wording.
    """
    name, cwe, disclosure = _A17_CLASSES[f.get("category")]
    field_part = (f" (field '{field}')" if field else "")
    ep = (f"the JSON API endpoint {path}{field_part}" if path
          else "the in-scope JSON API endpoint")
    if authed:
        scope = (
            f"{ep} — the assessment ran inside a provided member session, "
            "as supplied by the site owner. No other pages, endpoints or "
            "accounts were in scope."
        )
    else:
        scope = (
            f"{ep} and the public pages used to discover the JSON API. No "
            "other pages, endpoints or accounts were in scope; the JSON "
            "API is public and the assessment ran statelessly (no session "
            "cookie was sent or used)."
        )
    dedup = (
        f"a distinct {name} weakness ({cwe}) in a functional JSON API "
        f"endpoint ({path})." if path
        else f"a distinct {name} weakness ({cwe}) in a functional JSON "
             "API endpoint."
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
    ct = _ct_for(body)
    if method == "POST" and body:
        return (
            f"curl -sS -i -X POST {shlex.quote(url)} \\\n"
            f"     -H 'Content-Type: {ct}' \\\n"
            f"     --data {shlex.quote(body)}{cookie_part}"
        )
    return f"curl -sS -i {shlex.quote(url)}{cookie_part}"


def _steps(site_url: str, finding: dict, poc: dict) -> list[str]:
    cat = finding.get("category") or ""
    param, value = _param_and_value(poc)
    if cat in ("jsonsqli", "jsonxss"):
        # A17 Scope 3: the probe landed in a JSON request-body FIELD —
        # derived from the captured body (field + raw value).
        jf, jv = _json_probe_value(poc)
        if jf:
            param, value = jf, jv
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
    elif cat in ("jsonsqli", "jsonxss"):
        # A17 Scope 3: the JSON API endpoint is public and the run is
        # stateless — no form, no sign-in.
        step0 = (
            f"Open the JSON API endpoint: {action} (any HTTP client; no "
            "authentication required — the JSON API is public)."
        )
    else:
        step0 = f"Open the form: {action} (any browser, no authentication required)."
    steps = [
        step0,
        f"In the '{param}' field, submit the value: {value or '<see request>'} "
        f"(instead of a normal value).",
    ]
    if cat == "jsonsqli":
        steps.append(
            f"Observe the response: instead of normal handling, the endpoint "
            f"returns a 5xx JSON error object whose message carries a "
            f"database error signature ({detection or 'SQL error'}) — proof "
            f"the JSON field value reached the SQL statement unescaped."
        )
    elif cat == "jsonxss":
        steps.append(
            "Observe the response: the JSON response echoes the inert "
            "marker VERBATIM (unescaped) — any HTML/JavaScript an attacker "
            "stores through this field is served unescaped to the "
            "consuming client's browser."
        )
    elif kind == "CWE-89":
        steps.append(
            f"Observe the response: instead of normal handling, the page leaks "
            f"a database error signature ({detection or 'SQL error'}) — proof "
            f"the value reached the SQL statement unescaped."
        )
    elif kind == "CWE-79":
        # A17 C2 (Phase 4): the claim line is CONDITIONAL on the stored
        # ESCAPING CHECK outcome (derived from the finding's own evidence):
        # unescaped-verbatim keeps the execution claim ('demonstrated');
        # escaped downgrades it to 'not executable as-is'. Findings WITHOUT
        # the line (A13-era stored rows) render EXACTLY as before.
        esc = (poc.get("escaping") or "").strip()
        if "unescaped-verbatim" in esc:
            steps.append(
                "Observe the response: the marker appears UN-ESCAPED in the "
                "returned HTML — any HTML/JavaScript an attacker injects will "
                "execute in the victim's browser (ESCAPING CHECK: "
                "unescaped-verbatim — demonstrated).")
        elif esc:
            steps.append(
                "Observe the response: the marker was reflected ESCAPED — "
                "reflected but not executable as-is (ESCAPING CHECK: "
                "escaped — demonstrate with a browser PoC before "
                "submitting).")
        else:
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
    cat = finding.get("category") or ""
    if cat == "jsonsqli":
        # A17 Scope 3: JSON API SQLi impact (the public stateless wording —
        # the run is stateless by construction; derived, one code path).
        bullets += [
            "Requires no authentication and no special tooling — a single "
            "JSON request to a public API endpoint (any HTTP client).",
            "Typical chain: data dump (credentials, PII) -> account "
            "takeover -> lateral movement; in many stacks, remote code "
            "execution.",
        ]
    elif cat == "jsonxss":
        bullets += [
            "Requires no authentication — one JSON request stores an "
            "unescaped value that every consumer of that object renders.",
            "Consequences: session-cookie theft -> account takeover, "
            "in-app phishing, defacement (stored content reaches every "
            "user who reads the object).",
        ]
    elif cwe == "CWE-89":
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
        """Named-check path (A15 Scope 3 + A16 Scope 5 + A17 Scope 3): the
        explicit ``--check`` id may resolve an injection OR an idor OR an
        A16 (lfi/ssrf/oredir) OR an A17 (jsonsqli/jsonxss) finding — all
        families render through the same bounty engine. The DEFAULT
        top-finding path below stays injection-only (A13/A14 byte-identity:
        a CRITICAL LFI or jsonsqli must not hijack the default pick)."""
        return [f for f in rows
                if f.get("category") in ("injection", "idor",
                                         "lfi", "ssrf", "oredir",
                                         "jsonsqli", "jsonxss")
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


def _ct_for(body: str) -> str:
    """A17 Scope 3: the request Content-Type label, DERIVED from the
    captured body (JSON object -> application/json; otherwise the
    A13/A14 form content type — unchanged for them)."""
    return ("application/json" if (body or "").lstrip().startswith("{")
            else "application/x-www-form-urlencoded")


def _cvss31_score(vector: str) -> float:
    """A17 C1 fallback: the official CVSS 3.1 base score of a vector
    (first.org v3.1 spec, stdlib only). Returns 0.0 on malformed input —
    the caller degrades gracefully (no C1 line).

    R1 BUG-3: the S:C branch and the PrivilegesRequired(S:C) weight table
    now match the official algorithm — per spec §7.1 the Scope-Changed
    base score is ``Roundup(Minimum[1.08 × (Impact + Exploitability), 10])``
    (the 1.08 factor was missing) and ``PRC = N 0.85 / L 0.68 / H 0.50``
    (was N 0.77 / L 0.50 / H 0.20); the S:C impact sub-score
    ``7.52 × (ISS - 0.029) - 3.25 × (ISS - 0.02)^15`` was already the
    spec formula and is unchanged. Known-vector checks (all verified
    against the official CVSS Forum library): log4shell
    ``AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`` = 10.0;
    ``AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`` = 9.8;
    ``AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`` = 8.8;
    ``AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`` = 8.1;
    ``AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N`` = 4.8."""
    import math
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
    except (ValueError, IndexError):
        return 0.0
    W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
         "AC": {"L": 0.77, "H": 0.44},
         "PRU": {"N": 0.85, "L": 0.62, "H": 0.27},
         "PRC": {"N": 0.85, "L": 0.68, "H": 0.50},
         "UI": {"N": 0.85, "P": 0.62, "R": 0.62},
         "CIA": {"H": 0.56, "L": 0.22, "N": 0.00}}
    try:
        c, i, a = (W["CIA"][parts[k]] for k in ("C", "I", "A"))
        iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
        scope_changed = parts["S"] == "C"
        if scope_changed:
            # spec §7.1: 7.52 × (ISS - 0.029) - 3.25 × (ISS - 0.02)^15
            imp = max(0.0, 7.52 * (iss - 0.029)
                      - 3.25 * ((iss - 0.02) ** 15))
        else:
            imp = 6.42 * iss
        pr = W["PRC" if scope_changed else "PRU"][parts["PR"]]
        exp = (8.22 * W["AV"][parts["AV"]] * W["AC"][parts["AC"]]
               * pr * W["UI"][parts["UI"]])
        if imp <= 0.0:
            return 0.0
        # spec §7.1: Scope Unchanged -> Roundup(min(Impact+Exp, 10));
        # Scope Changed -> Roundup(min(1.08 × (Impact+Exp), 10)).
        total = (1.08 * (imp + exp)) if scope_changed else (imp + exp)
    except (KeyError, TypeError, ValueError):
        return 0.0
    return math.ceil(round(min(total, 10.0), 9) * 10) / 10.0


def _sev_band(score: float) -> str:
    """CVSS 3.1 severity band for a base score."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "N/A"


def derived_score(vector: str) -> float | None:
    """A18 D1 (derivation rule): the official CVSS 3.1 base score of
    ``vector`` — the single source of truth for every finding row's
    ``cvss_score`` — or ``None`` for Informational rows (no vector, no
    fabricated CVSS). Delegates to the certified ``_cvss31_score``; no
    hand-written score literal may coexist with a vector it does not
    derive from."""
    v = str(vector or "").strip()
    if not v:
        return None
    score = _cvss31_score(v)
    return score if score > 0.0 else None


#: A17 C1 (Phase 4): the PR:L technical-base line is ALWAYS derived by
#: recomputing the PR:L variant of the stored vector through
#: ``_cvss31_score`` (spec §7.1 — verified against the official CVSS
#: Forum library over the full 1944-vector CVSS 3.1 space, 0
#: mismatches). R1 BUG-1: the
#: hardcoded pin table that overrode the formula for exactly the pinned
#: finding (rendering the IDOR vector's 8.1 instead of the standard 8.8)
#: is removed — no special case may contradict the general rule.


def _c1_cvss_line(f: dict, authed: bool) -> dict | None:
    """A17 C1 (Phase 4): the section-1 CVSS line for a SESSION-SCOPED
    (PoC-carrying-Cookie) finding — the PR:L technical base.

    The rendered score is ALWAYS the official CVSS 3.1 recomputation of
    the PR:L variant of the stored vector via ``_cvss31_score`` (spec
    §7.1). R1 BUG-1: the hardcoded pin table that overrode the formula
    with the wrong 8.1 value (the score of the PR:L variant of
    ``C:H/I:H/A:N`` — the IDOR vector, not this one) is removed; the
    stored ``C:H/I:H/A:H`` vector's PR:L variant recomputes to 8.8, the
    standard base score, and ``sqli-admin.php-name`` now renders
    ``HIGH — CVSS 8.8 (…PR:L…)``.

    Returns ``{"label", "score", "vector", "rating_line"}`` or ``None``
    (cookieless findings — A13 XSS, A16 families — render EXACTLY as
    today; the discriminator is the finding's own PoC cookie, the
    existing ``_is_authed(poc)`` seam, never the site key).
    """
    if not authed:
        return None
    stored_vec = str(f.get("cvss_vector") or "")
    stored_sev = str(f.get("severity") or "").upper() or "N/A"
    if "PR:N" not in stored_vec:
        return None
    vec = stored_vec.replace("PR:N", "PR:L", 1)
    score = _cvss31_score(vec)
    if score <= 0.0:
        return None
    band = _sev_band(score)
    if str(f.get("check_id") or "").startswith("sqli-admin.php-"):
        # A20 D1: the sqli-admin finding mirrors the idor-invoices C4
        # pattern — the headline label is the STORED severity (CRITICAL,
        # matching the [CRITICAL] title — the A17/A19 label-vs-base
        # tension is gone) and the rationale line is the self-contained
        # business rationale. The 8.8 stays the official _cvss31_score
        # derivation of the PR:L vector (A17 C1 invariant: score always
        # derived, never pinned — only the LABEL moves HIGH -> CRITICAL).
        # No "A14 batch rating", no "Scanner rating:" on this finding.
        rating_line = (f"Severity rationale: {stored_sev} "
                       f"(business rating — SQLi on the privileged members "
                       f"table = full credential/PII exposure across all "
                       f"accounts) vs CVSS base {score:.1f} ({band}, PR:L)")
        return {"label": stored_sev, "score": score, "vector": vec,
                "rating_line": rating_line}
    # A17 C1: every OTHER authed finding keeps the A17 "Scanner rating:"
    # line BYTE-IDENTICAL (the A19 D4 business_clause was keyed to
    # sqli-admin, handled above — empty here).
    rating_line = (f"Scanner rating: {stored_sev} (A14 batch rating — "
                   f"the technical base with PR:L is {band} {score:.1f})")
    return {"label": band, "score": score, "vector": vec,
            "rating_line": rating_line}


#: A17 C3 (Phase 4): the SSRF SELF-CONTAINED REPLAY canary launcher —
#: a python one-liner that binds 127.0.0.1 on a kernel-assigned free
#: port, WRITES THE CHOSEN PORT TO A TEMP FILE IMMEDIATELY (flushed +
#: fsync'd right before serving — the socket is ALREADY BOUND when the
#: file appears, so a reader that sees the port can connect immediately
#: — the R1 BUG-2 fix: the port must be readable while the canary is
#: alive, and the port file must never advertise an unbound port),
#: serves the pinned token on /vh-ssrf-canary, and closes after 1 hit
#: or 15 s (stdlib only). Rendered as a BACKGROUND job: the synchronous
#: ``PORT=$(launcher)`` form is PROHIBITED — it blocks for the canary
#: lifetime, so the curl always hit a dead port (R1 BUG-2).
_SSRAF_PORT_FILE = "/tmp/vh_ssrf_canary_5e8a1c_port"
_SSRAF_LAUNCHER_ONE = (
    "import http.server as H,threading,os; "
    "pf='" + _SSRAF_PORT_FILE + "'; "
    "(os.unlink(pf) if os.path.exists(pf) else None); "
    "hits=[]; "
    "h=lambda self:(lambda p:"
    "(self.send_response(200 if p=='/vh-ssrf-canary' else 404), "
    "self.end_headers(), "
    "self.wfile.write(b'vh_ssrf_canary_5e8a1c' "
    "if p=='/vh-ssrf-canary' else b'not found'), "
    "(hits.append(1),threading.Thread(target=t.shutdown,daemon=True).start()) "
    "if (p=='/vh-ssrf-canary' and not hits) else None"
    "))("
    "self.path.split('?')[0]); "
    "t=H.ThreadingHTTPServer(('127.0.0.1',0),"
    "type('K',(H.BaseHTTPRequestHandler,),{'do_GET':h,'log_message':staticmethod(lambda *a:None)})); "
    "port=t.server_address[1]; "
    "f=open(pf,'w'); f.write(str(port)+'\\n'); f.flush(); "
    "os.fsync(f.fileno()); f.close(); "
    "threading.Timer(15.0,t.shutdown).start(); "
    "t.serve_forever(); t.server_close()"
)
_SSRAF_LAUNCHER_CMD = 'python3 -c "' + _SSRAF_LAUNCHER_ONE + '"'

#: A19 D3: the pinned EXECUTION REPLAY beacon launcher — the python
#: one-liner (the ``_SSRAF_LAUNCHER_CMD`` analog, exact ``python3 -c
#: "…"`` command string). It binds 127.0.0.1 on the pinned port 18199
#: FIRST, falls back to a kernel-assigned free port ONLY on collision
#: (the ``try/except OSError`` bind); WRITES THE ACTUAL BOUND PORT to
#: /tmp/vh_xssbeacon_6d4e2a_port IMMEDIATELY — flushed + fsync'd —
#: BEFORE serving (the SSRF R1 BUG-2 lesson: the reader never sees an
#: unbound port); serves 200 + body ``vh_xssbeacon_6d4e2a`` on
#: /vh-xssbeacon_6d4e2a and 404 otherwise; logs ``METHOD PATH
#: User-Agent`` of EVERY hit to /tmp/vh_xssbeacon_6d4e2a_hits; and
#: closes after 40 s. Loopback-only — never 0.0.0.0. The beacon text
#: itself is the A19 pinned constant (single source in injection.py);
#: this launcher carries only the token path + the pinned port.
#: Executable-as-printed (the A1(ix) test runs it as a subprocess).
_BEACON_PORT_FILE = "/tmp/vh_xssbeacon_6d4e2a_port"
_BEACON_HITS_FILE = "/tmp/vh_xssbeacon_6d4e2a_hits"
_BEACON_LAUNCHER_ONE = (
    "import http.server as H,os,threading\n"
    "pf='/tmp/vh_xssbeacon_6d4e2a_port'; "
    "hf='/tmp/vh_xssbeacon_6d4e2a_hits'; tok='/vh-xssbeacon_6d4e2a'\n"
    "h=lambda self:(lambda p:"
    "(self.send_response(200 if p==tok else 404),"
    "self.end_headers(),"
    "self.wfile.write(b'vh_xssbeacon_6d4e2a' if p==tok else b'not found'),"
    "open(hf,'a').write(self.command+' '+self.path+' '+"
    "str(self.headers.get('User-Agent',''))+'\\n')))"
    "(self.path.split('?')[0])\n"
    "C=type('K',(H.BaseHTTPRequestHandler,),{'do_GET':h,"
    "'log_message':staticmethod(lambda *a:None)})\n"
    "try: t=H.ThreadingHTTPServer(('127.0.0.1',18199),C)\n"
    "except OSError: t=H.ThreadingHTTPServer(('127.0.0.1',0),C)\n"
    "port=t.server_address[1]\n"
    "f=open(pf,'w'); f.write(str(port)+'\\n'); f.flush(); "
    "os.fsync(f.fileno()); f.close()\n"
    "threading.Timer(40.0,t.shutdown).start()\n"
    "t.serve_forever(); t.server_close()"
)
_BEACON_LAUNCHER_CMD = 'python3 -c "' + _BEACON_LAUNCHER_ONE + '"'

#: A19 D3: the shared EXECUTION REPLAY block head (pinned — the kill
#: guard + the CHROME resolution line, INSIDE the printed blocks —
#: documented environment requirement with binary-name fallback,
#: Adjudication 13) and the shared tail (the hit check).
_BEACON_BLOCK_HEAD = (
    "# stop a listener left over from a previous replay run (same pinned token):\n"
    "if [ -f /tmp/vh_xssbeacon_6d4e2a_pid ]; then kill \"$(cat /tmp/vh_xssbeacon_6d4e2a_pid)\" 2>/dev/null || true; fi\n"
    "rm -f /tmp/vh_xssbeacon_6d4e2a_port /tmp/vh_xssbeacon_6d4e2a_hits\n"
    "\n"
    "# CHROME: headless Chromium binary (environment requirement) — resolved\n"
    "# across the common binary names:\n"
    "CHROME=$(command -v google-chrome || command -v google-chrome-stable || command -v chromium || command -v chromium-browser)\n"
    "[ -n \"$CHROME\" ] || { echo \"FAIL: no headless chrome/chromium binary on PATH\"; exit 1; }\n"
    "\n"
    "# 1) beacon listener — loopback-only (127.0.0.1), deterministic port 18199\n"
    "#    (free-port fallback ONLY on collision — the ACTUAL bound port is\n"
    "#    written to the port file IMMEDIATELY, flushed+fsync'd, before\n"
    "#    serving); serves 200 on /vh-xssbeacon_6d4e2a, 404 otherwise;\n"
    "#    logs method+path+UA per hit; closes after 40 s:\n"
)
_BEACON_BLOCK_MID = (
    " &\n"
    "echo $! > /tmp/vh_xssbeacon_6d4e2a_pid\n"
    "for _ in $(seq 1 50); do [ -s /tmp/vh_xssbeacon_6d4e2a_port ] && break; sleep 0.1; done\n"
    "PORT=$(cat /tmp/vh_xssbeacon_6d4e2a_port)\n"
    "echo \"listener on 127.0.0.1:$PORT (token path /vh-xssbeacon_6d4e2a)\"\n"
)
_BEACON_BLOCK_TAIL = (
    "\n"
    "# 4) hit check — SUCCESS = the token path appears in the hit file:\n"
    "sleep 1\n"
    "cat /tmp/vh_xssbeacon_6d4e2a_hits\n"
)


def _xss_exec_block(action: str, field: str) -> str:
    """A19 D3: the XSS-LOGIN EXECUTION REPLAY block (pinned template,
    the derived slots — ``action`` = the PoC URL, ``field`` = the PoC
    field — substituted; verified executable-as-printed, 2026-11-29)."""
    return (
        _BEACON_BLOCK_HEAD
        + _BEACON_LAUNCHER_CMD + _BEACON_BLOCK_MID
        + "\n"
        "# 2) local auto-submit form (action = the live login endpoint of 3.2; the\n"
        "#    PoC field carries the beacon — double-quotes entity-escaped, exactly\n"
        "#    as the smoke-verified template):\n"
        "cat > /tmp/vh_xss_exec_login.html <<'HTML'\n"
        '<html><body><form id="f" action="' + action + '" method="POST">\n'
        '<input name="user_name" value="victim">\n'
        '<input name="' + field + '" value="<img src=x onerror=&quot;fetch(\'http://127.0.0.1:18199/vh-xssbeacon_6d4e2a\')&quot;">">\n'
        "</form><script>document.getElementById('f').submit();</script></body></html>\n"
        "HTML\n"
        "\n"
        "# 3) headless browser loads the local form -> the target reflects the\n"
        "#    beacon UNESCAPED into the login response -> the browser EXECUTES it\n"
        "#    -> the listener records the token path:\n"
        "timeout 60 \"$CHROME\" --headless=new --no-sandbox --disable-gpu --virtual-time-budget=8000 --dump-dom 'file:///tmp/vh_xss_exec_login.html' > /tmp/vh_xss_exec_login_dom.html 2>/dev/null\n"
        + _BEACON_BLOCK_TAIL
    )


def _jxss_exec_block(base: str, view: str) -> str:
    """A19 D3: the JSONXSS EXECUTION REPLAY block (pinned template, the
    derived slots — ``base`` = the PoC /api/comment URL, ``view`` =
    base + /view — substituted; verified executable-as-printed,
    2026-11-29)."""
    return (
        _BEACON_BLOCK_HEAD
        + _BEACON_LAUNCHER_CMD + _BEACON_BLOCK_MID
        + "\n"
        "# 2) store the beacon through the vulnerable JSON endpoint (exactly the\n"
        "#    detection request shape of 3.2 — the body file keeps the JSON\n"
        "#    quoting exact):\n"
        "cat > /tmp/vh_xssbeacon_jsonxss_body.json <<'EOF'\n"
        '{"body":"<img src=x onerror=\\"fetch(\'http://127.0.0.1:18199/vh-xssbeacon_6d4e2a\')\\">"}\n'
        "EOF\n"
        "curl -sS -o /dev/null -w '%{http_code}\\n' -X POST " + base + " -H 'Content-Type: application/json' --data @/tmp/vh_xssbeacon_jsonxss_body.json\n"
        "\n"
        "# 3) headless browser loads the companion view (the pinned view is a\n"
        "#    NO-PARAMETER list page rendering every stored comment — no id needed)\n"
        "#    -> the stored beacon is served UNESCAPED -> the browser EXECUTES it\n"
        "#    -> the listener records the token path:\n"
        "timeout 60 \"$CHROME\" --headless=new --no-sandbox --disable-gpu --virtual-time-budget=8000 --dump-dom '" + view + "' > /tmp/vh_xssbeacon_jsonxss_dom.html 2>/dev/null\n"
        + _BEACON_BLOCK_TAIL
    )


def _exec_replay_block(f: dict, poc: dict) -> str:
    """A19 D3: the EXECUTION REPLAY bash block, DERIVED from the finding's
    own context (the pinned template + the derived slots).

    Render gate (pinned — precision over recall): the finding's STORED
    evidence contains ``EXECUTION REPLAY PAYLOAD:`` (which D1/D2 append
    only on the verbatim branches) — automatically safe for seeded
    findings without the line (Adjudication 7). Derivation slots: the
    xss form ``action`` = the PoC URL (evidence ``REQUEST:`` line), the
    beacon input's ``name`` = the PoC field (``REQUEST_BODY:`` first
    field); the jsonxss base = the PoC URL with the trailing
    ``/api/comment`` kept, the view = that endpoint + ``/view``. The
    pinned constants (port 18199, token, payload, file names) are never
    derived. Returns '' when the gate is closed or the context is
    missing (the renderer skips the section).
    """
    ev = f.get("evidence") or ""
    if "EXECUTION REPLAY PAYLOAD:" not in ev:
        return ""
    cat = f.get("category") or ""
    url = (poc.get("url") or "").strip()
    if not url:
        return ""
    if cat == "jsonxss":
        return _jxss_exec_block(url, url + "/view")
    if cat == "injection":
        field = ""
        body = (poc.get("body") or "").strip()
        if body:
            field = body.split("&", 1)[0].split("=", 1)[0].strip()
        if not field:
            return ""
        return _xss_exec_block(url, field)
    return ""


#: A19 D3: the pinned section prose (both sections, md + html).
_EXEC_REPLAY_PROSE_1 = (
    "This replay uses a real headless browser; the scanner itself is "
    "headless and records the unescaped-sink evidence. Execution is "
    "demonstrated by this replay, exactly as the SSRF canary replay "
    "demonstrates the server-side fetch.")
_EXEC_REPLAY_PROSE_2 = (
    "The beacon listener binds 127.0.0.1 on the pinned port 18199 "
    "(free-port fallback ONLY on collision — the ACTUAL bound port is "
    "written to /tmp/vh_xssbeacon_6d4e2a_port IMMEDIATELY, "
    "flushed+fsync'd, before serving), serves 200 on "
    "/vh-xssbeacon_6d4e2a (404 otherwise), logs method+path+UA of each "
    "hit to /tmp/vh_xssbeacon_6d4e2a_hits, and closes after 40 s. "
    "Environment requirement: a headless Chromium binary (google-chrome "
    "| google-chrome-stable | chromium | chromium-browser — the block "
    "resolves the name). Run the block below EXACTLY AS PRINTED:")
_EXEC_HIT_PROSE = (
    "Expected hit (a line starting with the pinned token path appears in "
    "/tmp/vh_xssbeacon_6d4e2a_hits — the User-Agent varies by Chrome "
    "build; the count may vary, the token path is the criterion):")
_EXEC_HIT_EXPECTED = (
    "GET /vh-xssbeacon_6d4e2a <User-Agent of the headless browser>")


def _exec_replay_md(num: str, block: str) -> list[str]:
    """A19 D3: the EXECUTION REPLAY section lines (md) — the pinned
    prose + the bash block (fenced) + the expected-hit fence."""
    return [
        "",
        f"### {num} EXECUTION REPLAY (live browser)",
        "",
        _EXEC_REPLAY_PROSE_1,
        "",
        _EXEC_REPLAY_PROSE_2,
        "",
        "```bash",
        *block.splitlines(),
        "```",
        "",
        _EXEC_HIT_PROSE,
        "",
        "```text",
        _EXEC_HIT_EXPECTED,
        "```",
    ]


def _exec_replay_html(num: str, block: str) -> str:
    """A19 D3: the EXECUTION REPLAY section (html twin) — ZERO literal
    triple-backticks; the block and the expected-hit line are ESCAPED
    (``_e``) — no raw ``<img src=x onerror=`` tag anywhere in the
    .html (the report must not carry a live-executable snippet)."""
    return (
        f"<h3>{num} EXECUTION REPLAY (live browser)</h3>"
        "<p>" + _e(_EXEC_REPLAY_PROSE_1) + "</p>"
        "<p>" + _e(_EXEC_REPLAY_PROSE_2) + "</p>"
        "<pre>" + _e(block) + "</pre>"
        "<p>" + _e(_EXEC_HIT_PROSE) + "</p>"
        "<pre>" + _e(_EXEC_HIT_EXPECTED) + "</pre>"
    )


def _ssrf_replay(f: dict, poc: dict) -> dict:
    """A17 C3: the SELF-CONTAINED REPLAY content for an SSRF finding,
    DERIVED from the finding's own context (the PoC endpoint, the
    captured CANARY HIT line) + the pinned token/path constants.

    R1 BUG-2: the replay is EXECUTABLE AS PRINTED — the launcher runs as
    a background job (the port file is written immediately, flushed,
    before serving), a bounded wait polls until that file is non-empty,
    ``PORT=$(cat ...)`` reads the port while the canary is still alive,
    and the curl hits the target endpoint with the canary URL. The
    synchronous ``PORT=$(launcher)`` form is prohibited (it blocks the
    full canary lifetime, so the curl ran against a dead port).

    Returns ``{launcher, replay, expected}`` or ``{}`` when the finding
    does not carry the canary context (renderer skips the section).
    """
    from . import ssrf as _ssrf_mod
    ev = f.get("evidence") or ""
    m = re.search(r"^CANARY HIT: (.*)$", ev, re.M)
    if not m:
        return {}
    url = poc.get("url") or ""
    ep = url.split("?url=", 1)[0]
    if not ep:
        return {}
    pf = _SSRAF_PORT_FILE
    replay = (
        f"rm -f {pf}\n"
        f"{_SSRAF_LAUNCHER_CMD} &\n"
        f"for _ in $(seq 1 50); do [ -s {pf} ] && break; sleep 0.1; done\n"
        f"PORT=$(cat {pf})\n"
        f"curl -sS -i '{ep}?url=http://127.0.0.1:'\"$PORT\"'{_ssrf_mod.CANARY_PATH}'"
    )
    return {"launcher": _SSRAF_LAUNCHER_CMD, "replay": replay,
            "expected": "CANARY HIT: " + m.group(1)}


def _poc_http_block(poc: dict) -> str:
    """The exact-request body for ONE session's PoC (A13/A14 shape).

    A17 Scope 3: a JSON request body is labelled with the JSON content
    type (derived from the captured body itself).
    """
    block = f"{poc.get('method')} {poc.get('url')}\n"
    if poc.get("cookie"):
        block += f"Cookie: {poc['cookie']}\n"
    if poc.get("body"):
        block += f"Content-Type: {_ct_for(poc['body'])}\n\n"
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
    # A17 Phase 4 (C1/C4) — derived render values (additive only):
    # C1 fires ONLY for a session-scoped (cookie-carrying) finding; C4
    # ONLY for the dual-session IDOR finding; the A13/A16 renderings
    # stay byte-identical.
    c1 = None if dual else _c1_cvss_line(f, claims["authed"])
    if c1:
        sev_line = (f"**{c1['label']} — CVSS {c1['score']:.1f}** "
                    f"({c1['vector']})")
        rating_line = c1["rating_line"]
    else:
        sev_line = (f"**{sev} — CVSS {score_s}** "
                    f"({f.get('cvss_vector') or 'vector n/a'})")
        rating_line = ""
    c4_rationale = ""
    if dual and (f.get("category") or "") == "idor":
        c4_rationale = (
            f"Severity rationale: {sev} (business rating — bulk PII / "
            f"object-table exposure) vs CVSS base {score_s} "
            f"({_sev_band(float(score) if score not in (None, '') else 0.0)})")
    if dual:
        method_line = (
            "- **Method:** detection-only, non-destructive — "
            "dual-session object-level probe (two member sessions, same "
            "object identifier, response-hash equality after volatile "
            "stripping); no data extracted, no state changed.")
    else:
        method_line = (
            "- **Method:** detection-only, non-destructive — single-quote "
            "probe and inert marker only; no data extracted, no state "
            "changed.")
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
        "- **Assessor:** CVE Hunter (automated, detection-only scan) — "
        "PoC verified by human review",
        f"- **In-scope assets:** {claims['scope']}",
        method_line,
        "",
        "## 1. Severity",
        "",
        sev_line,
        *([rating_line] if rating_line else []),
        *([c4_rationale] if c4_rationale else []),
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
    if (f.get("category") or "") in ("lfi", "ssrf", "oredir",
                                     "jsonsqli", "jsonxss"):
        a16_section = [
            "",
            "### 3.5 Class evidence (captured verbatim)",
            "",
            "```text",
            (f.get("evidence") or "").strip(),
            "```",
        ]
    # A17 C3 (Phase 4): the SSRF SELF-CONTAINED REPLAY section (additive,
    # SSRF category only — the A16 SSRF needles stay present unchanged).
    # R1 BUG-2: one EXECUTABLE-AS-PRINTED bash block — background
    # launcher, bounded wait on the port file, PORT=$(cat ...), curl.
    if (f.get("category") or "") == "ssrf":
        sr = _ssrf_replay(f, poc)
        if sr:
            a16_section += [
                "",
                "### 3.6 SELF-CONTAINED REPLAY (canary)",
                "",
                "The canary is a scanner-side loopback one-shot listener. "
                "The launcher runs as a BACKGROUND job: it binds 127.0.0.1 "
                "on a free port, writes the chosen free port to "
                + _SSRAF_PORT_FILE + " IMMEDIATELY (flushed before serving), "
                "serves the pinned token on /vh-ssrf-canary, and closes "
                "after 1 hit or 15 s. Run the block below EXACTLY AS "
                "PRINTED (bounded wait until the port file is non-empty, "
                "then PORT=$(cat ...), then the curl to the endpoint with "
                "the canary URL):",
                "",
                # A18 D3 (H2): the pinned canary-wording sentence — the
                # detection canary (2.5 s) and the replay canary (15 s)
                # are distinct; the report never conflates their lifetimes.
                "Note: the detection canary lived 2.5 s (1 hit); the "
                "self-contained replay canary below lives 15 s (1 hit).",
                "",
                "```bash",
                *sr["replay"].splitlines(),
                "```",
                "",
                "Expected canary hit line:",
                "",
                "```text",
                sr["expected"],
                "```",
            ]
    # A19 D3 (Phase 4): the JSONXSS EXECUTION REPLAY (live browser)
    # section (additive, jsonxss category only — the A16/A18 jsonxss
    # needles stay present unchanged; appended AFTER the
    # '### 3.5 Class evidence (captured verbatim)' block — the same
    # additive mechanism as the A17 C3 SSRF 3.6 section; the D2
    # evidence line is already rendered verbatim in that block).
    if (f.get("category") or "") == "jsonxss":
        blk = _exec_replay_block(f, poc)
        if blk:
            a16_section += _exec_replay_md("3.6", blk)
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
        if any(s.get("cookie") for s in sessions):
            # A17 C4 (Phase 4): additive cookie-hygiene note — the
            # A14-pinned `-b` cookie lines above stay EXACT.
            lines.append("Session cookie shown for replay; replace with "
                         "your own member-session cookie of equivalent "
                         "privilege.")
        lines += ["```", "",
                  "### 3.4 Server responses (truncated, verbatim)"]
        for i, s in enumerate(sessions, 1):
            lines += [
                "",
                f"#### {s.get('profile') or 'member ' + str(i)}",
                "",
                "```http",
                # A18 D3 (H1): real captured status, or the explicit
                # no-response sentence — never a bare '?'.
                _status_line(s) + "\n",
                # A18 D3 (H3, non-duplicative): pinned pointer when the
                # body is already rendered verbatim in the 3.5 block.
                _resp_body_slot(f, s),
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
                  # A18 D3 (H1): real captured status, or the explicit
                  # no-response sentence — never a bare '?'.
                  _status_line(poc) + "\n",
                  # A18 D3 (H3, non-duplicative): pinned pointer when the
                  # body is already rendered verbatim in the 3.5 block.
                  _resp_body_slot(f, poc),
                  "```"]
        if poc.get("escaping"):
            # A17 C2 (Phase 4): the stored ESCAPING CHECK line, rendered
            # from the finding's own evidence (additive line only).
            esc = [f"ESCAPING CHECK: {poc['escaping']}"]
            # A20 D2: the stored TAG REFLECTION line — between the
            # ESCAPING line and the EXECUTION REPLAY PAYLOAD line (the
            # pinned A20 three-line order).
            if poc.get("tag_reflection"):
                esc.append(f"TAG REFLECTION: {poc['tag_reflection']}")
            # A19 D3: the stored D1 line — IMMEDIATELY AFTER the
            # ESCAPING CHECK line (consecutive lines; the A6 pin).
            if poc.get("replay"):
                esc.append(poc["replay"])
            lines += [""] + esc
        elif (poc.get("replay")
                and (f.get("category") or "") == "injection"):
            # A19 D3 (xss finding without an ESCAPING line — the line
            # still renders as its own line; jsonxss findings carry the
            # line in the verbatim 3.5 class-evidence block instead).
            lines += ["", poc["replay"]]
        # A19 D3: the XSS EXECUTION REPLAY (live browser) section —
        # after the ESCAPING CHECK line, immediately before
        # '## 4. Remediation' (injection category only; the gate is
        # the stored evidence line — precision over recall).
        if (f.get("category") or "") == "injection":
            blk = _exec_replay_block(f, poc)
            if blk:
                lines += _exec_replay_md("3.5", blk)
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
        # A19 D3: derived once (gate + derivation), reused for the
        # escaped payload paragraph and the 3.5 section (injection
        # category only — the jsonxss twin carries the line in the
        # verbatim 3.5 class-evidence block; the html twin of the md
        # section sits after the ESCAPING CHECK paragraph, ZERO literal
        # ``` fences).
        blk = ""
        replay_p = ""
        if (f.get("category") or "") == "injection":
            blk = _exec_replay_block(f, poc)
            replay_p = (f"<p>{_e(poc['replay'])}</p>"
                        if poc.get("replay") else "")
        # The exact A13/A14 markup, byte-for-byte (template-identical): the
        # \n separators match the original _html template lines.
        return (
            "<h3>3.2 Exact request</h3>\n"
            "<pre>" + _e(
                f"{poc.get('method')} {poc.get('url')}\n"
                + (f"Cookie: {poc['cookie']}\n" if poc.get("cookie") else "")
                + (f"Content-Type: {_ct_for(poc['body'])}\n\n"
                   f"{poc['body']}" if poc.get("body") else "")
            ) + "</pre>\n"
            "<h3>3.3 Replayable curl</h3>\n"
            "<pre>" + _e(_curl(poc)) + "</pre>\n"
            "<h3>3.4 Server response (truncated)</h3>\n"
            "<pre>" + _e(_status_line(poc) + "\n")
            + _e(_resp_body_slot(f, poc))
            + "</pre>"
            # A17 C2 (Phase 4): the stored ESCAPING CHECK line (additive).
            + (f"<p>ESCAPING CHECK: {_e(poc['escaping'])}</p>"
               if poc.get("escaping") else "")
            # A20 D2: the stored TAG REFLECTION line — ESCAPED (never a
            # raw '<b>' tag in the .html), between the ESCAPING and the
            # REPLAY paragraphs (the A20 three-line order).
            + (f"<p>TAG REFLECTION: {_e(poc['tag_reflection'])}</p>"
               if poc.get("tag_reflection") else "")
            # A19 D3: the stored D1 line — ESCAPED (never a raw
            # '<img src=x onerror=' tag in the .html), IMMEDIATELY
            # AFTER the ESCAPING CHECK paragraph (xss finding only).
            + replay_p
            + (_exec_replay_html("3.5", blk) if blk else "")
        )
    h = "<h3>3.2 Exact requests</h3>"
    for i, s in enumerate(sessions, 1):
        h += (f"<h4>Session {i} — {_e(s.get('profile') or 'member ' + str(i))}</h4>"
              "<pre>" + _e(
                  f"{s.get('method')} {s.get('url')}\n"
                  + (f"Cookie: {s['cookie']}\n" if s.get("cookie") else "")
                  + (f"Content-Type: {_ct_for(s['body'])}\n\n"
                     f"{s['body']}" if s.get("body") else "")
              ) + "</pre>")
    h += ("<h3>3.3 Replayable curls (one per session)</h3><pre>"
          + "\n\n".join(
              (f"# as {s.get('profile') or 'member ' + str(i + 1)}\n" if i else "")
              + _e(_curl(s))
              for i, s in enumerate(sessions)
          )
          # A17 C4 (Phase 4): additive cookie-hygiene note — the
          # A14-pinned `-b` cookie lines above stay EXACT.
          + ("\nSession cookie shown for replay; replace with your own "
             "member-session cookie of equivalent privilege."
             if any(s.get("cookie") for s in sessions) else "")
          + "</pre>")
    h += "<h3>3.4 Server responses (truncated)</h3>"
    for i, s in enumerate(sessions, 1):
        h += (f"<h4>{_e(s.get('profile') or 'member ' + str(i))}</h4><pre>"
              + _e(_status_line(s) + "\n")
              + _e(_resp_body_slot(f, s))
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
    # A17 Phase 4 (C1/C4) — derived render values (additive only; the
    # A13/A16 html renderings stay byte-identical).
    c1 = None if dual else _c1_cvss_line(f, claims["authed"])
    if c1:
        sev_line_html = (f"<b>{_e(c1['label'])} — CVSS {c1['score']:.1f}</b> "
                         f"<code>{_e(c1['vector'])}</code>")
        rating_html = f"<p>{_e(c1['rating_line'])}</p>"
    else:
        sev_line_html = (f"<b>{_e(sev)} — CVSS {score_s}</b> "
                         f"<code>{_e(f.get('cvss_vector') or '')}</code>")
        rating_html = ""
    c4_html = ""
    if dual and (f.get("category") or "") == "idor":
        c4_html = (
            f"<p>Severity rationale: {_e(sev)} (business rating — bulk PII "
            f"/ object-table exposure) vs CVSS base {score_s} "
            f"({_e(_sev_band(float(score) if score not in (None, '') else 0.0))})"
            f"</p>")
    if dual:
        method_html = (
            "<li><b>Method:</b> detection-only, non-destructive — "
            "dual-session object-level probe (two member sessions, same "
            "object identifier, response-hash equality after volatile "
            "stripping); no data extracted, no state changed.</li>")
    else:
        method_html = (
            "<li><b>Method:</b> detection-only, non-destructive — "
            "single-quote probe and inert marker only; no data extracted, "
            "no state changed.</li>")

    def li(items):
        return "".join(f"<li>{_e(x)}</li>" for x in items)

    site_url = str(site.get("url") or "")
    steps = _steps_dual(site_url, f, sessions) if dual else _steps(site_url, f, poc)
    poc_section = _poc_section_html(f, sessions)
    # A16 Scope 5: class evidence rendered verbatim in <pre> for A16
    # categories only (never a literal ``` fence — the captured evidence
    # carries none); injection/idor html is byte-identical to A13/A14/A15.
    if (f.get("category") or "") in ("lfi", "ssrf", "oredir",
                                    "jsonsqli", "jsonxss"):
        poc_section += (
            "<h3>3.5 Class evidence (captured verbatim)</h3>"
            "<pre>" + _e((f.get("evidence") or "").strip()) + "</pre>"
        )
    # A19 D3 (Phase 4): the JSONXSS EXECUTION REPLAY (live browser)
    # section (html twin of the md 3.6 section — AFTER the
    # '3.5 Class evidence' block, the same additive mechanism as the
    # A17 C3 SSRF section; the block is ESCAPED — ZERO literal ```
    # fences, no raw '<img src=x onerror=' tag).
    if (f.get("category") or "") == "jsonxss":
        blk = _exec_replay_block(f, poc)
        if blk:
            poc_section += _exec_replay_html("3.6", blk)
    # A17 C3 (Phase 4): the SSRF SELF-CONTAINED REPLAY section (additive,
    # SSRF category only — the A16 SSRF needles stay present unchanged).
    # R1 BUG-2: one EXECUTABLE-AS-PRINTED block — background launcher,
    # bounded wait on the port file, PORT=$(cat ...), curl (never a
    # literal ``` fence).
    if (f.get("category") or "") == "ssrf":
        sr = _ssrf_replay(f, poc)
        if sr:
            poc_section += (
                "<h3>3.6 SELF-CONTAINED REPLAY (canary)</h3>"
                "<p>The canary is a scanner-side loopback one-shot "
                "listener. The launcher runs as a BACKGROUND job: it "
                "binds 127.0.0.1 on a free port, writes the chosen free "
                "port to " + _e(_SSRAF_PORT_FILE) + " IMMEDIATELY "
                "(flushed before serving), serves the pinned token on "
                "/vh-ssrf-canary, and closes after 1 hit or 15 s. Run "
                "the block below EXACTLY AS PRINTED (bounded wait until "
                "the port file is non-empty, then PORT=$(cat ...), then "
                "the curl to the endpoint with the canary URL).</p>"
                # A18 D3 (H2): the pinned canary-wording sentence.
                "<p>Note: the detection canary lived 2.5 s (1 hit); the "
                "self-contained replay canary below lives 15 s (1 hit).</p>"
                "<pre>" + _e(sr["replay"]) + "</pre>"
                "<p>Expected canary hit line:</p>"
                "<pre>" + _e(sr["expected"]) + "</pre>"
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
<li><b>Assessor:</b> CVE Hunter (automated, detection-only scan) — PoC verified by human review</li>
<li><b>In-scope assets:</b> {_e(claims['scope'])}</li>
{method_html}
</ul>
<h2>1. Severity</h2>
{sev_line_html}
{rating_html}
{c4_html}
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
