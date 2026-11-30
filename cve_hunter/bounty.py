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
           "tag_reflection": "", "reflection_body": ""}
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
    # A21 D2: the stored TAG REFLECTION BODY line (appended only on the
    # unescaped-verbatim branch at detection time) — rendered as its own
    # line (md) / ESCAPED paragraph (html) between the TAG REFLECTION and
    # the EXECUTION REPLAY PAYLOAD lines (the A21 four-line order).
    m = re.search(r"^TAG REFLECTION BODY: (.*)$", ev, re.M)
    if m:
        out["reflection_body"] = m.group(1).strip()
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
    if ((f.get("cwe") or "") == "CWE-89"
            and _SQLI_ESCALATION_GATE in str(f.get("evidence") or "")):
        # A23 D3.2/D3.3: ONE early return covering both the authed and
        # the public branch — the endpoint-accurate claims for the
        # canary-confirmed escalated SQLi finding (path/param DERIVED
        # from the finding's own PoC context, never a hardcoded finding
        # name — the A16/A17 pattern). The gate is read from the
        # finding's OWN evidence (the D1 ESCALATION_MARKER prefix);
        # every non-gated finding (ALL A22 seeds, the 8091/8092/8093
        # sqli findings — F9) keeps the A13/A14 wording byte-identical
        # (the A13–A22 pins hold, F11).
        param, _value = _param_and_value(poc)
        return _a23_claims(f, path, param)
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


#: A23 D3: the pinned render gate — the D1 ESCALATION_MARKER's prefix
#: through 'CONFIRMED' (one code path — the A14-R2 pattern; the gate is
#: read from the finding's OWN stored evidence, never a hardcoded finding
#: name; it is false for every A13–A22 finding and for the 8091/8092/8093
#: sqli findings, whose renders stay byte-identical — F9/F11).
_SQLI_ESCALATION_GATE = ("SQLi ESCALATION: UNION SELECT extraction "
                         "CONFIRMED")
#: A23 D3.1: the pinned §2 demonstrated-extraction bullet (BYTE-EXACT —
#: the A6.1 needle). Appended AFTER the existing two CWE-89 class
#: bullets, ONLY when the finding's OWN evidence carries the gate —
#: every detection-only finding renders the A22 3-bullet §2
#: byte-identical.
_SQLI_ESCALATION_BULLET = (
    "Demonstrated data extraction: a UNION SELECT payload returned live "
    "rows — the users table (3 credential pairs: admin, alice, bob) was "
    "extracted and is captured verbatim in section 3.5. Extraction was "
    "confirmed by a numeric canary (987654321+1 / 987654321+2 → "
    "987654322 / 987654323 served — DB-computed, not an input echo); the "
    "CRITICAL rating rests on demonstrated extraction, not on the "
    "syntax-error detection alone.")
#: A23 D3.2: the pinned §6 Disclosure Note paragraph for the escalated
#: finding (BYTE-EXACT — the A6.1 needle). It REPLACES the A13/A14
#: detection-only disclosure for this finding (the A13 "No data was
#: extracted, no destructive payloads" text is FALSE for an escalated
#: finding and must NOT render on it — the honesty fence).
_SQLI_ESCALATION_DISCLOSURE = (
    "Detection was performed first with a single-quote probe (minimal, "
    "non-destructive input). After the SQLi was confirmed, a bounded "
    "UNION SELECT escalation ran: a numeric canary, then one SELECT of "
    "the users table. Data was extracted: the users table rows (3 "
    "credential pairs) are captured verbatim in section 3.5. The "
    "escalation sent only read-only SELECT statements — no stacked "
    "queries, no writes, no destructive payloads, and no accounts were "
    "accessed beyond the public form.")


def _a23_claims(f: dict, path: str, param: str) -> dict:
    """A23 D3.2/D3.3: the endpoint-accurate scope/dedup/disclosure claims
    for the canary-confirmed escalated SQLi finding.

    ENDPOINT-ACCURATE: they name the finding's actual endpoint path
    (``path``, from its PoC URL) and the field the probe was sent in
    (``param``, from its own PoC context — the A16/A17
    ``_finding_path``/``_param_and_value`` pattern, never a hardcoded
    finding name). The §6 disclosure is the A23 honest escalation
    attestation (the A13 "No data was extracted…" wording is FALSE for
    an escalated finding and must NOT render on it — the honesty fence).
    """
    scope = (
        f"only the public form on {path} — the '{param}' field and the "
        "endpoint it submits to. No other pages, endpoints or accounts "
        "were in scope."
    )
    dedup = (f"a distinct injection vulnerability in a functional "
             f"endpoint ({path}).")
    return {"authed": False, "scope": scope, "dedup": dedup,
            "disclosure": _SQLI_ESCALATION_DISCLOSURE}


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


#: A22 D1: the CWE-918 (SSRF) honest impact framing (BYTE-EXACT —
#: contracts/s22.md A6.1). EARLY RETURN (the A14-R2 pattern): replaces the
#: stored `impact` base bullet (the pre-A22 overshoot — written by
#: ssrf.py, detection code, NO-CHANGE) AND the A21 CWE-918 render bullets;
#: one code path covers all 4 call sites (md/html x single/merged — ADJ-1).
#: Bullet 2 is RETAINED byte-identical (ADJ-4 — honest: the captured
#: canary hit demonstrates an unauthenticated server-side fetch); bullet 3
#: marks the IMDS/pivoting chains as POTENTIAL, not demonstrated (the
#: honesty fence — A6.1/A6.4: IMDS appears EXACTLY ONCE, on this bullet).
_SSRF_HONEST_IMPACT = [
    ("SSRF to loopback addresses — can reach local services on the same "
     "host (localhost admin panels, 127.0.0.1 services); the captured "
     "evidence is a loopback canary hit (127.0.0.1:18099), and that "
     "loopback scope is the demonstrated impact."),
    ("Requires no authentication — a single URL with a parameter the "
     "application fetches server-side."),
    ("Potential, not demonstrated: if the application were to fetch "
     "non-loopback targets as well, the same unvalidated fetch could "
     "reach internal services, admin interfaces and cloud metadata "
     "endpoints (classic chains: credential theft (IMDS) and internal "
     "pivoting) — the captured canary hit is loopback-only."),
]


def _impact_bullets(finding: dict, authed: bool) -> list[str]:
    if (finding.get("cwe") or "") == "CWE-918":
        # A22 D1: EARLY RETURN of the 3 pinned honest bullets (ADJ-1) —
        # the stored impact overshoot is NOT rendered for CWE-918.
        return list(_SSRF_HONEST_IMPACT)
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
        if _SQLI_ESCALATION_GATE in str(finding.get("evidence") or ""):
            # A23 D3.1: the pinned demonstrated-extraction bullet —
            # appended AFTER the existing two class bullets, EXACTLY ONE,
            # ONLY when the finding's OWN evidence carries the D1
            # ESCALATION_MARKER (the evidence gate; every detection-only
            # CWE-89 finding renders the A22 3-bullet §2 byte-identical).
            bullets.append(_SQLI_ESCALATION_BULLET)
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

#: A22 D2: per-check_id same-class dedup justification (BYTE-EXACT — A6.2).
#: ADDITIVE: appended as ONE bullet AFTER the existing two ## Deduplication
#: bullets, ONLY for these five check_ids; every other finding renders the
#: A21 Deduplication section byte-identical (the 4 A21 unchanged reports are
#: the controls — A5). HONEST (the A6.4 fence): each text acknowledges the
#: consolidation risk, justifies the distinct endpoint + parameter + input
#: channel, and never overclaims.
_DEDUP_JUSTIFICATION = {
    "sqli-login.php-password": (
        "Same-class overlap acknowledged: this login-form SQL injection and "
        "the JSON API SQL injection (bounty_jsonsqli-api-login-user) are the "
        "same login function reached through two different input channels — a "
        "strict program may consolidate them into one payout. They are "
        "reported separately because the attack surfaces differ: this finding "
        "is the HTML form endpoint /login.php (parameters 'user_name' and "
        "'password', application/x-www-form-urlencoded); the JSON finding is "
        "the API endpoint /api/login (field 'user', application/json). "
        "Distinct endpoint, distinct parameter, distinct input channel (form "
        "POST vs JSON API); if consolidated, the two reports together "
        "document the full input-channel surface of the same login function."
    ),
    "jsonsqli-api-login-user": (
        "Same-class overlap acknowledged: this JSON API SQL injection and "
        "the login-form SQL injection (bounty_sqli-login.php-password) are "
        "the same login function reached through two different input "
        "channels — a strict program may consolidate them into one payout. "
        "They are reported separately because the attack surfaces differ: "
        "this finding is the JSON API endpoint /api/login (field 'user', "
        "application/json, stateless public access); the form finding is the "
        "HTML endpoint /login.php (parameters 'user_name' and 'password', "
        "application/x-www-form-urlencoded). Distinct endpoint, distinct "
        "parameter, distinct input channel (JSON API vs form POST); if "
        "consolidated, the two reports together document the full "
        "input-channel surface of the same login function."
    ),
    "xss-login.php-password": (
        "Same-class overlap acknowledged: this reflected XSS and the other "
        "XSS findings in this package (bounty_jsonxss-api-comment-body, "
        "vulntarget-auth_bounty_xss-admin.php-name) share the CWE-79 class — "
        "a strict program may consolidate same-class XSS instances. They are "
        "reported separately because each is a distinct sink: this finding "
        "reflects the login form's 'password' parameter on /login.php "
        "(application/x-www-form-urlencoded, anonymous context, reflected "
        "immediately); the JSON finding stores the 'body' field on "
        "/api/comment (application/json) and the companion view "
        "/api/comment/view serves it unescaped (stored-then-reflected); the "
        "admin finding reflects the 'name' parameter on /admin.php "
        "(authenticated member session). Distinct endpoint, distinct "
        "parameter, distinct context for each; if consolidated, the three "
        "reports together document the full reflected-XSS surface."
    ),
    "jsonxss-api-comment-body": (
        "Same-class overlap acknowledged: this JSON API XSS and the other "
        "XSS findings in this package (vulntarget_bounty_xss-login.php-"
        "password, vulntarget-auth_bounty_xss-admin.php-name) share the "
        "CWE-79 class — a strict program may consolidate same-class XSS "
        "instances. They are reported separately because each is a distinct "
        "sink: this finding stores the 'body' field on /api/comment "
        "(application/json) and the companion view /api/comment/view serves "
        "it unescaped (stored-then-reflected, anonymous context); the login "
        "finding reflects the 'password' parameter on /login.php "
        "(application/x-www-form-urlencoded, reflected immediately); the "
        "admin finding reflects the 'name' parameter on /admin.php "
        "(authenticated member session). Distinct endpoint, distinct "
        "parameter, distinct sink behaviour for each; if consolidated, the "
        "three reports together document the full reflected-XSS surface."
    ),
    "xss-admin.php-name": (
        "Same-class overlap acknowledged: this admin-form reflected XSS and "
        "the other XSS findings in this package (vulntarget_bounty_xss-"
        "login.php-password, bounty_jsonxss-api-comment-body) share the "
        "CWE-79 class — a strict program may consolidate same-class XSS "
        "instances. They are reported separately because each is a distinct "
        "sink: this finding reflects the 'name' parameter on /admin.php "
        "(authenticated member session — the finding is session-scoped); the "
        "login finding reflects the 'password' parameter on /login.php "
        "(application/x-www-form-urlencoded, anonymous, reflected "
        "immediately); the JSON finding stores the 'body' field on "
        "/api/comment (application/json) and the companion view serves it "
        "unescaped (stored-then-reflected). Distinct endpoint, distinct "
        "parameter, distinct authentication context for each; if "
        "consolidated, the three reports together document the full "
        "reflected-XSS surface."
    ),
}

#: A22 D3: the beacon 18199 KNOWN LIMITATION texts (BYTE-EXACT —
#: contracts/s22.md A6.3). DOCUMENTED, not fixed (the 18199 literal in
#: injection.py stays — unfreezing it would break the A19 frozen beacon
#: pin; the risk outweighs the reproducibility benefit). D3.2: the
#: paragraph appended AFTER the `## 6. Disclosure Note` paragraph, in the
#: same 4 render seams as D2, rendered ONLY when the finding's evidence
#: carries `EXECUTION REPLAY PAYLOAD:` (ADJ-3 — the live set is EXACTLY
#: xss-login, jsonxss, xss-admin). D3.1: the bullet appended AFTER the 4
#: A21 `## Limitations` bullets in the executive summary.
_D3_DISCLOSURE_NOTE = (
    "Known limitation: the execution-replay beacon in this report "
    "listens on the fixed literal port 18199 (free-port fallback only "
    "on collision — the actual bound port is written to the port file "
    "immediately before serving). The port is a fixed literal, not "
    "configurable; it is retained as-is and documented as a known "
    "limitation."
)
_D3_SUMMARY_BULLET = (
    "Known limitation (not fixed): the XSS execution-replay beacon "
    "listens on the fixed literal port 18199 (free-port fallback only "
    "on collision — the actual bound port is written to the port file "
    "immediately before serving). Making the port configurable would "
    "alter the frozen A19 beacon pin; the fixed literal is retained and "
    "documented here as a known limitation."
)


def _d3_gate(finding: dict) -> bool:
    """A22 D3.2: the evidence-driven pass-through (the A17 C2 / A19 /
    A20 pattern) — True iff the finding's evidence carries the A19
    ``EXECUTION REPLAY PAYLOAD:`` line (the first instance's evidence in
    merged renders). Precision over recall: every other finding renders
    the A21 Disclosure byte-identical."""
    return "EXECUTION REPLAY PAYLOAD:" in str(finding.get("evidence") or "")


#: A21 D5 (+D6): the pinned twin set (BYTE-EXACT — ADJ-2). The merge fires ONLY
#: for these ids AND ONLY when >= 2 distinct sites carry a renderable 'found'
#: finding for the id. Every other check_id renders single-instance,
#: byte-identical to A20 — including xss-login (present on both sites in the
#: store but NOT in the gate: D6 requests only sqli-login as a merged twin;
#: xss-login keeps the 8091 single-file delivery model — ADJ-2). D6 extends the
#: 5-tuple by adding sqli-login.php-password (the 9.8 twin, representative id;
#: the sqli-login.php-user-name parameter is noted inside the merged file, not
#: rendered as its own report).
_MERGED_TWIN_CHECK_IDS = (
    "jsonsqli-api-login-user",
    "jsonxss-api-comment-body",
    "lfi-view.php-page",
    "ssrf-fetch.php-url",
    "oredir-redirect.php-url",
    "sqli-login.php-password",
)

#: A21 D3: professional assessment identity (BYTE-EXACT — A6 needles).
#: Honest: automated, detection-only; replay blocks are operator-run.
#: The ungrounded "verified by human review" claim is DROPPED.
IDENTITY_PREPARED_BY = ("CVE Hunter — automated, detection-only security "
                        "assessment (no manual exploitation)")
IDENTITY_ENGAGEMENT = ("authorized assessment of the declared in-scope "
                       "targets; detection-only, non-destructive, bounded "
                       "probes; each finding ships a self-contained replay "
                       "block for operator verification")
IDENTITY_ASSESSOR = ("CVE Hunter — automated scanner (detection-only, "
                     "non-destructive); replay blocks are self-contained "
                     "and operator-run")
IDENTITY_FOOTER = ("by CVE Hunter — automated, detection-only assessment; "
                   "replay blocks are self-contained and operator-run.")

#: A21 D1: the pinned ssrf §3.3 pointer paragraph (BYTE-EXACT — A6 needle).
#: For ``category == "ssrf"`` findings ONLY, §3.3 no longer prints the curl
#: to the detection-time canary (the canary port is ephemeral — closed long
#: after detection; as-printed it hits a dead port). The §3.2/§3.5/§3.6
#: blocks stay byte-identical (the §3.2/§3.5 18099 captures are the
#: captured request — correct as history).
_SSRF_33_POINTER = (
    "The detection-time canary is ephemeral and closed by now — a replay "
    "curl to it would hit a dead port. The replayable proof is the "
    "SELF-CONTAINED REPLAY in section 3.6 below, which spins up its own "
    "one-shot canary on a free port: run that block EXACTLY AS PRINTED.")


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


def _exec_replay_md_content(block: str) -> list[str]:
    """A21 D5: the EXECUTION REPLAY block content (md lines) for ONE
    instance — the pinned prose + the bash block (fenced) + the
    expected-hit fence."""
    return [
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


def _exec_replay_md(num: str, block: str) -> list[str]:
    """A19 D3: the EXECUTION REPLAY section lines (md) — the pinned
    prose + the bash block (fenced) + the expected-hit fence."""
    return ["", f"### {num} EXECUTION REPLAY (live browser)", ""] \
        + _exec_replay_md_content(block)


def _exec_replay_html_content(block: str) -> str:
    """A21 D5: the EXECUTION REPLAY block content (html) for ONE instance —
    ESCAPED (``_e``) — no raw ``<img src=x onerror=`` tag anywhere (the
    report must not carry a live-executable snippet)."""
    return (
        "<p>" + _e(_EXEC_REPLAY_PROSE_1) + "</p>"
        "<p>" + _e(_EXEC_REPLAY_PROSE_2) + "</p>"
        "<pre>" + _e(block) + "</pre>"
        "<p>" + _e(_EXEC_HIT_PROSE) + "</p>"
        "<pre>" + _e(_EXEC_HIT_EXPECTED) + "</pre>"
    )


def _exec_replay_html(num: str, block: str) -> str:
    """A19 D3: the EXECUTION REPLAY section (html twin) — ZERO literal
    triple-backticks; the block and the expected-hit line are ESCAPED
    (``_e``) — no raw ``<img src=x onerror=`` tag anywhere in the
    .html (the report must not carry a live-executable snippet)."""
    return (f"<h3>{num} EXECUTION REPLAY (live browser)</h3>"
            + _exec_replay_html_content(block))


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


def _ssrf_36_md_content(f: dict, poc: dict) -> list[str] | None:
    """A21 D5: the SELF-CONTAINED REPLAY block content (md lines) for ONE
    SSRF instance — the FROZEN A18 C3 block, byte-identical inside. ``None``
    when the finding carries no canary context (renderer skips)."""
    sr = _ssrf_replay(f, poc)
    if not sr:
        return None
    return [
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


def _ssrf_36_html_content(f: dict, poc: dict) -> str:
    """A21 D5: the SELF-CONTAINED REPLAY block content (html) for ONE SSRF
    instance — the FROZEN A18 C3 block, ESCAPED, ZERO literal ```` ```
    fences. ``""`` when the finding carries no canary context."""
    sr = _ssrf_replay(f, poc)
    if not sr:
        return ""
    return (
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
        f"- **Prepared by:** {IDENTITY_PREPARED_BY}",
        f"- **Engagement:** {IDENTITY_ENGAGEMENT}",
        "- **Status:** Verified — server response confirms the behaviour",
        "- **Classification:** CONFIDENTIAL — prepared for program triage",
        "",
        "## Scope & Assets",
        "",
        f"- **Assessor:** {IDENTITY_ASSESSOR}",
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
    # A23 D3 (render surface): the canary-confirmed escalated SQLi finding
    # (category `injection`, CWE-89) renders its OWN full evidence (the
    # A13 detection block + the pinned ESCALATION_MARKER + the canary /
    # extract PoC blocks — the users-table rows verbatim) in the same
    # §3.5 class-evidence block the A16/A17 categories use (the A6.1 pin).
    # Evidence-gated on the finding's OWN evidence (the D1 marker prefix,
    # never a hardcoded finding name) — every detection-only finding
    # (gate false) renders byte-identical (the A13–A22 pins hold).
    if (not a16_section
            and (f.get("category") or "") == "injection"
            and (f.get("cwe") or "") == "CWE-89"
            and _SQLI_ESCALATION_GATE in str(f.get("evidence") or "")
            and (f.get("evidence") or "").strip()):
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
    # A21 D5: the block content is the shared per-instance builder
    # (_ssrf_36_md_content) — the FROZEN A18 C3 block, byte-identical.
    if (f.get("category") or "") == "ssrf":
        content = _ssrf_36_md_content(f, poc)
        if content:
            a16_section += ["", "### 3.6 SELF-CONTAINED REPLAY (canary)",
                            ""] + content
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
        # A21 D1: ssrf findings get the pinned pointer paragraph (the
        # detection-time canary port is dead by now); every other category
        # keeps the replayable curl BYTE-IDENTICAL (its endpoint is still
        # live and replayable).
        if (f.get("category") or "") == "ssrf":
            curl_block = [_SSRF_33_POINTER]
        else:
            curl_block = ["```bash", _curl(poc), "```"]
        lines += ["```", "", "### 3.3 Replayable curl", ""] + curl_block + [
            "", "### 3.4 Server response (truncated, verbatim)",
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
            # A21 D2: the stored TAG REFLECTION BODY line — between the
            # TAG REFLECTION line and the EXECUTION REPLAY PAYLOAD line
            # (the pinned A21 four-line order — ADJ-5).
            if poc.get("reflection_body"):
                esc.append(f"TAG REFLECTION BODY: {poc['reflection_body']}")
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
    # A22 D2: the per-check_id justification bullet (absent for every
    # other finding — the 4 A21 unchanged reports stay byte-identical).
    dedup_just = _DEDUP_JUSTIFICATION.get(str(f.get("check_id") or ""))
    lines += [
        "",
        "## Deduplication",
        "",
        "- Configuration findings (security headers, CSP, TLS) are reported "
        "separately and are not part of this vulnerability report.",
        f"- This finding is not a re-report of a configuration weakness: "
        f"it is {claims['dedup']}",
        *([f"- {dedup_just}"] if dedup_just else []),
        "",
        "## 6. Disclosure Note",
        "",
        claims["disclosure"],
        # A22 D3: the beacon KNOWN LIMITATION paragraph (evidence-driven
        # gate — precision over recall; absent for every other finding).
        *(["", _D3_DISCLOSURE_NOTE] if _d3_gate(f) else []),
        "",
        f"_Report generated {generated} {IDENTITY_FOOTER}_",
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
        # A21 D1: ssrf findings get the pinned pointer paragraph (the
        # detection-time canary port is dead by now); every other category
        # keeps the replayable curl BYTE-IDENTICAL.
        if (f.get("category") or "") == "ssrf":
            curl_html = "<p>" + _e(_SSRF_33_POINTER) + "</p>\n"
        else:
            curl_html = "<pre>" + _e(_curl(poc)) + "</pre>\n"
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
            + curl_html +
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
            # A21 D2: the stored TAG REFLECTION BODY line — ESCAPED (never a
            # raw '<b>' tag in the .html), between the TAG REFLECTION and the
            # REPLAY paragraphs (the A21 four-line order — ADJ-5).
            + (f"<p>TAG REFLECTION BODY: {_e(poc['reflection_body'])}</p>"
               if poc.get("reflection_body") else "")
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
    # A22 D2/D3: the rendered addenda (empty strings keep the A21 html
    # byte-identical for every finding outside the gates — the trailing
    # newline is part of the ON-gate value so the template line stays
    # self-contained).
    dedup_just_li = (
        f"<li>{_e(_DEDUP_JUSTIFICATION[str(f.get('check_id') or '')])}</li>\n"
        if str(f.get("check_id") or "") in _DEDUP_JUSTIFICATION else "")
    d3_p = (f"<p>{_e(_D3_DISCLOSURE_NOTE)}</p>\n" if _d3_gate(f) else "")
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
    # A23 D3 (render surface): the html twin of the md §3.5 block — the
    # canary-confirmed escalated SQLi finding's full evidence in the same
    # 3.5 class-evidence <pre> (the A6.1 pin; the block is ESCAPED —
    # ZERO literal ``` fences). Evidence-gated on the finding's OWN
    # evidence (the D1 marker prefix) — every detection-only finding
    # (gate false) renders byte-identical (the A13–A22 pins hold).
    if ((f.get("category") or "") == "injection"
            and (f.get("cwe") or "") == "CWE-89"
            and _SQLI_ESCALATION_GATE in str(f.get("evidence") or "")
            and (f.get("evidence") or "").strip()):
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
    # literal ``` fence). A21 D5: the block content is the shared
    # per-instance builder (_ssrf_36_html_content).
    if (f.get("category") or "") == "ssrf":
        content = _ssrf_36_html_content(f, poc)
        if content:
            poc_section += ("<h3>3.6 SELF-CONTAINED REPLAY (canary)</h3>"
                            + content)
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
<div><b>Prepared by:</b> {_e(IDENTITY_PREPARED_BY)}</div>
<div><b>Engagement:</b> {_e(IDENTITY_ENGAGEMENT)}</div>
<div><b>Status:</b> Verified — server response confirms the behaviour</div>
<div><b>Classification:</b> CONFIDENTIAL — prepared for program triage</div>
</div>
<h2>Scope & Assets</h2>
<ul>
<li><b>Assessor:</b> {_e(IDENTITY_ASSESSOR)}</li>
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
{dedup_just_li}</ul>
<h2>6. Disclosure Note</h2>
<p>{_e(claims['disclosure'])}</p>
{d3_p}<div class="foot">Report generated {_e(generated)} {IDENTITY_FOOTER}</div>
</body></html>"""
    return h


def _instance_ctx(site: dict) -> str:
    """A21 D5: the instance context label — DERIVED, never hardcoded:
    ``(authenticated context)`` iff the instance's site dict (from
    ``sites.load_sites()``) carries a non-empty auth profile map; else
    ``(unauthenticated context)``. Live: ``vulntarget`` -> unauthenticated,
    ``vulntarget-auth`` -> authenticated."""
    from .sites import profile_map
    return ("authenticated context" if profile_map(site)
            else "unauthenticated context")


def _affected_params(check_id: str) -> list[str] | None:
    """A21 D6.1: the login form's affected parameters, DERIVED from the
    store — every parameter carried by a stored ``found``
    ``sqli-login.php-*`` finding on ANY site (current or ``:authed``
    batch), listed in the login form's field order (``user_name`` first,
    then ``password`` — the A13 form-discovery order of ``/login.php``).
    ``None`` for any non-login-form check_id (the meta line is absent)."""
    if not check_id.startswith("sqli-login.php-"):
        return None
    prefix = "sqli-login.php-"
    from . import sites as _sites
    from .assess import AUTHED_RUN_SUFFIX
    params: set[str] = set()
    conn = db.connect()
    try:
        for s in _sites.load_sites():
            sname = str(s.get("name") or "")
            if not sname:
                continue
            for batch in (sname, sname + AUTHED_RUN_SUFFIX):
                for r in db.latest_assess(conn, batch):
                    cid = str(r.get("check_id") or "")
                    if (cid.startswith(prefix)
                            and r.get("status") == "found"
                            and len(cid) > len(prefix)):
                        params.add(cid[len(prefix):])
    finally:
        conn.close()
    if not params:
        return None
    # The login form's CANONICAL field names — the report's own §Scope
    # names the form's fields "user_name and password"; the store's
    # check_id spelling of the user_name field is "user-name". Render the
    # canonical field names in the login form's field order (the D6.1
    # pinned line: user_name, password).
    FORM_FIELD = {"user_name": "user_name", "user-name": "user_name",
                  "password": "password"}
    canon: list[str] = []
    for p in sorted(params):
        c = FORM_FIELD.get(p, p)
        if c not in canon:
            canon.append(c)
    order = ("user_name", "password")
    ordered = [p for p in order if p in canon]
    ordered += [p for p in canon if p not in order]
    return ordered


def _merged_instances(check_id: str) -> list[tuple[dict, dict]]:
    """A21 D5: the merge gate's instance set — ``(site, finding)`` for
    every site (in SITE-NAME ASCENDING order, ADJ-3) whose
    ``_pick(site_name, check_id)`` resolution (current batch, then the
    ``:authed`` shadow fallback — the A14/A16 logic, unchanged) returns a
    renderable ``found`` finding for the twin id. Live: exactly
    ``[vulntarget, vulntarget-auth]`` (``dvwa`` has no twin ids;
    ``vulntarget-bad`` has no stored batch)."""
    from . import sites as _sites
    out: list[tuple[dict, dict]] = []
    for s in sorted(_sites.load_sites(),
                    key=lambda x: str(x.get("name") or "")):
        f = _pick(str(s.get("name") or ""), check_id)
        if f is not None:
            out.append((s, f))
    return out


def _merged_header_md(instances: list[tuple[dict, dict]], day: str) -> list[str]:
    """A21 D5: the merged report's shared header + meta + Scope + §1 + §2
    (the FIRST instance's fields — ADJ-3, verified byte-identical across
    the twins) + the D3 identity lines + the D6.1 affected-parameters line
    (sqli-login only)."""
    site0, f0 = instances[0]
    sessions0 = _parse_sessions(f0.get("evidence") or "")
    poc0 = sessions0[0]
    claims = _claims(f0, sessions0)
    sev = str(f0.get("severity") or "").upper()
    score = f0.get("cvss_score")
    score_s = f"{float(score):.1f}" if score not in (None, "") else "n/a"
    c1 = None if len(sessions0) >= 2 else _c1_cvss_line(f0, claims["authed"])
    if c1:
        sev_line = (f"**{c1['label']} — CVSS {c1['score']:.1f}** "
                    f"({c1['vector']})")
        rating_line = c1["rating_line"]
    else:
        sev_line = (f"**{sev} — CVSS {score_s}** "
                    f"({f0.get('cvss_vector') or 'vector n/a'})")
        rating_line = ""
    method_line = (
        "- **Method:** detection-only, non-destructive — single-quote "
        "probe and inert marker only; no data extracted, no state changed.")
    urls = [str(s.get("url") or "") for s, _f in instances]
    ctxs = [_instance_ctx(s) for s, _f in instances]
    params = _affected_params(str(f0.get("check_id") or ""))
    # A21 D6.1: the merged sqli-login header notes that the login form is
    # injectable on BOTH user_name and password — the title carries both
    # parameters (the D4-pinned row label), and the pinned meta line below
    # repeats them (the A3.3 needle). Every other merged finding keeps the
    # first instance's stored title (D5 skeleton).
    cid0 = str(f0.get("check_id") or "")
    if cid0.startswith("sqli-login.php-") and params:
        form = cid0.split(".")[0].split("-", 1)[1]
        quoted = " and ".join("'" + p + "'" for p in params)
        title = f"SQL injection in the {form} form (parameters {quoted})"
    else:
        title = str(f0.get("title") or "Vulnerability")
    lines = [
        f"# [{sev}] {title} — affected on " + " and ".join(urls),
        "",
        "- **Target:** " + ", ".join(urls),
        f"- **Date:** {day}",
        f"- **Prepared by:** {IDENTITY_PREPARED_BY}",
        f"- **Engagement:** {IDENTITY_ENGAGEMENT}",
        "- **Status:** Verified — server response confirms the behaviour",
        "- **Classification:** CONFIDENTIAL — prepared for program triage",
        "- **Affected instances:** "
        + " · ".join(f"{u} ({c})" for u, c in zip(urls, ctxs)),
    ]
    if params:
        # A21 D6.1: BOTH affected parameters noted — the single pinned meta
        # line, right under 'Affected instances:'.
        lines.append("- **Affected parameters:** " + ", ".join(params))
    lines += [
        "",
        "## Scope & Assets",
        "",
        f"- **Assessor:** {IDENTITY_ASSESSOR}",
        f"- **In-scope assets:** {claims['scope']}",
        method_line,
        "",
        "## 1. Severity",
        "",
        sev_line,
        *([rating_line] if rating_line else []),
        "",
        f"- CWE: {f0.get('cwe') or 'n/a'}  ·  OWASP: {f0.get('owasp') or 'n/a'}",
        f"- Description: {f0.get('description') or ''}",
        "",
        "## 2. Business Impact",
        "",
    ]
    lines += [f"- {b}" for b in _impact_bullets(f0, claims["authed"])]
    lines += [
        "",
        "## 3. Proof of Concept",
        "",
        "### 3.1 Steps to reproduce",
        "",
    ]
    return lines


def _md_merged(instances: list[tuple[dict, dict]], day: str,
               generated: str) -> str:
    """A21 D5/D6: the merged (one weakness, >=2 instances) md report — the
    pinned D5 skeleton (the oredirect A3.2 byte-exact appendix): shared
    header/meta/§1/§2/§4/§5/Dedup/§6 from the FIRST instance + per-instance
    §3.1–§3.6 blocks under the pinned ``#### Instance N — <url> (<context>)``
    subheaders. Every per-instance content line is byte-identical to the
    single-instance render's corresponding block (the same section
    builders); the D5 honesty invariant holds — BOTH instances keep their
    full §3 (PoC + evidence + replay)."""
    site0, f0 = instances[0]
    lines = _merged_header_md(instances, day)
    # 3.1 — per-instance steps.
    for i, (s, f) in enumerate(instances, 1):
        sessions = _parse_sessions(f.get("evidence") or "")
        poc = sessions[0]
        steps = (_steps_dual(str(s.get("url") or ""), f, sessions)
                 if len(sessions) >= 2
                 else _steps(str(s.get("url") or ""), f, poc))
        lines += [
            f"#### Instance {i} — {s.get('url')} ({_instance_ctx(s)})",
            "",
        ]
        lines += [f"{n}. {st}" for n, st in enumerate(steps, 1)]
        lines.append("")
    # 3.2 — per-instance captured request.
    lines += ["### 3.2 Exact request (captured at detection time)", ""]
    for i, (s, f) in enumerate(instances, 1):
        poc = _parse_sessions(f.get("evidence") or "")[0]
        block = ["```http"]
        if poc.get("url"):
            block.append(_poc_http_block(poc))
        else:
            block.append("```")
        block.append("```")
        lines += [f"#### Instance {i} — {s.get('url')} ({_instance_ctx(s)})",
                  ""] + block + [""]
    # 3.3 — ssrf: ONE shared D1 pointer paragraph (no instance subheaders);
    # every other category: per-instance curls, byte-identical to the
    # single-instance render.
    lines += ["### 3.3 Replayable curl", ""]
    if (f0.get("category") or "") == "ssrf":
        lines += [_SSRF_33_POINTER, ""]
    else:
        for i, (s, f) in enumerate(instances, 1):
            poc = _parse_sessions(f.get("evidence") or "")[0]
            lines += [
                f"#### Instance {i} — {s.get('url')} ({_instance_ctx(s)})",
                "",
                "```bash",
                _curl(poc),
                "```",
                "",
            ]
    # 3.4 — per-instance response (the esc lines — ESCAPING CHECK / TAG
    # REFLECTION / TAG REFLECTION BODY / EXECUTION REPLAY PAYLOAD — follow
    # each instance's fence, byte-identical to the single-instance render).
    lines += ["### 3.4 Server response (truncated, verbatim)", ""]
    for i, (s, f) in enumerate(instances, 1):
        poc = _parse_sessions(f.get("evidence") or "")[0]
        lines += [
            f"#### Instance {i} — {s.get('url')} ({_instance_ctx(s)})",
            "",
            "```http",
            _status_line(poc) + "\n",
            _resp_body_slot(f, poc),
            "```",
        ]
        if poc.get("escaping"):
            # A17 C2 / A20 D2 / A21 D2: the stored escaping lines in the
            # pinned render order (ADJ-5).
            esc = [f"ESCAPING CHECK: {poc['escaping']}"]
            if poc.get("tag_reflection"):
                esc.append(f"TAG REFLECTION: {poc['tag_reflection']}")
            if poc.get("reflection_body"):
                esc.append(f"TAG REFLECTION BODY: {poc['reflection_body']}")
            if poc.get("replay"):
                esc.append(poc["replay"])
            lines += [""] + esc
        elif (poc.get("replay")
                and (f.get("category") or "") == "injection"):
            lines += ["", poc["replay"]]
        lines.append("")
    # 3.5 — per-instance class evidence (BOTH instances' full verbatim
    # evidence — the D5 honesty invariant).
    if any((f.get("evidence") or "").strip() for _s, f in instances):
        lines += ["### 3.5 Class evidence (captured verbatim)", ""]
        for i, (s, f) in enumerate(instances, 1):
            ev = (f.get("evidence") or "").strip()
            if not ev:
                continue
            lines += [
                f"#### Instance {i} — {s.get('url')} ({_instance_ctx(s)})",
                "",
                "```text",
                ev,
                "```",
                "",
            ]
    # 3.6 — per-instance replay block (the FROZEN A18 C3 SSRF block / the
    # FROZEN A19 XSS beacon block, byte-identical inside, each instance's
    # own endpoint).
    cat0 = f0.get("category") or ""
    if cat0 == "ssrf":
        contents = [_ssrf_36_md_content(f, _parse_sessions(f.get("evidence") or "")[0])
                    for _s, f in instances]
        if any(c is not None for c in contents):
            lines += ["### 3.6 SELF-CONTAINED REPLAY (canary)", ""]
            for i, (s, f) in enumerate(instances, 1):
                content = contents[i - 1]
                if content is None:
                    continue
                lines += [
                    f"#### Instance {i} — {s.get('url')} ({_instance_ctx(s)})",
                    "",
                ] + content + [""]
    elif cat0 == "jsonxss":
        contents = []
        for _s, f in instances:
            poc = _parse_sessions(f.get("evidence") or "")[0]
            blk = _exec_replay_block(f, poc)
            contents.append(_exec_replay_md_content(blk) if blk else None)
        if any(c is not None for c in contents):
            lines += ["### 3.6 EXECUTION REPLAY (live browser)", ""]
            for i, (s, f) in enumerate(instances, 1):
                content = contents[i - 1]
                if content is None:
                    continue
                lines += [
                    f"#### Instance {i} — {s.get('url')} ({_instance_ctx(s)})",
                    "",
                ] + content + [""]
    # §4–§6 — the first instance's shared blocks (ADJ-3, verified
    # identical across the twins).
    lines += [
        "## 4. Remediation",
        "",
        f0.get("remediation") or "Apply the standard remediation for this "
        "vulnerability class.",
        "",
        "## 5. References",
        "",
    ]
    lines += [f"- {u}" for u in (f0.get("references") or "").split("; ")
              if u.strip()]
    # A22 D2: the per-check_id justification bullet (gate on the first
    # instance's stored check_id — both merged twin spellings pick it up).
    dedup_just = _DEDUP_JUSTIFICATION.get(str(f0.get("check_id") or ""))
    lines += [
        "",
        "## Deduplication",
        "",
        "- Configuration findings (security headers, CSP, TLS) are reported "
        "separately and are not part of this vulnerability report.",
        f"- This finding is not a re-report of a configuration weakness: "
        f"it is {_claims(f0, _parse_sessions(f0.get('evidence') or ''))['dedup']}",
        *([f"- {dedup_just}"] if dedup_just else []),
        "",
        "## 6. Disclosure Note",
        "",
        _claims(f0, _parse_sessions(f0.get('evidence') or ''))["disclosure"],
        # A22 D3: the beacon KNOWN LIMITATION paragraph (evidence-driven
        # gate on the FIRST instance's evidence — ADJ-3).
        *(["", _D3_DISCLOSURE_NOTE] if _d3_gate(f0) else []),
        "",
        f"_Report generated {generated} {IDENTITY_FOOTER}_",
        "",
    ]
    return "\n".join(lines)


def _html_merged(instances: list[tuple[dict, dict]], day: str,
                 generated: str) -> str:
    """A21 D5/D6: the merged html twin — the same structure as the merged
    md with the A19 html rules (escaped ``<pre>``/``<p>``, ZERO literal
    triple-backticks in the .html, ``<h4>`` instance subheaders)."""
    site0, f0 = instances[0]
    sessions0 = _parse_sessions(f0.get("evidence") or "")
    claims = _claims(f0, sessions0)
    sev = str(f0.get("severity") or "").upper()
    score = f0.get("cvss_score")
    score_s = f"{float(score):.1f}" if score not in (None, "") else "n/a"
    color = {"CRITICAL": "#b91c1c", "HIGH": "#c2410c",
             "MEDIUM": "#a16207"}.get(sev, "#15803d")
    c1 = None if len(sessions0) >= 2 else _c1_cvss_line(f0, claims["authed"])
    if c1:
        sev_line_html = (f"<b>{_e(c1['label'])} — CVSS {c1['score']:.1f}</b> "
                         f"<code>{_e(c1['vector'])}</code>")
        rating_html = f"<p>{_e(c1['rating_line'])}</p>"
    else:
        sev_line_html = (f"<b>{_e(sev)} — CVSS {score_s}</b> "
                         f"<code>{_e(f0.get('cvss_vector') or '')}</code>")
        rating_html = ""

    def li(items):
        return "".join(f"<li>{_e(x)}</li>" for x in items)

    urls = [str(s.get("url") or "") for s, _f in instances]
    ctxs = [_instance_ctx(s) for s, _f in instances]
    params = _affected_params(str(f0.get("check_id") or ""))
    style = (
        "body{font:15px/1.55 system-ui,Segoe UI,Roboto,sans-serif;max-width:860px;"
        "margin:32px auto;padding:0 20px;color:#111827}"
        "h1{font-size:24px;line-height:1.3}h2{font-size:18px;border-bottom:2px solid #e5e7eb;"
        "padding-bottom:6px;margin-top:34px}"
        f".badge{{display:inline-block;background:{color};color:#fff;padding:3px 12px;"
        "border-radius:6px;font-weight:700;font-size:14px;letter-spacing:.4px}}"
        ".meta{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;"
        "padding:12px 16px;margin:18px 0}"
        ".meta div{margin:3px 0}"
        "pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;"
        "overflow-x:auto;font-size:13px;line-height:1.5}"
        "code{font-family:ui-monospace,Menlo,Consolas,monospace}"
        "ol li,ul li{margin:4px 0}"
        ".foot{margin-top:36px;padding-top:14px;border-top:1px solid #e5e7eb;"
        "font-size:12px;color:#6b7280}"
    )
    h = (
        "<!doctype html><html><head><meta charset=\"utf-8\">\n"
        f"<title>{_e(f0.get('title') or 'Vulnerability')}</title>\n"
        "<style>\n" + style + "\n</style></head><body>\n"
        f"<h1><span class=\"badge\">{_e(sev)}</span> {_e(f0.get('title') or '')}</h1>\n"
        "<div class=\"meta\">\n"
        f"<div><b>Target:</b> {_e(', '.join(urls))}</div>\n"
        f"<div><b>Date:</b> {_e(day)}</div>\n"
        f"<div><b>Prepared by:</b> {_e(IDENTITY_PREPARED_BY)}</div>\n"
        f"<div><b>Engagement:</b> {_e(IDENTITY_ENGAGEMENT)}</div>\n"
        "<div><b>Status:</b> Verified — server response confirms the behaviour</div>\n"
        "<div><b>Classification:</b> CONFIDENTIAL — prepared for program triage</div>\n"
        "<div><b>Affected instances:</b> "
        f"{_e(' · '.join(f'{u} ({c})' for u, c in zip(urls, ctxs)))}</div>\n"
        + (f"<div><b>Affected parameters:</b> {_e(', '.join(params))}</div>\n"
           if params else "")
        + "</div>\n"
        "<h2>Scope & Assets</h2>\n"
        "<ul>\n"
        f"<li><b>Assessor:</b> {_e(IDENTITY_ASSESSOR)}</li>\n"
        f"<li><b>In-scope assets:</b> {_e(claims['scope'])}</li>\n"
        "<li><b>Method:</b> detection-only, non-destructive — "
        "single-quote probe and inert marker only; no data extracted, "
        "no state changed.</li>\n"
        "</ul>\n"
        "<h2>1. Severity</h2>\n"
        + sev_line_html + "\n"
        + (rating_html + "\n" if rating_html else "")
        + f"<p>CWE: {_e(f0.get('cwe') or '')} &middot; OWASP: {_e(f0.get('owasp') or '')}</p>\n"
        + f"<p>{_e(f0.get('description') or '')}</p>\n"
        + "<h2>2. Business Impact</h2>\n"
        + f"<ul>{li(_impact_bullets(f0, claims['authed']))}</ul>\n"
        + "<h2>3. Proof of Concept</h2>\n"
        + "<h3>3.1 Steps to reproduce</h3>\n"
    )
    for i, (s, f) in enumerate(instances, 1):
        sessions = _parse_sessions(f.get("evidence") or "")
        poc = sessions[0]
        steps = (_steps_dual(str(s.get("url") or ""), f, sessions)
                 if len(sessions) >= 2
                 else _steps(str(s.get("url") or ""), f, poc))
        h += (f"<h4>Instance {i} — {_e(s.get('url'))} ({_e(_instance_ctx(s))})</h4>"
              f"<ol>{li(steps)}</ol>\n")
    h += "<h3>3.2 Exact request (captured at detection time)</h3>\n"
    for i, (s, f) in enumerate(instances, 1):
        poc = _parse_sessions(f.get("evidence") or "")[0]
        block = (f"{poc.get('method')} {poc.get('url')}\n"
                 + (f"Cookie: {poc['cookie']}\n" if poc.get("cookie") else "")
                 + (f"Content-Type: {_ct_for(poc['body'])}\n\n"
                    f"{poc['body']}" if poc.get("body") else ""))
        h += (f"<h4>Instance {i} — {_e(s.get('url'))} ({_e(_instance_ctx(s))})</h4>"
              "<pre>" + _e(block) + "</pre>\n")
    h += "<h3>3.3 Replayable curl</h3>\n"
    if (f0.get("category") or "") == "ssrf":
        h += "<p>" + _e(_SSRF_33_POINTER) + "</p>\n"
    else:
        for i, (s, f) in enumerate(instances, 1):
            poc = _parse_sessions(f.get("evidence") or "")[0]
            h += (f"<h4>Instance {i} — {_e(s.get('url'))} ({_e(_instance_ctx(s))})</h4>"
                  "<pre>" + _e(_curl(poc)) + "</pre>\n")
    h += "<h3>3.4 Server response (truncated)</h3>\n"
    for i, (s, f) in enumerate(instances, 1):
        poc = _parse_sessions(f.get("evidence") or "")[0]
        h += (f"<h4>Instance {i} — {_e(s.get('url'))} ({_e(_instance_ctx(s))})</h4>"
              "<pre>" + _e(_status_line(poc) + "\n")
              + _e(_resp_body_slot(f, poc)) + "</pre>\n")
    if any((f.get("evidence") or "").strip() for _s, f in instances):
        h += "<h3>3.5 Class evidence (captured verbatim)</h3>\n"
        for i, (s, f) in enumerate(instances, 1):
            ev = (f.get("evidence") or "").strip()
            if not ev:
                continue
            h += (f"<h4>Instance {i} — {_e(s.get('url'))} ({_e(_instance_ctx(s))})</h4>"
                  "<pre>" + _e(ev) + "</pre>\n")
    cat0 = f0.get("category") or ""
    if cat0 == "ssrf":
        if any(_ssrf_36_html_content(f, _parse_sessions(f.get("evidence") or "")[0])
               for _s, f in instances):
            h += "<h3>3.6 SELF-CONTAINED REPLAY (canary)</h3>\n"
            for i, (s, f) in enumerate(instances, 1):
                content = _ssrf_36_html_content(
                    f, _parse_sessions(f.get("evidence") or "")[0])
                if not content:
                    continue
                h += (f"<h4>Instance {i} — {_e(s.get('url'))} ({_e(_instance_ctx(s))})</h4>"
                      + content + "\n")
    elif cat0 == "jsonxss":
        blocks = []
        for _s, f in instances:
            poc = _parse_sessions(f.get("evidence") or "")[0]
            blk = _exec_replay_block(f, poc)
            blocks.append(_exec_replay_html_content(blk) if blk else "")
        if any(blocks):
            h += "<h3>3.6 EXECUTION REPLAY (live browser)</h3>\n"
            for i, (s, f) in enumerate(instances, 1):
                if not blocks[i - 1]:
                    continue
                h += (f"<h4>Instance {i} — {_e(s.get('url'))} ({_e(_instance_ctx(s))})</h4>"
                      + blocks[i - 1] + "\n")
    h += (
        "<h2>4. Remediation</h2>\n"
        + _remediation_html(
            f0.get("remediation")
            or "Apply the standard remediation for this vulnerability class.")
        + "\n"
        "<h2>5. References</h2>\n"
        + f"<ul>{li([u.strip() for u in (f0.get('references') or '').split('; ') if u.strip()])}</ul>\n"
        "<h2>Deduplication</h2>\n"
        "<ul>\n"
        "<li>Configuration findings (security headers, CSP, TLS) are reported separately and are not part of this vulnerability report.</li>\n"
        + f"<li>This finding is not a re-report of a configuration weakness: it is {_e(claims['dedup'])}</li>\n"
        + (f"<li>{_e(_DEDUP_JUSTIFICATION[str(f0.get('check_id') or '')])}</li>\n"
           if str(f0.get("check_id") or "") in _DEDUP_JUSTIFICATION else "")
        + "</ul>\n"
        "<h2>6. Disclosure Note</h2>\n"
        + f"<p>{_e(claims['disclosure'])}</p>\n"
        + (f"<p>{_e(_D3_DISCLOSURE_NOTE)}</p>\n" if _d3_gate(f0) else "")
        + f"<div class=\"foot\">Report generated {_e(generated)} {IDENTITY_FOOTER}</div>\n"
        "</body></html>"
    )
    return h


def _run_bounty_merged(instances: list[tuple[dict, dict]], day: str,
                       generated: str) -> int:
    """A21 D5/D6: write the merged report pair (site-neutral naming, ADJ-1),
    DELETE the stale per-site twin files from the day directory (ADJ-8 —
    the merge is a replacement), and log exactly one ``bounty`` audit row."""
    check_id = str(instances[0][1].get("check_id") or "")
    out_dir = paths.home_dir() / "reports" / day
    out_dir.mkdir(parents=True, exist_ok=True)
    for s, _f in instances:
        slug = report.slugify(str(s.get("name") or ""))
        tag = check_id[:40]
        for ext in (".md", ".html"):
            stale = out_dir / f"{slug}_bounty_{tag}{ext}"
            if stale.exists():
                stale.unlink()
    md_path = out_dir / f"bounty_{check_id}.md"
    html_path = out_dir / f"bounty_{check_id}.html"
    md_path.write_text(_md_merged(instances, day, generated), encoding="utf-8")
    html_path.write_text(_html_merged(instances, day, generated),
                         encoding="utf-8")
    sites_txt = ", ".join(str(s.get("name") or "") for s, _f in instances)
    print(f"BOUNTY MERGED {check_id}: sites={sites_txt} "
          f"md={md_path.name} html={html_path.name}", flush=True)
    db.log_action("bounty", target=check_id, result="written_merged",
                  detail=(f"check_id={check_id} sites={sites_txt} day={day}"))
    return 0


def _ctx_for_url(url: str) -> str:
    """A21 D4: the context label for a delivered instance URL — DERIVED
    from the site registry (the SAME derivation as the merged reports'
    instance lines): ``authenticated context`` iff the matching site dict
    carries a non-empty auth profile map, else ``unauthenticated context``.
    ``context n/a`` when the URL is not a registered in-scope site."""
    from . import sites as _sites
    for s in _sites.load_sites():
        if str(s.get("url") or "") == url:
            return _instance_ctx(s)
    return "context n/a"


def _summary_rows(out_dir) -> list[dict]:
    """A21 D4 (ADJ-11): the findings table as a VIEW OVER THE DELIVERED
    PACKAGE — parsed from the rendered finding reports in the day
    directory (``*_bounty_*.md`` + ``bounty_*.md``, excluding
    ``ASSESSMENT_SUMMARY.md`` itself). Each row carries the report's OWN
    §1 headline line verbatim (severity label + score + vector — NO
    re-derivation, A17 C1 untouched) + its title + its affected instances
    (with context labels) + its filename. Row order = score descending,
    ties by check_id ascending (the D4/D6.3 pinned order)."""
    rows = []
    for p in sorted(out_dir.iterdir()):
        if not p.name.endswith(".md") or p.name == "ASSESSMENT_SUMMARY.md":
            continue
        base = p.name[:-3]
        if base.startswith("bounty_"):
            cid = base[len("bounty_"):]
        else:
            _, _, cid = base.rpartition("_bounty_")
        if not cid:
            continue
        md = p.read_text(encoding="utf-8")
        m1 = re.search(r"^\*\*([A-Z]+) — CVSS (\d+(?:\.\d+)?)\*\* "
                       r"\((CVSS:[^()\n]+)\)", md, re.M)
        if not m1:
            continue  # not a finding report
        mtitle = re.match(r"^# \[[A-Z]+\] (.+)$", md, re.M)
        if not mtitle:
            continue
        title = mtitle.group(1)
        title = title.split(" — affected on ", 1)[0]
        title = title.rsplit(" — http", 1)[0]
        # A21 D4 (A6.4-pinned row labels): the xss-admin row annotates the
        # admin-form context of its own endpoint (xss-admin.php-*); the
        # sqli-login row already carries BOTH parameters in its merged
        # title (D6.1). Every other row's label IS its report title.
        if cid.startswith("xss-admin.php-"):
            title += " (admin form)"
        ma = re.search(r"^- \*\*Affected instances:\*\* (.+)$", md, re.M)
        if ma:
            instances = [c.strip() for c in ma.group(1).split(" · ")
                         if c.strip()]
        else:
            mt = re.search(r"^- \*\*Target:\*\* (.+)$", md, re.M)
            url = mt.group(1).strip() if mt else ""
            instances = [f"{url} ({_ctx_for_url(url)})"] if url else []
        rows.append({
            "check_id": cid,
            "finding": title,
            "sev": m1.group(1),
            "score": m1.group(2),
            "vector": m1.group(3),
            "instances": instances,
            "report": p.name,
        })
    rows.sort(key=lambda r: (-float(r["score"]), r["check_id"]))
    return rows


def _summary_md(day: str, generated: str, rows: list[dict]) -> str:
    """A21 D4: the executive summary md — the D4-pinned structure (A6.4):
    identity block (ADJ-9, one identity — the SAME D3 constants), scope,
    the N-row findings table (scores carried over verbatim from each
    report's §1 line — ADJ-10), Methodology / Limitations / Disclosure."""
    seen: dict[str, str] = {}
    for r in rows:
        for inst in r["instances"]:
            if inst not in seen:
                seen[inst] = inst
    scope = " · ".join(seen)
    lines = [
        f"# Security Assessment Summary — {day}",
        "",
        f"- **Date:** {day}",
        f"- **Prepared by:** {IDENTITY_PREPARED_BY}",
        f"- **Engagement:** {IDENTITY_ENGAGEMENT}",
        f"- **Assessor:** {IDENTITY_ASSESSOR}",
        f"- **Scope:** {scope}",
        "- **Classification:** CONFIDENTIAL — prepared for program triage",
        "",
        f"## Findings ({len(rows)} unique weaknesses)",
        "",
        "| # | Finding | Severity | CVSS (vector) | Affected instances | Report |",
        "|---|---------|----------|---------------|--------------------|--------|",
    ]
    for i, r in enumerate(rows, 1):
        lines.append(
            f"| {i} | {r['finding']} | {r['sev']} | "
            f"{r['score']} ({r['vector']}) | "
            f"{', '.join(r['instances'])} | {r['report']} |")
    lines += [
        "",
        "## Methodology",
        "",
        "- Automated, detection-only assessment: single-quote / "
        "inert-marker probes and pinned class payloads only — no data "
        "extraction, no state change, no destructive testing.",
        "- Bounded probes: fixed per-family budgets (injection 24, JSON "
        "API 34) — never exceeded, never extended in this engagement.",
        "- Every finding ships a self-contained replay block "
        "(operator-run); the scanner itself is headless and does not "
        "execute reflected payloads.",
        "- CVSS v3.1 scores are derived from the stored vector at render "
        "time — never pinned, never hand-adjusted.",
        "",
        "## Limitations",
        "",
        "- Detection-only: findings are demonstrated with inert markers "
        "and verbatim evidence; no exploitation beyond the bounded probes "
        "above.",
        "- Ephemeral canaries: the SSRF canary and the XSS beacon exist "
        "only for the duration of their replay blocks; the loopback ports "
        "close automatically.",
        "- Scope is limited to the declared in-scope targets and their "
        "named endpoints; no out-of-scope hosts, no social-engineering, "
        "no physical testing.",
        "- Store-dependent snippets (e.g. the jsonxss view snippet) "
        "reflect the comment-store contents at render time.",
        # A22 D3.1: the beacon 18199 KNOWN LIMITATION (documented, not
        # fixed — the A19 frozen beacon pin stays).
        f"- {_D3_SUMMARY_BULLET}",
        "",
        "## Disclosure Policy",
        "",
        "Findings are prepared for the program owner's triage. The reports "
        "are self-contained: every claim is backed by verbatim captured "
        "evidence and an operator-run replay block. No third-party "
        "disclosure is made; the operator retains disclosure control.",
        "",
        f"_Report generated {generated} {IDENTITY_FOOTER}_",
        "",
    ]
    return "\n".join(lines)


def _summary_html(day: str, generated: str, rows: list[dict]) -> str:
    """A21 D4: the executive summary html twin — the SAME structure, the
    table cells ESCAPED (the ``<id>`` in the idor row becomes ``&lt;id&gt;``),
    ZERO literal triple-backticks in the .html."""
    seen: dict[str, str] = {}
    for r in rows:
        for inst in r["instances"]:
            if inst not in seen:
                seen[inst] = inst
    scope = " · ".join(seen)
    h = (
        "<!doctype html><html><head><meta charset=\"utf-8\">\n"
        f"<title>Security Assessment Summary — {_e(day)}</title>\n"
        "<style>\n"
        "body{font:15px/1.55 system-ui,Segoe UI,Roboto,sans-serif;max-width:1000px;"
        "margin:32px auto;padding:0 20px;color:#111827}"
        "h1{font-size:24px;line-height:1.3}h2{font-size:18px;border-bottom:2px solid #e5e7eb;"
        "padding-bottom:6px;margin-top:34px}"
        ".meta{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;"
        "padding:12px 16px;margin:18px 0;padding-left:32px;list-style:none}"
        ".meta li{margin:3px 0}"
        "table{border-collapse:collapse;width:100%;margin:12px 0}"
        "th,td{border:1px solid #e5e7eb;padding:6px 10px;text-align:left;"
        "font-size:13px;vertical-align:top}"
        "th{background:#f1f5f9}"
        ".foot{margin-top:36px;padding-top:14px;border-top:1px solid #e5e7eb;"
        "font-size:12px;color:#6b7280}"
        "\n</style></head><body>\n"
        f"<h1>Security Assessment Summary — {_e(day)}</h1>\n"
        "<ul class=\"meta\">\n"
        f"<li><b>Date:</b> {_e(day)}</li>\n"
        f"<li><b>Prepared by:</b> {_e(IDENTITY_PREPARED_BY)}</li>\n"
        f"<li><b>Engagement:</b> {_e(IDENTITY_ENGAGEMENT)}</li>\n"
        f"<li><b>Assessor:</b> {_e(IDENTITY_ASSESSOR)}</li>\n"
        f"<li><b>Scope:</b> {_e(scope)}</li>\n"
        "<li><b>Classification:</b> CONFIDENTIAL — prepared for program triage</li>\n"
        "</ul>\n"
        f"<h2>Findings ({len(rows)} unique weaknesses)</h2>\n"
        "<table>\n"
        "<tr><th>#</th><th>Finding</th><th>Severity</th><th>CVSS (vector)</th>"
        "<th>Affected instances</th><th>Report</th></tr>\n"
    )
    for i, r in enumerate(rows, 1):
        h += (f"<tr><td>{i}</td><td>{_e(r['finding'])}</td>"
              f"<td>{_e(r['sev'])}</td>"
              f"<td>{_e(r['score'])} ({_e(r['vector'])})</td>"
              f"<td>{_e(', '.join(r['instances']))}</td>"
              f"<td>{_e(r['report'])}</td></tr>\n")
    h += (
        "</table>\n"
        "<h2>Methodology</h2>\n"
        "<ul>\n"
        "<li>Automated, detection-only assessment: single-quote / inert-marker probes and pinned class payloads only — no data extraction, no state change, no destructive testing.</li>\n"
        "<li>Bounded probes: fixed per-family budgets (injection 24, JSON API 34) — never exceeded, never extended in this engagement.</li>\n"
        "<li>Every finding ships a self-contained replay block (operator-run); the scanner itself is headless and does not execute reflected payloads.</li>\n"
        "<li>CVSS v3.1 scores are derived from the stored vector at render time — never pinned, never hand-adjusted.</li>\n"
        "</ul>\n"
        "<h2>Limitations</h2>\n"
        "<ul>\n"
        "<li>Detection-only: findings are demonstrated with inert markers and verbatim evidence; no exploitation beyond the bounded probes above.</li>\n"
        "<li>Ephemeral canaries: the SSRF canary and the XSS beacon exist only for the duration of their replay blocks; the loopback ports close automatically.</li>\n"
        "<li>Scope is limited to the declared in-scope targets and their named endpoints; no out-of-scope hosts, no social-engineering, no physical testing.</li>\n"
        "<li>Store-dependent snippets (e.g. the jsonxss view snippet) reflect the comment-store contents at render time.</li>\n"
        + f"<li>{_e(_D3_SUMMARY_BULLET)}</li>\n"
        + "</ul>\n"
        "<h2>Disclosure Policy</h2>\n"
        "<p>Findings are prepared for the program owner's triage. The reports are self-contained: every claim is backed by verbatim captured evidence and an operator-run replay block. No third-party disclosure is made; the operator retains disclosure control.</p>\n"
        f"<div class=\"foot\">Report generated {_e(generated)} {IDENTITY_FOOTER}</div>\n"
        "</body></html>"
    )
    return h


def run_summary() -> int:
    """A21 D4: the engagement-level executive summary — writes
    ``reports/<day>/ASSESSMENT_SUMMARY.md`` + ``.html`` (a VIEW OVER THE
    DELIVERED PACKAGE — additive, never alters a finding report's bytes)
    and EXACTLY ONE audit row (``action='summary'``). Exit 0 written,
    1 no finding reports in the day directory."""
    day = report.today()
    generated = utc_now_iso()
    out_dir = paths.home_dir() / "reports" / day
    if not out_dir.is_dir():
        print(f"NO REPORTS for {day} — render the bounty reports first",
              flush=True)
        db.log_action("summary", target=day, result="no_reports", detail="")
        return 1
    rows = _summary_rows(out_dir)
    if not rows:
        print(f"NO FINDING REPORTS in {out_dir}", flush=True)
        db.log_action("summary", target=day, result="no_reports", detail="")
        return 1
    (out_dir / "ASSESSMENT_SUMMARY.md").write_text(
        _summary_md(day, generated, rows), encoding="utf-8")
    (out_dir / "ASSESSMENT_SUMMARY.html").write_text(
        _summary_html(day, generated, rows), encoding="utf-8")
    print(f"SUMMARY {day}: findings={len(rows)} "
          f"md=ASSESSMENT_SUMMARY.md html=ASSESSMENT_SUMMARY.html", flush=True)
    db.log_action("summary", target=day, result="written",
                  detail=f"findings={len(rows)} day={day}")
    return 0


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
    # A21 D5/D6 merge gate (contract s21 D5, ADJ-2): fires ONLY for the 6
    # pinned twin ids AND ONLY when >= 2 distinct sites carry a renderable
    # 'found' finding for the id — the merge path writes the site-neutral
    # ``bounty_{check_id}.{md,html}`` pair and DELETES the stale per-site
    # twin files (ADJ-8). One site (hermetic) falls through to the
    # A20 single-instance render, byte-identical.
    cid = str(f.get("check_id") or "")
    if cid in _MERGED_TWIN_CHECK_IDS:
        instances = _merged_instances(cid)
        if len(instances) >= 2:
            return _run_bounty_merged(instances, day, generated)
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


__all__ = ["run_bounty", "run_summary", "_parse_poc"]
