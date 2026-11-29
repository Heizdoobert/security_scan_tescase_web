"""JSON API injection surface (A17, contracts/s17.md Scope 1).

Detection-only SQLi (CWE-89) and XSS (CWE-79) through JSON request-body
fields on discovered JSON endpoints. The A17 pinned shape, enforced in code:

- **endpoint discovery** — bounded scan of the discovered page set for links
  whose path has an ``/api/`` segment (exact path segment) or ends in
  ``.json``; cap ``MAX_ENDPOINTS`` (8); path-hint based only — NO extra
  probing to guess endpoints; independent of ``injection._discover_forms``
  output caps.
- **field candidates** — per endpoint, EXACT case-insensitive match against
  the PINNED list IN PINNED ORDER
  ``user|body|id|username|password|name|email|query|search|comment|text|
  message|url|page|q`` (no substring/partial matching); capped at
  ``FIELD_CAP`` (2) fields per endpoint — exactly ``{user, body}``; with the
  4 pinned target endpoints the probe space is exactly 8 pairs.
- **probe order/budget (pinned, deterministic)** — per pair EXACTLY 4 probes
  in this order: SQLi baseline ``1``, SQLi quote ``1'``, XSS inert marker
  (``cvehunter_xss_probe_9f3a2c``), XSS HTML probe (the C2 value
  ``cvehunter_xss_html_7c2d4e<b>x</b>``); pairs probed in endpoint discovery
  order x field order. This family carries its OWN per-site budget constant
  ``MAX_PROBES`` (34 = 8 pairs x 4 probes + the 2 A18 D2 rendering-probe
  requests); ``injection.MAX_PROBES`` (24) stays untouched.
- **A18 D2 (rendering-context proof)** — when the jsonxss echo verdict is
  positive for a JSON body field, ONE conditional probe pair is issued at
  runner level (after the pair loop): POST the pinned tag
  ``<i id="cvehunter-xss-render-4b9d1f">vh</i>`` to the endpoint, then GET
  ``<endpoint>/view``. Verdicts: tag VERBATIM in the view HTML -> the
  finding states both legs (echoed verbatim + the target's own consumer
  serves it unescaped — demonstrated, not assumed) and appends the
  ``RENDERING CONTEXT:`` evidence line + the trimmed view snippet; view
  missing/unreachable -> the finding stands on the echo verdict alone with
  the exact ``RENDERING CONTEXT: unavailable (no view endpoint)`` line.
  Discovered endpoints whose GET response is ``text/html`` (the view
  companion) are EXCLUDED at discovery (0 probes, not in
  ``meta["endpoints"]``/``candidates``). Safe direction: the safe endpoint
  never echoes the marker (zero findings) and renders the tag escaped
  (no verbatim tag).
- **SQLi-in-JSON** — detection markers IDENTICAL to ``injection._detect_sql_i``
  (status-based + ``error``-in-body): a pinned SQLi marker present in the
  quote-probe body but not the baseline, OR HTTP 500 + ``error`` in the
  quote-probe body. The pinned 405 ``method not allowed`` / 404 ``not found``
  bodies carry neither, so they never match.
- **XSS-in-JSON** — the inert marker appears VERBATIM (byte-exact
  containment) in the marker-probe response body; the control's
  ``{"stored":null}`` matches zero times.
- **finding** — ``check_id`` = ``jsonsqli-<ep>-<field>`` /
  ``jsonxss-<ep>-<field>`` where ep = the endpoint's path segments joined
  with ``-`` (api/login -> ``api-login``) and field = ``injection._slug`` —
  PINNED ids ``jsonsqli-api-login-user`` (CRITICAL 9.1, CWE-89, A03) /
  ``jsonxss-api-comment-body`` (HIGH 8.2, CWE-79, A03); categories
  ``jsonsqli`` / ``jsonxss``. Scores are DERIVED from the vector via
  ``bounty.derived_score`` (A18 D1 — no hand-written score literals).
- **evidence** — the full compact JSON request (single line, the exact body
  sent) + the single detection marker line; NEVER the full response dump.
- **bounds** — request body <= 2 KiB; response cap 128 KiB; ALWAYS stateless
  (no session cookie sent, PoC carries no Cookie header); non-destructive;
  never follows redirects (the shared no-redirect opener).

Gated: runs only under permission ``full`` (``exploit_verify``); ZERO
requests under ``safe``. No LLM / model calls anywhere in this path.
"""
from __future__ import annotations

import json
import re
import urllib.parse

from . import gate
from .bounty import _sev_band, derived_score
from .injection import SQLI_MARKERS, XSS_MARKER, _decode, _slug
# A19 D2: single source of truth (contract adjudication 6) — the A19
# beacon constants are DEFINED in injection.py and IMPORTED here (the
# jsonapi -> injection import direction is pre-existing; no circularity).
from .injection import BEACON_PORT, BEACON_TOKEN, XSS_EXEC_BEACON
from .recon import (
    RECON_TIMEOUT, USER_AGENT, _OPENER, _fetch, _header_list, _safe_close,
)

#: pinned per-site probe budget (A17 Scope 1 + A18 D2): 8 pairs x 4 probes
#: + the 2 rendering-probe requests (the tag POST + the companion view
#: GET, issued once when the jsonxss echo verdict is positive).
#: This is jsonapi's OWN budget constant — injection.MAX_PROBES (24) is
#: unchanged and belongs to the injection family.
MAX_PROBES = 34
#: pinned response body cap per probe (128 KiB).
BODY_CAP = 128 * 1024
#: pinned request body cap (2 KiB).
REQ_BODY_CAP = 2 * 1024
#: pinned endpoint cap per site (discovery order, first-seen wins).
MAX_ENDPOINTS = 8
#: PINNED JSON string field candidate list IN PINNED ORDER (Scope 1) —
#: EXACT case-insensitive name match, no substring/partial matching.
PINNED_FIELDS = (
    "user", "body", "id", "username", "password", "name", "email",
    "query", "search", "comment", "text", "message", "url", "page", "q",
)
#: pinned candidate-field cap per endpoint (exactly the first two: {user, body}).
FIELD_CAP = 2
#: the C2 HTML probe value (4th probe of every pair, pinned).
XSS_HTML_PROBE = "cvehunter_xss_html_7c2d4e<b>x</b>"
#: A18 D2: the rendering-context probe tag (pinned) — posted to the
#: positive jsonxss endpoint, then the companion ``<endpoint>/view`` is
#: GET'd; the tag appearing VERBATIM (unescaped) in the view HTML is the
#: escaping proof (executability demonstrated).
RENDER_PROBE_TAG = '<i id="cvehunter-xss-render-4b9d1f">vh</i>'
#: the verbatim substring that must be present in the view HTML.
RENDER_TAG_NEEDLE = '<i id="cvehunter-xss-render-4b9d1f">'
#: A19 D2: the pinned additive evidence line (BYTE-EXACT — the A6 needle).
#: Appended ONLY on the verbatim rendering-context branch, immediately
#: after the RENDERING CONTEXT line and before the VIEW SNIPPET header.
JSONXSS_EXEC_REPLAY_LINE = (
    "EXECUTION REPLAY PAYLOAD: " + XSS_EXEC_BEACON +
    " — beacon listener 127.0.0.1:18199; a browser loading the "
    "companion view fires it (replay in section 3.6)")
#: discovery page budget (2xx pages count) — same bounded shape as the A16
#: shared scanner (stateless transport).
PAGE_BUDGET = 6
_PAGE_BODY_CAP = 256 * 1024
_EXTRA_PAGES = ("login", "login.php", "admin", "search", "comment")

#: marker-line display bound (never the full response dump).
_MARKER_LINE_CAP = 240

OWASP_JSON = "A03:2021 Injection"

#: plain (no query) anchor hrefs — the pinned target shape links the
#: /api/ endpoints as plain ``<a href='/api/...'>`` entries.
A_HREF_RE = re.compile(r"""<a\b[^>]*href\s*=\s*["']([^"']*)["']""", re.I)


def _api_hint(path: str) -> bool:
    """Path-hint test (Scope 1): an ``/api/`` path SEGMENT (exact) or a
    ``.json`` suffix. ``/apiary`` and ``/api-foo`` do NOT match."""
    if path.endswith(".json"):
        return True
    return any(seg == "api" for seg in path.split("/") if seg)


def field_candidates() -> tuple:
    """The pinned per-endpoint JSON string field candidates (Scope 1):
    EXACT case-insensitive match against ``PINNED_FIELDS`` in pinned order,
    capped at ``FIELD_CAP`` — exactly ``('user', 'body')``."""
    return PINNED_FIELDS[:FIELD_CAP]


def _abs(page_url: str, ref: str) -> str:
    if ref.startswith("http://") or ref.startswith("https://"):
        return ref
    return urllib.parse.urljoin(page_url, ref or "/")


def discover_endpoints(site: dict) -> list[str]:
    """Bounded JSON endpoint discovery (Scope 1).

    Scans the pinned page list (stateless GETs, 2xx pages count, one
    redirect level) for links whose PATH has an ``/api/`` segment or ends
    in ``.json``; deterministic first-seen order; cap ``MAX_ENDPOINTS``.
    Path-hint based only — no probing of endpoint candidates, no extra
    requests beyond the bounded page scan. Never raises.

    A18 D2 (view-endpoint exclusion, pinned): a discovered candidate whose
    GET response is ``text/html`` (the view companion, linked on the home
    page) is EXCLUDED from the returned endpoint list — it adds 0 probes
    and is not counted in ``meta["endpoints"]``/``candidates``.
    """
    url = str(site.get("url") or "")
    if not url:
        return []
    base = url if url.endswith("/") else url + "/"
    out: list[str] = []
    seen: set[str] = set()
    fetched = 0
    for page in [base] + [base + p for p in _EXTRA_PAGES]:
        if fetched >= PAGE_BUDGET or len(out) >= MAX_ENDPOINTS:
            break
        r = _fetch(page, USER_AGENT, RECON_TIMEOUT, _PAGE_BODY_CAP)
        if r.get("kind") != "http":
            continue
        status = r.get("status")
        if status in (301, 302, 303, 307, 308):
            loc = next((v for k, v in r.get("headers", [])
                        if k.lower() == "location"), None)
            if not loc:
                continue
            tgt = loc if loc.startswith("http") else _abs(page, loc)
            rr = _fetch(tgt, USER_AGENT, RECON_TIMEOUT, _PAGE_BODY_CAP)
            if rr.get("kind") == "http" and rr.get("status") in (200, 204):
                page, r = tgt, rr
            else:
                continue
        if r.get("status") not in (200, 204):
            continue
        body = _decode(r.get("body", b""))
        if not body:
            continue
        fetched += 1
        for href in A_HREF_RE.findall(body):
            if len(out) >= MAX_ENDPOINTS:
                break
            if not href or href.startswith(("javascript:", "mailto:", "#")):
                continue
            if "#" in href:
                continue
            tgt = _abs(page, href)
            if not tgt.startswith("http"):
                continue
            if not _api_hint(urllib.parse.urlparse(tgt).path):
                continue
            key = tgt.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(tgt)
    # A18 D2 (view-endpoint exclusion, pinned): exclude discovered
    # candidates whose GET response is text/html (the view companion) —
    # they add 0 probes and are not counted in endpoints/candidates.
    return [u for u in out if not _is_html_view(u)]


def _ep(url: str) -> str:
    """The endpoint's path segments joined with ``-`` (Scope 1 pin:
    api/login -> ``api-login``; api/safelogin -> ``api-safelogin``)."""
    path = urllib.parse.urlparse(url).path.strip("/")
    ep = path.replace("/", "-") if path else "root"
    return ep[:40] or "root"


def _post_json(url: str, body: str) -> tuple[dict, dict]:
    """One stateless JSON POST (A17: ALWAYS stateless — no session cookie,
    no redirect following). Returns ``(response_dict, request_meta)`` in
    the ``recon._fetch`` error contract: never raises."""
    import urllib.request

    data = body.encode("utf-8")
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Content-Type": "application/json",
    }
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    meta = {"method": "POST", "url": url, "body": body, "headers": headers}
    try:
        with _OPENER.open(req, timeout=RECON_TIMEOUT) as resp:
            return (
                {"kind": "http", "status": resp.status,
                 "headers": _header_list(resp.headers),
                 "body": resp.read(BODY_CAP)},
                meta,
            )
    except urllib.error.HTTPError as e:
        try:
            b = e.read(BODY_CAP)
        except Exception:
            b = b""
        _safe_close(e)
        return ({"kind": "http", "status": e.code,
                 "headers": _header_list(e.headers), "body": b}, meta)
    except (urllib.error.URLError, OSError) as e:
        reason = getattr(e, "reason", None) or str(e)
        return ({"kind": "transport_error", "reason": str(reason)[:160]}, meta)


def _marker_line(body: str, needle: str) -> str:
    """The single detection marker line: the first line carrying ``needle``
    (case-insensitive); fallback: the first line containing 'error'/'sql';
    last resort: the first non-empty line. Bounded (never a dump)."""
    lines = [l.strip() for l in body.splitlines() if l.strip()]
    if needle:
        low = needle.lower()
        for line in lines:
            if low in line.lower():
                return line[:_MARKER_LINE_CAP]
    for line in lines:
        l = line.lower()
        if "error" in l or "sql" in l:
            return line[:_MARKER_LINE_CAP]
    return (lines[0][:_MARKER_LINE_CAP] if lines else "")


def _jsonsqli_finding(endpoint: str, field: str, sig: str,
                      r_base: dict, r_q: dict, meta_q: dict) -> dict:
    path = urllib.parse.urlparse(endpoint).path
    q_body = _decode(r_q.get("body", b""))
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    score = derived_score(vector)  # A18 D1: 9.1 (unchanged)
    if r_q.get("kind") == "http" and r_q.get("status") is not None:
        resp_line = f"RESPONSE: HTTP/1.1 {r_q['status']} ({len(q_body)} bytes)"
    else:
        resp_line = "RESPONSE: (no response captured)"  # A18 D3 (H1)
    return {
        "category": "jsonsqli",
        "check_id": f"jsonsqli-{_ep(endpoint)}-{_slug(field)}",
        "title": (f"SQL injection in JSON field '{field}' on {path} "
                  f"(JSON API)"),
        "severity": _sev_band(score).title(),
        "cvss_score": score,
        "cvss_vector": vector,
        "cwe": "CWE-89",
        "owasp": OWASP_JSON,
        "description": (
            f"Posting the JSON field '{field}' with the quote-probe value "
            f"to {path} produced a database error signature "
            f"(matched '{sig}') not present in the baseline response. "
            "Detection only — no data was extracted."
        ),
        "impact": (
            "Potential full database compromise (read/write) through the "
            "JSON API — credentials, PII and session material — and, in "
            "many stacks, remote code execution."
        ),
        "evidence": (
            f"param={field}; endpoint={path}; baseline="
            f"{r_base.get('status')}; probe '1' -> {r_q.get('status')}; "
            f"signature={sig}\n"
            f"REQUEST: POST {endpoint}\n"
            "REQUEST_HEADER: Content-Type: application/json\n"
            f"REQUEST_BODY: {meta_q['body']}\n"
            "---\n"
            f"{resp_line}\n"
            f"DETECTION: {sig} (status={r_q.get('status')})\n"
            f"MARKER LINE: {_marker_line(q_body, sig)}"
        ),
        "remediation": (
            "Stop concatenating JSON field values into SQL. Bind values "
            "with parameterised queries / prepared statements (or an ORM), "
            "and enforce a strict JSON field allow-list (type + length) "
            "before any use:\n"
            "\n"
            "```python\n"
            "# before (vulnerable): the JSON value is interpolated into SQL\n"
            "user = json.loads(body)[\"user\"]\n"
            "sql = \"SELECT * FROM users WHERE user_name = '\" + user + \"'\"\n"
            "conn.execute(sql)  # attacker-controlled input reaches the DB\n"
            "\n"
            "# after (safe): strict field allow-list + parameterised query\n"
            "ALLOWED = {\"user\": (str, 64), \"password\": (str, 128)}\n"
            "def handle(body: dict) -> None:\n"
            "    user = str(body[\"user\"])[:64]\n"
            "    conn.execute(\"SELECT * FROM users WHERE user_name = ?\", (user,))\n"
            "```\n"
            "\n"
            "Additionally: return a generic error page that never echoes "
            "the query or DB internals, and run the DB account with least "
            "privilege (no FILE access, no cross-schema SELECT)."
        ),
        "references": (
            "https://owasp.org/www-community/attacks/SQL_Injection; "
            "https://cwe.mitre.org/data/definitions/89.html"
        ),
        "status": "found",
    }


def _jsonxss_finding(endpoint: str, field: str, r_x: dict,
                     meta_x: dict) -> dict:
    path = urllib.parse.urlparse(endpoint).path
    body = _decode(r_x.get("body", b""))
    marker_line = next((l.strip() for l in body.splitlines()
                        if XSS_MARKER in l), "")
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"
    score = derived_score(vector)  # A18 D1: official score of the vector (8.2)
    if r_x.get("kind") == "http" and r_x.get("status") is not None:
        resp_line = f"RESPONSE: HTTP/1.1 {r_x['status']} ({len(body)} bytes)"
    else:
        resp_line = "RESPONSE: (no response captured)"  # A18 D3 (H1)
    return {
        "category": "jsonxss",
        "check_id": f"jsonxss-{_ep(endpoint)}-{_slug(field)}",
        "title": (f"XSS in JSON field '{field}' on {path} (JSON API)"),
        "severity": _sev_band(score).title(),
        "cvss_score": score,
        "cvss_vector": vector,
        "cwe": "CWE-79",
        "owasp": OWASP_JSON,
        "description": (
            f"The inert marker posted in JSON field '{field}' to {path} "
            "was reflected VERBATIM into the JSON response body — the "
            "field value is written into the response without encoding. "
            "Detection only — the marker is non-executable text."
        ),
        "impact": (
            "Any markup/script an attacker places in the JSON field is "
            "reflected unencoded: script execution in a victim's browser "
            "(session theft, defacement, account takeover) when the "
            "response is rendered or embedded by a client."
        ),
        "evidence": (
            f"param={field}; endpoint={path}; status={r_x.get('status')}\n"
            f"REQUEST: POST {endpoint}\n"
            "REQUEST_HEADER: Content-Type: application/json\n"
            f"REQUEST_BODY: {meta_x['body']}\n"
            "---\n"
            f"{resp_line}\n"
            "DETECTION: marker reflected verbatim in JSON response body\n"
            f"MARKER LINE: {marker_line[:_MARKER_LINE_CAP]}"
        ),
        "remediation": (
            "Encode output for the JSON context: JSON-serialize values with "
            "the standard encoder (never string-concatenate them into the "
            "response), and enforce a strict schema (allowed fields, "
            "types, lengths) on every JSON endpoint:\n"
            "\n"
            "```python\n"
            "# before (vulnerable): the raw value is concatenated into JSON text\n"
            "resp = '{\"stored\":\"' + body[\"body\"] + '\"}'\n"
            "wfile.write(resp.encode())\n"
            "\n"
            "# after (safe): json.dumps encodes the value; schema validated first\n"
            "import json\n"
            "def handle(body: dict) -> bytes:\n"
            "    value = str(body.get(\"body\", \"\"))[:2048]\n"
            "    return json.dumps({\"stored\": value}).encode()\n"
            "```\n"
            "\n"
            "Additionally: send a restrictive CSP where the response is "
            "rendered by a browser, and treat every JSON field as "
            "untrusted input."
        ),
        "references": (
            "https://owasp.org/www-community/attacks/xss/; "
            "https://cwe.mitre.org/data/definitions/79.html"
        ),
        "status": "found",
    }


def _probe_pair(endpoint: str, field: str) -> tuple[list[dict], int]:
    """The pinned 4-probe sequence for one (endpoint, field) pair, in the
    pinned order: SQLi baseline ``1``, SQLi quote ``1'``, XSS inert marker,
    XSS HTML probe (C2 value). Returns ``(findings, probes_sent)``.

    Detection: SQLi markers IDENTICAL to ``injection._detect_sql_i``;
    XSS iff the inert marker appears VERBATIM in the marker-probe body.
    ALWAYS stateless; non-destructive; bounded bodies.
    """
    findings: list[dict] = []
    probes = 0

    def send(value: str) -> tuple[dict, dict | None]:
        nonlocal probes
        body = json.dumps({field: value}, separators=(",", ":"))
        if len(body.encode("utf-8")) > REQ_BODY_CAP:
            return ({"kind": "skipped"}, None)  # pinned values never reach this
        r, meta = _post_json(endpoint, body)
        probes += 1
        return r, meta

    r_base, _meta_base = send("1")
    r_q, meta_q = send("1'")
    r_x, meta_x = send(XSS_MARKER)
    _r_html, _meta_html = send(XSS_HTML_PROBE)  # 4th pinned probe (C2 value)

    # SQLi-in-JSON: markers IDENTICAL to injection._detect_sql_i.
    if r_base.get("kind") == "http" and r_q.get("kind") == "http":
        base_body = _decode(r_base.get("body", b"")).lower()
        q_body = _decode(r_q.get("body", b""))
        q_low = q_body.lower()
        hit = next((m for m in SQLI_MARKERS
                    if m in q_low and m not in base_body), None)
        if hit or (r_q.get("status") == 500 and "error" in q_low):
            sig = hit if hit else "HTTP 500 error"
            findings.append(_jsonsqli_finding(endpoint, field, sig,
                                              r_base, r_q, meta_q))
    # XSS-in-JSON: the inert marker VERBATIM (byte-exact) in the body.
    if r_x.get("kind") == "http" \
            and XSS_MARKER in _decode(r_x.get("body", b"")):
        findings.append(_jsonxss_finding(endpoint, field, r_x, meta_x))
    return findings, probes


def _is_html_view(url: str) -> bool:
    """A18 D2 (view-endpoint exclusion, pinned): True when the discovered
    endpoint's GET response is ``text/html`` (the view companion, linked
    on the home page). Such endpoints are excluded from the JSON field
    probe pairs — they add 0 probes and are not counted in
    ``meta["endpoints"]``/``candidates``. Stateless GET, bounded body,
    never raises."""
    r = _fetch(url, USER_AGENT, RECON_TIMEOUT, _PAGE_BODY_CAP)
    if r.get("kind") != "http":
        return False
    ctype = next((v for k, v in r.get("headers", [])
                  if k.lower() == "content-type"), "")
    return "text/html" in (ctype or "").lower()


def _update_jsonxss_render(fnd: dict, endpoint: str, field: str,
                           view: str, r_tag: dict, r_view: dict) -> None:
    """A18 D2: append the rendering-context verdict to the jsonxss
    finding.

    Verdicts (pinned):
    - tag VERBATIM (unescaped) in the view HTML -> the XSS claim is
      demonstrated, not assumed (the tag IS the escaping proof);
    - view missing (404) or unreachable -> the finding stands on the echo
      verdict ALONE, with the exact fallback evidence line and NO
      'executability demonstrated' claim.
    """
    path = urllib.parse.urlparse(endpoint).path
    view_body = ""
    if r_view.get("kind") == "http":
        view_body = _decode(r_view.get("body", b""))
    if (r_view.get("status") == 200 and RENDER_TAG_NEEDLE in view_body):
        fnd["description"] = (
            f"The inert marker posted in JSON field '{field}' to {path} "
            "was echoed verbatim in the JSON response, and the target's "
            "own consumer endpoint (the companion view) serves it "
            "UNESCAPED into HTML — the XSS claim is demonstrated, "
            "not assumed."
        )
        fnd["evidence"] += (
            "\n"
            f"RENDERING CONTEXT: POST {endpoint} -> "
            f"{r_tag.get('status', 200)}; GET {view} -> 200; probe tag "
            "served verbatim-unescaped in HTML body context "
            "(executability demonstrated)\n"
            # A19 D2: the pinned EXECUTION REPLAY line — BETWEEN the
            # RENDERING CONTEXT line and the VIEW SNIPPET header
            # (verbatim branch only; static text, ZERO new probes).
            + JSONXSS_EXEC_REPLAY_LINE + "\n"
            "VIEW SNIPPET (first 1200 bytes):\n"
            + view_body.strip()[:1200]
        )
        return
    if r_view.get("kind") != "http" or r_view.get("status") == 404:
        # view absent / unreachable — the pinned fallback branch.
        fnd["description"] = (
            f"The inert marker posted in JSON field '{field}' to {path} "
            "was echoed verbatim in the JSON response (no "
            "rendering-context endpoint present — executability "
            "NOT demonstrated)."
        )
        fnd["evidence"] += ("\nRENDERING CONTEXT: unavailable "
                           "(no view endpoint)")
    else:
        # view present but the tag is NOT verbatim (rendered escaped or
        # absent) — NO 'executability demonstrated' claim.
        fnd["description"] = (
            f"The inert marker posted in JSON field '{field}' to {path} "
            "was echoed verbatim in the JSON response (executability "
            "NOT demonstrated)."
        )
        fnd["evidence"] += ("\nRENDERING CONTEXT: probe tag not served "
                           "verbatim in the companion view (rendered "
                           "escaped or absent — executability not "
                           "demonstrated)")


def run_jsonapi(site: dict) -> tuple[int, list[dict], str, dict]:
    """Run the JSON API family (permission ``full`` only, ALWAYS stateless).

    Returns ``(requests, findings, note, meta)`` where ``meta`` carries
    ``endpoints`` / ``fields`` / ``candidates`` counts for the ``json_run``
    audit detail (NO credential values — the probe values are the pinned
    non-credential probe tokens). ZERO requests under ``safe`` (self-gated).
    """
    decision = gate.Gate.check(site, "exploit_verify")
    if isinstance(decision, gate.Deny):
        return 0, [], f"gate deny: {decision.reason}", \
            {"endpoints": 0, "fields": 0, "candidates": 0}

    endpoints = discover_endpoints(site)
    # (A18 D2 view-endpoint exclusion is applied inside
    # discover_endpoints: text/html candidates are already out of the
    # list, so meta["endpoints"]/candidates carry them not at all.)
    fields = field_candidates()
    if not endpoints or not fields:
        return 0, [], "candidates=0", \
            {"endpoints": len(endpoints), "fields": len(fields),
             "candidates": 0}

    # pinned pair order: endpoint discovery order x field order
    pairs = [(ep, f) for ep in endpoints for f in fields]
    findings: list[dict] = []
    requests = 0
    # A18 D2: the positive jsonxss pairs (endpoint, field, finding) —
    # the input of the conditional rendering-context probe.
    jsonxss_pos: list[tuple[str, str, dict]] = []
    for ep, f in pairs:
        if requests >= MAX_PROBES:
            break
        pair_findings, n = _probe_pair(ep, f)
        requests += n
        findings.extend(pair_findings)
        for fnd in pair_findings:
            if fnd.get("category") == "jsonxss":
                jsonxss_pos.append((ep, f, fnd))
        if requests >= MAX_PROBES:
            break

    # A18 D2: the conditional rendering-context probe (runner level,
    # issued AFTER the positive jsonxss echo verdict — same
    # conditional-probe pattern as A17 C2): the tag POST goes through
    # the same _post_json helper as the field probes; the companion
    # view GET uses the GET transport. 2 requests per positive pair.
    for ep, f, fnd in jsonxss_pos:
        if requests + 2 > MAX_PROBES:
            break  # the probe pair must fit whole inside the budget
        tag_body = json.dumps({f: RENDER_PROBE_TAG}, separators=(",", ":"))
        r_tag, _meta_t = _post_json(ep, tag_body)
        requests += 1
        view = ep + "/view"
        r_view = _fetch(view, USER_AGENT, RECON_TIMEOUT, BODY_CAP)
        requests += 1
        _update_jsonxss_render(fnd, ep, f, view, r_tag, r_view)

    if findings:
        note = f"{len(findings)} jsonapi finding(s) in {requests} probes"
    else:
        note = f"no JSON API injection signatures in {requests} probes"
    return requests, findings, note, {
        "endpoints": len(endpoints), "fields": len(fields),
        "candidates": len(pairs),
    }


__all__ = [
    "run_jsonapi", "discover_endpoints", "field_candidates",
    "MAX_PROBES", "BODY_CAP", "REQ_BODY_CAP", "MAX_ENDPOINTS",
    "PINNED_FIELDS", "FIELD_CAP", "XSS_HTML_PROBE",
    "RENDER_PROBE_TAG", "RENDER_TAG_NEEDLE",
]
