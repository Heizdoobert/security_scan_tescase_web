"""IDOR / BOLA detection (A15, contracts/s15.md Scope 4) — dual-session.

Broken Object Level Authorization (CWE-639, OWASP A01) is only visible to a
scanner that holds TWO authenticated sessions. The pinned protocol:

- **discovery** — object references from the site's discovered pages/links:
  path shape ``/<word>/(<int>)`` and query shape ``?<param>=<int>``;
  deduped, sorted (endpoint, then numeric), capped at ``MAX_REFS`` (20);
- **verdict** — per endpoint ``E``: IDOR iff EXISTS a ref ``r`` such that
  A.fetch(E/r) == 200 AND B.fetch(E/r) == 200 AND
  ``sha256(strip(bodyA)) == sha256(strip(bodyB))`` — ``strip`` removes
  pinned volatile content (session cookie values, CSRF token values,
  timestamps) before hashing. A = the FIRST registered profile, B = the
  SECOND (registration order is deterministic).
- **DEDUPE** — exactly ONE finding per endpoint; the evidence reference is
  the matching ref whose A-body contains A's username (own-object read,
  preferred), else the smallest numeric matching ref.
- **severity** — CRITICAL when the endpoint string contains any of
  ``invoice|profile|private|admin|account|payment|document|order``, else
  HIGH (pinned deterministic heuristic).
- **bounds** — at most 2 requests per ref (A, then B; B is skipped when A
  did not return 200), 128 KiB per response body, hard stop at 20 refs.
  Detection-only: plain GETs of objects the application already serves;
  nothing is written, changed or extracted.

Never raises into the CLI (F15): transport errors degrade to a non-200
verdict, which is a clean "not vulnerable", not a failure.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse

from .bounty import _sev_band, derived_score
from .session import TOKEN_FIELDS, find_token_value

MAX_REFS = 20              # pinned hard stop: at most 20 object refs probed
MAX_LINK_PAGES = 6         # discovery page-fetch budget (base + linked pages)
BODY_CAP = 128 * 1024      # pinned per-response body cap (Scope 4 bounds)
#: pinned severity heuristic (Scope 4): endpoint containing any of these
#: (case-insensitive substring) -> Critical, otherwise High.
CRITICAL_KEYWORDS = (
    "invoice", "profile", "private", "admin", "account",
    "payment", "document", "order",
)
CWE_IDOR = "CWE-639"
OWASP_IDOR = "A01:2021 Broken Access Control"

#: pinned volatile-strip patterns — timestamps (ISO-ish + US long form).
#: Session cookie values and CSRF token values are stripped as literal
#: runtime values (``_volatile_tokens``); the patterns below are the pinned
#: deterministic list of *shape-based* volatiles.
_ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?")
_US_DATE = re.compile(
    r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* \d{1,2}, \d{4}\b"
)

_HREF_RE = re.compile(r"""(?:href|src)\s*=\s*["']([^"']+)["']""", re.I)
#: plain-text object paths (the pinned target shape: a plain link list is
#: enough) — ``/<word>/<int>`` not embedded in a longer path/word.
_PLAIN_REF_RE = re.compile(r"(?<![\w/.])(/[A-Za-z][A-Za-z0-9_-]*/\d+)(?![\w/])")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")


def strip_volatile(body: str, tokens: list[str]) -> str:
    """Remove the pinned volatile content before signature hashing.

    ``tokens`` = the runtime volatile VALUES (session cookie values of both
    members, CSRF token values seen on the discovered pages) stripped as
    literals; the pinned ``_ISO_TS``/``_US_DATE`` shapes are stripped as
    patterns. Deterministic: same body + same tokens -> same output.
    """
    s = body or ""
    for t in tokens:
        if t:
            s = s.replace(t, "")
    s = _ISO_TS.sub("", s)
    s = _US_DATE.sub("", s)
    return s


def signature(body: str, tokens: list[str]) -> str:
    """``sha256(strip_volatile(body))`` — the verdict's content signature."""
    return hashlib.sha256(
        strip_volatile(body, tokens).encode("utf-8", "replace")
    ).hexdigest()


def severity_for(endpoint: str) -> str:
    """The pinned severity heuristic (Scope 4), deterministic.

    A18 D1: the non-critical band follows the official 4.3 base
    (MEDIUM) — the old 'High' label was a pre-D1 hand-written band."""
    low = str(endpoint or "").lower()
    return "Critical" if any(k in low for k in CRITICAL_KEYWORDS) else "Medium"


# --------------------------------------------------------------- discovery

def _refs_from_url(url: str) -> list[tuple[str, int]]:
    """Object refs carried by ONE url: the path ``/<word>/<int>`` tail and
    any fully-numeric query value. Never raises on a malformed url."""
    try:
        parts = urllib.parse.urlparse(url)
    except ValueError:
        return []
    out: list[tuple[str, int]] = []
    segs = [s for s in (parts.path or "").split("/") if s]
    if (
        len(segs) >= 2
        and segs[-1].isdigit()
        and _WORD_RE.fullmatch(segs[-2])
    ):
        out.append((segs[-2], int(segs[-1])))
    if parts.query:
        try:
            pairs = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        except ValueError:
            pairs = {}
        for key, vals in pairs.items():
            if (
                _WORD_RE.fullmatch(key)
                and vals
                and vals[0].isdigit()
            ):
                ep = segs[-2] if len(segs) >= 2 and _WORD_RE.fullmatch(segs[-2]) \
                    else (segs[-1] if segs and _WORD_RE.fullmatch(segs[-1]) else "root")
                out.append((ep, int(vals[0])))
    return out


def _discover(site: dict, a_sess) -> tuple[list[tuple[str, int]], list[str], int]:
    """Bounded object-reference discovery through member A's session.

    Fetches the base page plus a bounded set of pages linked from it; from
    every 200 body collects href/src urls, plain-text object paths and
    numeric query values. Returns ``(refs, volatile_tokens, page_fetches)``
    with ``refs`` deduped, sorted (endpoint then numeric) and capped at
    ``MAX_REFS``.
    """
    base = str(site.get("url") or "")
    if not base:
        return [], [], 0
    base = base if base.endswith("/") else base + "/"

    # volatile VALUES to strip from signatures (runtime, per-run)
    tokens: list[str] = []
    for v in (a_sess.cookies or {}).values():
        if v and v not in tokens:
            tokens.append(v)

    refs: set[tuple[str, int]] = set()
    seen_pages: set[str] = set()
    queue: list[str] = [base]
    fetched = 0
    while queue and fetched < MAX_LINK_PAGES:
        url = queue.pop(0)
        if url in seen_pages:
            continue
        seen_pages.add(url)
        resp = a_sess.request("GET", url, body_cap=256 * 1024)[0]
        fetched += 1
        if resp.get("kind") != "http" or resp.get("status") != 200:
            continue
        body = (resp.get("body") or b"").decode("utf-8", "replace")
        for field in TOKEN_FIELDS:  # declared token values are volatile too
            val = find_token_value(body, field)
            if val and val not in tokens:
                tokens.append(val)
        for raw in _HREF_RE.findall(body):
            if not raw or raw.startswith(("mailto:", "javascript:", "#")):
                continue
            full = raw if raw.startswith("http") \
                else urllib.parse.urljoin(url, raw)
            refs.update(_refs_from_url(full))
            if full not in seen_pages and full != base:
                queue.append(full)
        for m in _PLAIN_REF_RE.finditer(body):
            segs = [s for s in m.group(1).split("/") if s]
            if len(segs) == 2:
                refs.add((segs[0], int(segs[1])))

    ordered = sorted(refs)  # (endpoint, numeric) — deterministic
    return ordered[:MAX_REFS], tokens, fetched


# ------------------------------------------------------------------- probes

def _finding(endpoint: str, ref: int, a_name: str, b_name: str,
             a_user: str, a_url: str, meta_a: dict, resp_a: dict,
             meta_b: dict, resp_b: dict, sig: str, refs_scanned: int) -> dict:
    """The ONE finding for a vulnerable endpoint (Scope 4 shape)."""
    sev = severity_for(endpoint)
    critical = sev == "Critical"
    if critical:
        # A18 D1 carve-out: the BUSINESS-RATING label "Critical" stays over
        # the official 8.1 base (the A17 C4 "Severity rationale:" line
        # explains the label-vs-base relationship).
        vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
        score = derived_score(vector)  # 8.1 (unchanged)
    else:
        # A18 D1: vector adjusted to intent (C:H/I:N/A:N -> C:L/I:N/A:N);
        # official 4.3 -> MEDIUM band (was High 5.9).
        vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
        score = derived_score(vector)
        sev = _sev_band(score).title()

    def _block(letter: str, name: str, meta: dict, resp: dict,
               note: str) -> str:
        body = resp.get("body") or b""
        lines = [f"=== SESSION {letter} (profile={name}) ==="]
        lines.append(f"REQUEST: {meta.get('method', 'GET')} {meta.get('url', a_url)}")
        for h in ("Cookie", "User-Agent"):
            if h in (meta.get("headers") or {}):
                lines.append(f"REQUEST_HEADER: {h}: {meta['headers'][h]}")
        lines.append("---")
        if resp.get("status") is not None:  # A18 D3 (H1)
            lines.append(
                f"RESPONSE: HTTP/1.1 {resp.get('status')} ({len(body)} bytes)")
        else:
            lines.append("RESPONSE: (no response captured)")
        lines.append("RESPONSE_BODY (first 1200 bytes):")
        lines.append(body[:1200].decode("utf-8", "replace"))
        lines.append("---")
        lines.append(f"DETECTION: {note}")
        return "\n".join(lines)

    note = (
        f"member {b_name} (second provided session) received HTTP 200 on "
        f"member {a_name}'s object {endpoint}/{ref} with an identical "
        f"volatile-stripped content signature (sha256={sig[:16]}...) — "
        "object-level authorization is missing (CWE-639)"
    )
    header = (
        f"endpoint={endpoint} ref={ref} refs_scanned={refs_scanned} "
        f"verdict=both-200-stripped-signature-match sig={sig}"
    )
    evidence = "\n".join([
        header,
        _block("A", a_name, meta_a, resp_a, note),
        _block("B", b_name, meta_b, resp_b, note),
    ])
    return {
        "category": "idor",
        "check_id": f"idor-{endpoint}",
        "title": f"Broken object level authorization on /{endpoint}/<id> (IDOR)",
        "severity": sev,
        "cvss_score": score,
        "cvss_vector": vector,
        "cwe": CWE_IDOR,
        "owasp": OWASP_IDOR,
        "description": (
            f"Object {endpoint}/{ref} was returned with HTTP 200 to BOTH "
            f"provided member sessions (profile {a_name} and profile {b_name}); "
            "after stripping volatile content the two responses are identical — "
            f"member {b_name} can read member {a_name}'s object simply by "
            "requesting its identifier. Detection only: bounded dual-session "
            "GETs; no data was extracted beyond what the application returned."
        ),
        "impact": (
            f"Missing object-level authorization on /{endpoint}/<id>: any "
            "authenticated member can read ANY other member's objects by "
            "changing the identifier (sequential enumeration exports the "
            "whole object table — PII, invoices, payment records)."
        ),
        "evidence": evidence,
        "remediation": (
            "Enforce object-level authorization SERVER-SIDE: after resolving "
            "the requested object, verify the authenticated principal is "
            "allowed to access it — never trust the client-supplied "
            "identifier alone:\n"
            "\n"
            "```python\n"
            "# before (vulnerable): id comes from the URL; no ownership check\n"
            "inv = db.get_invoice(invoice_id)        # anyone can request any id\n"
            "render(inv)\n"
            "\n"
            "# after (safe): object-level check against the authenticated principal\n"
            "inv = db.get_invoice(invoice_id)\n"
            "if inv is None or inv.owner != current_user:   # authorization check\n"
            "    raise HTTPForbidden(403)\n"
            "render(inv)\n"
            "```\n"
            "\n"
            "Additionally: use unguessable identifiers (UUIDs) as defense in "
            "depth, log and alert on cross-account access attempts, and "
            "return a generic 403 that does not reveal whether the object "
            "exists."
        ),
        "references": (
            "https://owasp.org/Top10/A01_Broken_Access_Control; "
            "https://cwe.mitre.org/data/definitions/639.html"
        ),
        "status": "found",
    }


def run_idor(site: dict, members: list[tuple[str, dict, object]]) -> tuple[int, list[dict], str]:
    """Run the IDOR family against ``site``.

    ``members`` = ordered ``[(profile_name, profile_dict, Session), ...]``
    in profile registration order — A = members[0], B = members[1].
    Returns ``(requests, findings, note)``; never raises. Bounded per
    Scope 4 (2 requests per ref, ``MAX_REFS`` refs, ``BODY_CAP`` bodies).
    """
    if len(members) < 2:
        return 0, [], "needs >=2 profiles"
    a_name, a_prof, a_sess = members[0]
    b_name, _b_prof, b_sess = members[1]
    a_user = str((a_prof or {}).get("user") or "").strip()

    base = str(site.get("url") or "")
    if not base:
        return 0, [], "no site url"
    base = base if base.endswith("/") else base + "/"

    refs, tokens, _fetched = _discover(site, a_sess)
    if not refs:
        return 0, [], "no numeric object references discovered"

    # group refs per endpoint (refs arrive sorted: endpoint, then numeric)
    grouped: list[tuple[str, list[int]]] = []
    for ep, num in refs:
        if grouped and grouped[-1][0] == ep:
            grouped[-1][1].append(num)
        else:
            grouped.append([ep, [num]])

    findings: list[dict] = []
    requests = 0
    probed = 0
    for ep, nums in grouped:
        if probed >= MAX_REFS:
            break
        first_match = None   # smallest numeric matching ref (ordered walk)
        own_match = None     # matching ref where A's body names A's user
        for num in nums:
            if probed >= MAX_REFS:
                break
            probed += 1
            url = f"{base}{ep}/{num}"
            resp_a, meta_a = a_sess.request("GET", url, body_cap=BODY_CAP)
            requests += 1
            if resp_a.get("kind") != "http" or resp_a.get("status") != 200:
                continue  # A did not get 200 -> verdict not met; B skipped
            body_a = (resp_a.get("body") or b"").decode("utf-8", "replace")
            resp_b, meta_b = b_sess.request("GET", url, body_cap=BODY_CAP)
            requests += 1
            if resp_b.get("kind") != "http" or resp_b.get("status") != 200:
                continue  # B denied (403) -> correctly authorized: no finding
            body_b = (resp_b.get("body") or b"").decode("utf-8", "replace")
            sig = signature(body_a, tokens)
            if sig != signature(body_b, tokens):
                continue  # 200/200 but different content -> not this vuln
            hit = (num, meta_a, resp_a, meta_b, resp_b, sig)
            if first_match is None:
                first_match = hit
            if a_user and a_user.lower() in body_a.lower():
                own_match = hit
                break  # own-object evidence: the demonstration ref (stop here)
        ev = own_match or first_match
        if ev is not None:
            num, meta_a, resp_a, meta_b, resp_b, sig = ev
            findings.append(
                _finding(ep, num, a_name, b_name, a_user,
                         meta_a.get("url", f"{base}{ep}/{num}"),
                         meta_a, resp_a, meta_b, resp_b, sig, probed)
            )
    if not findings:
        return requests, [], (
            f"no IDOR verdict on {len(grouped)} endpoint(s) across "
            f"{probed} refs"
        )
    return requests, findings, (
        f"{len(findings)} idor finding(s) in {requests} requests "
        f"over {probed} refs"
    )


__all__ = [
    "run_idor",
    "strip_volatile",
    "signature",
    "severity_for",
    "MAX_REFS",
    "BODY_CAP",
    "CRITICAL_KEYWORDS",
    "CWE_IDOR",
    "OWASP_IDOR",
]
