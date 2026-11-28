"""Shared bounded parameter-candidate scan for the A16 server-side families.

contracts/s16.md Scope 1 (reused by Scope 2+3): each A16 family collects its
OWN candidates — a bounded scan of the discovered pages for forms and
query links, filtered to THAT family's pinned param list, capped at 8 pairs.
The scan is independent of ``injection._discover_forms``' output caps, so
the family's pinned negative controls remain genuine candidates (A15's
``idor-private`` precedent: the control must be probed, and must not match).

Pinned rules:
- param matching is an EXACT case-insensitive param-NAME match against the
  family's pinned list — no substring/partial matching;
- forms contribute (action, method, input names); query links contribute
  (target, GET, the query's parameter names);
- deduped by (url, param), deterministic first-seen order, capped at
  ``MAX_CANDS`` (8) pairs;
- stateless transport (no session cookie — the A16 endpoints are public),
  bounded page budget, bodies capped; a transport failure is a clean skip,
  never a traceback (F15).
"""
from __future__ import annotations

import re
import urllib.parse

from .recon import RECON_TIMEOUT, USER_AGENT, _fetch

#: pinned cap: at most 8 candidate (url, param) pairs per family per run
MAX_CANDS = 8
#: bounded page-fetch budget for discovery (2xx pages count)
PAGE_BUDGET = 6
_PAGE_BODY_CAP = 256 * 1024

#: HTML shape — the same bounded tag grammars injection.py uses for forms
#: and query links (detection-only, regex over a bounded body window).
FORM_RE = re.compile(r"<form\b[^>]*>", re.I)
ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']*)["']""", re.I)
INPUT_NAME_RE = re.compile(
    r"""<(?:input|select|textarea)\b[^>]*name\s*=\s*["']([^"']+)["']""", re.I)
METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']*)["']""", re.I)
A_HREF_RE = re.compile(r"""<a\b[^>]*href\s*=\s*["']([^"']*)["']""", re.I)

#: discovery page list (base first, then common entry points) — the A16
#: pinned target shapes hang their endpoints off the home page.
_EXTRA_PAGES = ("login", "login.php", "admin", "search", "comment")


def _decode(b: bytes) -> str:
    return (b or b"").decode("utf-8", "replace")


def _abs(page_url: str, ref: str) -> str:
    """Resolve ``ref`` against ``page_url`` (same host; http(s) required)."""
    if not ref or ref.startswith("http://") or ref.startswith("https://"):
        return ref if ref.startswith("http") else ref
    return urllib.parse.urljoin(page_url, ref or "/")


def _get(page: str) -> dict:
    """One bounded stateless GET (A16 families run stateless — no session)."""
    return _fetch(page, USER_AGENT, RECON_TIMEOUT, _PAGE_BODY_CAP)


def _pages_2xx(site: dict) -> list[tuple[str, str]]:
    """Bounded (page_url, body) discovery over the pinned page list.

    Follows one level of redirect to a 2xx page; 404/5xx/empty/transport
    are clean skips. Never raises.
    """
    url = str(site.get("url") or "")
    if not url:
        return []
    base = url if url.endswith("/") else url + "/"
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    candidates = [base] + [base + p for p in _EXTRA_PAGES]
    fetched = 0
    for page in candidates:
        if fetched >= PAGE_BUDGET:
            break
        r = _get(page)
        if r.get("kind") != "http":
            continue
        status = r.get("status")
        if status in (301, 302, 303, 307, 308):
            loc = next((v for k, v in r.get("headers", [])
                        if k.lower() == "location"), None)
            if not loc:
                continue
            tgt = loc if loc.startswith("http") else _abs(page, loc)
            rr = _get(tgt)
            if rr.get("kind") == "http" and rr.get("status") in (200, 204):
                page, r = tgt, rr
            else:
                continue
        if r.get("status") not in (200, 204):
            continue
        body = _decode(r.get("body", b""))
        if not body or page in seen:
            continue
        seen.add(page)
        fetched += 1
        out.append((page, body))
    return out


def discover(site: dict, allowed_params) -> list[dict]:
    """The family's bounded candidate list.

    ``allowed_params`` is the family's PINNED param-name list; matching is an
    exact case-insensitive name comparison (``'Page'`` matches ``'page'``;
    ``'name'`` never does). Returns up to ``MAX_CANDS`` dicts of
    ``{"url", "method", "param"}`` in deterministic first-seen order.
    """
    allowed = {str(p).lower() for p in (allowed_params or ())}
    if not allowed:
        return []
    out: list[dict] = []
    seen: set[tuple] = set()

    def consider(url: str, method: str, param: str) -> None:
        if not url or not param:
            return
        key = (url.lower(), param.lower())
        if key in seen:
            return
        seen.add(key)
        out.append({"url": url, "method": method.upper() or "GET",
                    "param": param})

    for page, body in _pages_2xx(site):
        if len(out) >= MAX_CANDS:
            break
        # forms: declared input names against the action (or the page url)
        for m in FORM_RE.finditer(body):
            tag = m.group(0)
            am = ACTION_RE.search(tag)
            action = am.group(1) if am else ""
            action = _abs(page, action) if action else page
            window = body[m.end(): m.end() + 400]
            names = INPUT_NAME_RE.findall(window)[:3]
            mm = METHOD_RE.search(tag)
            method = mm.group(1).upper() if mm else "GET"
            for nm in names:
                if nm.lower() in allowed:
                    consider(action, method, nm)
        # query links: the query's parameter names against the link target
        for href in A_HREF_RE.findall(body):
            if "?" not in href:
                continue
            raw_target, _q, query = href.partition("?")
            target = _abs(page, raw_target)
            if not target.startswith("http"):
                continue
            for pair in query.split("&"):
                pname = pair.split("=", 1)[0].strip()
                if not pname or "#" in pname or "%" in pname:
                    continue
                if pname.lower() in allowed:
                    consider(target, "GET", pname)
    return out[:MAX_CANDS]


__all__ = ["discover", "MAX_CANDS", "PAGE_BUDGET"]
