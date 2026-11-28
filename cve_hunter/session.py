"""``cve-hunter`` auth/session layer (A14) — per-site cookie jar + login flow.

Pinned by contracts/s14.md (Scope 1 + 3):

- **one session per site** — ``Session`` is built from the site dict; its
  cookie store IS the site's. Every request made through the session sends
  the stored ``Cookie`` header and captures every ``Set-Cookie`` from the
  response (manual parsing — stdlib only, no cookiejar state to leak);
- **login flow** — ``login(profile)``: GET the login page, parse the form
  for a declared CSRF field (its ``value`` is replayed into the POST), POST
  the credentials, and treat success as *a ``Set-Cookie`` received AND the
  success marker (default ``Welcome``) present in the response body*.
  Returns ``(ok, reason)``;
- **credential hygiene** (Scope 7) — credentials are never echoed into the
  ``(ok, reason)`` result, printed output, reports or audit rows. ``reason``
  is a fixed-vocabulary one-line phrase (transport error, no cookie, no
  success marker, missing profile field) — never a credential value;
- transport mirrors ``recon._fetch``: never raises, a 3xx is the final
  status (the opener does not follow redirects; the login flow follows the
  ``Location`` explicitly, up to two hops), bodies capped, per-request
  timeout.

The login POST is a bounded single request; the session never re-sends
credentials anywhere else — only the opaque session cookie travels forward.
"""
from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request

from .recon import (
    RECON_TIMEOUT,
    _OPENER,
    _header_list,
    _safe_close,
    _short,
)

#: default success marker required in the login response body (Scope 3)
DEFAULT_SUCCESS_MARKER = "Welcome"
#: hidden token fields recognised as CSRF tokens (precedence order)
TOKEN_FIELDS = ("_token", "authenticity_token", "csrf", "csrf_token")
#: max 3xx hops the login flow follows (pinned, bounded)
_MAX_REDIRECTS = 2


def find_token_value(html: str, field: str) -> str | None:
    """The ``value`` of the first ``<input>`` named ``field`` in ``html``.

    Handles both attribute orders (``name`` before or after ``value``) and a
    declared-but-empty token (returns ``""``). Returns ``None`` when the
    field is not declared at all. Never raises on malformed HTML (Scope 5
    reuses this for probe-form token capture).
    """
    for m in re.finditer(r"<input\b[^>]*>", html or "", re.I):
        tag = m.group(0)
        if re.search(rf'name\s*=\s*["\']{re.escape(field)}["\']', tag, re.I):
            vm = re.search(r"value\s*=\s*[\"']([^\"']*)[\"']", tag, re.I)
            return vm.group(1) if vm else ""
    return None


def cookie_from_set_cookie(value: str) -> tuple[str, str] | None:
    """``name=value; Path=/; HttpOnly`` -> ``(name, value)``.

    Only the first ``;``-separated pair is the cookie itself; attributes are
    ignored (they are never credential material for our purposes). Returns
    ``None`` when the header is unparseable.
    """
    pair = (value or "").split(";", 1)[0].strip()
    if "=" not in pair:
        return None
    name, _, val = pair.partition("=")
    name = name.strip()
    if not name:
        return None
    return name, val.strip()


class Session:
    """One site's HTTP session: cookie store + authenticated requests + login."""

    def __init__(self, site: dict):
        self.site = dict(site or {})
        self.base_url = str(self.site.get("url") or "")
        #: name -> value, insertion-ordered (the site's entire cookie store)
        self.cookies: dict[str, str] = {}

    # --------------------------------------------------------------- cookies
    def cookie_header(self) -> str:
        """The stored cookies as one ``Cookie`` header value ("" if none)."""
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def _capture(self, headers: list[tuple[str, str]] | None) -> None:
        """Store every ``Set-Cookie`` from a response header list."""
        for k, v in headers or []:
            if k.lower() != "set-cookie":
                continue
            parsed = cookie_from_set_cookie(v)
            if parsed:
                self.cookies[parsed[0]] = parsed[1]

    # ------------------------------------------------------------------ urls
    def _abs(self, url: str) -> str:
        """Resolve a relative login path against the site base (same host)."""
        if url.startswith("http://") or url.startswith("https://"):
            return url
        base = self.base_url if self.base_url.endswith("/") else self.base_url + "/"
        return urllib.parse.urljoin(base, url)

    # -------------------------------------------------------------- transport
    def request(
        self,
        method: str,
        url: str,
        body: bytes | None = None,
        body_cap: int = 128 * 1024,
        timeout: int = RECON_TIMEOUT,
    ) -> tuple[dict, dict]:
        """One GET/POST through the session's cookie jar.

        Sends the stored ``Cookie`` header and captures ``Set-Cookie`` from
        the response. Returns ``(response, meta)`` where ``response`` has the
        exact shape of ``recon._fetch`` (``kind='http'`` with
        ``status``/``headers``/``body``, or ``kind='transport_error'`` with a
        one-line ``reason``) and ``meta`` carries the replayable request
        (method/url/body/headers — including the ``Cookie`` header, so PoC
        evidence stays replayable, Scope 6). Never raises.
        """
        headers = {"User-Agent": "cve-hunter/0.3 (session)", "Accept": "*/*"}
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        cookie = self.cookie_header()
        if cookie:
            headers["Cookie"] = cookie
        req = urllib.request.Request(
            self._abs(url), data=body, method=method.upper(), headers=headers
        )
        meta = {
            "method": method.upper(),
            "url": req.full_url,
            "body": (body or b"").decode("utf-8", "replace"),
            "headers": headers,
        }
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                resp_headers = _header_list(resp.headers)
                self._capture(resp_headers)
                return (
                    {
                        "kind": "http",
                        "status": resp.status,
                        "headers": resp_headers,
                        "body": resp.read(body_cap),
                    },
                    meta,
                )
        except urllib.error.HTTPError as e:  # 3xx/4xx/5xx land here (not followed)
            hdrs = _header_list(e.headers)
            try:
                b = e.read(body_cap)
            except Exception:  # mid-body disconnect: keep the partial body
                b = b""
            _safe_close(e)
            self._capture(hdrs)
            return {"kind": "http", "status": e.code, "headers": hdrs, "body": b}, meta
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            reason = getattr(e, "reason", None) or str(e)
            return {"kind": "transport_error", "reason": _short(str(reason))}, meta

    # ------------------------------------------------------------------ login
    def _follow(self, resp: dict, start_url: str) -> tuple[dict, str]:
        """Follow up to ``_MAX_REDIRECTS`` 3xx ``Location`` hops (bounded)."""
        cur_url = start_url
        for _ in range(_MAX_REDIRECTS + 1):
            if (
                resp.get("kind") != "http"
                or resp.get("status") not in (301, 302, 303, 307, 308)
            ):
                return resp, cur_url
            loc = next(
                (v for k, v in resp.get("headers", []) if k.lower() == "location"),
                None,
            )
            if not loc:
                return resp, cur_url
            cur_url = (
                loc if loc.startswith("http")
                else urllib.parse.urljoin(cur_url, loc)
            )
            resp, _ = self.request("GET", cur_url)
        return resp, cur_url

    def _csrf_from_page(self, page: str, profile: dict) -> tuple[str | None, str | None]:
        """The declared CSRF (field, value) for this login page, or (None, None).

        Precedence: the profile's explicit ``csrf_field`` first, then the
        well-known token field names. Only a field actually declared in the
        page is used — a token is never fabricated (Scope 3 + 5).
        """
        order: list[str] = []
        prof = profile.get("csrf_field")
        if prof and str(prof).strip():
            order.append(str(prof).strip())
        for f in TOKEN_FIELDS:
            if f not in order:
                order.append(f)
        for field in order:
            value = find_token_value(page, field)
            if value is not None:
                return field, value
        return None, None

    def login(
        self,
        profile: dict,
        success_marker: str = DEFAULT_SUCCESS_MARKER,
    ) -> tuple[bool, str]:
        """The pinned A14 login flow. Returns ``(ok, reason)``.

        GET login_url -> parse the form for a declared CSRF field -> POST
        the credentials (token included when declared) -> success = a
        ``Set-Cookie`` received AND ``success_marker`` in the body.
        ``reason`` is a fixed-vocabulary phrase; it NEVER carries credential
        values (Scope 7).
        """
        login_url = str((profile or {}).get("login_url") or "").strip()
        if not login_url:
            return False, "login_url missing from auth profile"
        user_field = str((profile or {}).get("user_field") or "").strip()
        pass_field = str((profile or {}).get("pass_field") or "").strip()
        user = str((profile or {}).get("user") or "")
        password = str((profile or {}).get("pass") or "")
        if not user_field or not pass_field or not user or not password:
            return False, "auth profile incomplete (field/user/pass missing)"
        login_url = self._abs(login_url)

        # 1) GET the login page (follow a bounded number of redirects)
        resp, final_url = self._follow(self.request("GET", login_url)[0], login_url)
        if resp.get("kind") != "http":
            return False, f"transport error: {resp.get('reason', 'error')}"
        if resp.get("status") not in (200, 204):
            return False, f"login page returned HTTP {resp.get('status')}"
        page = (resp.get("body") or b"").decode("utf-8", "replace")

        # 2) declared CSRF field -> replay its value into the POST
        csrf_field, token = self._csrf_from_page(page, profile)
        fields = {user_field: user, pass_field: password}
        if csrf_field and token is not None:
            fields[csrf_field] = token

        # 3) POST the credentials (one bounded request, never re-sent)
        data = urllib.parse.urlencode(fields).encode("utf-8")
        post_url = final_url if final_url.startswith("http") else login_url
        resp, _meta = self.request("POST", post_url, body=data)
        if resp.get("kind") != "http":
            return False, f"transport error: {resp.get('reason', 'error')}"
        set_cookies = [
            v for k, v in resp.get("headers", []) if k.lower() == "set-cookie"
        ]
        if not set_cookies:
            return False, "no session cookie set by the server"
        body = (resp.get("body") or b"").decode("utf-8", "replace")
        if success_marker and success_marker not in body:
            return False, "no success marker in login response"
        return True, "ok"


# ------------------------------------------------------------- A15: registry
#
# contracts/s15.md Scope 2: one cookie jar per (site, profile) — the A14
# one-session-per-site rule generalized. ``get_session`` returns the stored
# jar for that key (creating it on first use), so an assess run can hold
# several logged-in members of the same site simultaneously (IDOR family);
# ``clear_sessions`` resets the store (assess calls it at run start so a
# fresh run never inherits a stale jar).

_REGISTRY: dict[tuple[str, str], Session] = {}


def _reg_key(site: dict, profile: str) -> tuple[str, str]:
    ident = f"{site.get('url') or ''}|{site.get('name') or ''}"
    return (ident, str(profile or "primary"))


def get_session(site: dict, profile: str = "primary") -> Session:
    """The site/profile's session (created on first use), from the registry.

    Existing one-session callers (A14) pass a single profile and get the
    same ``Session`` they built before — transparently keyed now.
    """
    key = _reg_key(site or {}, profile)
    sess = _REGISTRY.get(key)
    if sess is None:
        sess = Session(site or {})
        _REGISTRY[key] = sess
    return sess


def clear_sessions() -> None:
    """Drop all stored session jars (one assess run = one fresh store)."""
    _REGISTRY.clear()


__all__ = [
    "Session",
    "DEFAULT_SUCCESS_MARKER",
    "TOKEN_FIELDS",
    "cookie_from_set_cookie",
    "find_token_value",
    "get_session",
    "clear_sessions",
]
