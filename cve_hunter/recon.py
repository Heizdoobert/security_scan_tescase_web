"""``cve-hunter recon`` — safe-by-construction recon + fingerprinting (S3).

Pinned by contracts/s3.md (spec F4):
- stdlib only (urllib + ssl); GET only; no auth; no cookie jar;
- ``User-Agent`` is the pinned literal ``cve-hunter/0.3 (recon)``
  (NOT derived from ``__version__``);
- redirects are never followed (3xx is the final probe status); a request is
  never sent to a host different from the site's URL;
- body cap ``RECON_BODY_CAP`` = 1 MiB per response (fingerprint from the prefix);
- at most 1 request per ``RECON_MIN_INTERVAL`` = 0.5 s, at most
  ``RECON_MAX_REQUESTS`` = 40 per run, per-request timeout 8 s;
- 5xx storm: only status >= 500 increments the streak; ANY other outcome
  (other status, timeout, connection error) resets it to 0; streak 5 -> stop,
  print ``RECON STOPPED: 5xx storm``, final status ``aborted_5xx``;
- unreachable target (first request refused/timeout) -> exit 1,
  ``recon_runs.status = "error"``, audit summary ``result="error"``;
- fingerprint mappings are pinned; tech names lowercase; first-in-probe-order
  wins on a version conflict; ``UNIQUE(site, tech)`` upsert (latest run wins);
- every HTTP request -> ``audit_log`` ``action="recon_request"`` plus one
  ``action="recon"`` summary row; all recon targets store the site NAME.
"""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import db
from .sites import utc_now_iso

# ------------------------------------------------------------------- pinned
RECON_BODY_CAP = 1024 * 1024          # 1 MiB
RECON_MIN_INTERVAL = 0.5              # seconds between request starts
# small margin on top of the 0.5 s minimum so the ">= 1 per 0.5 s" guarantee
# holds even under sleep granularity; the pinned minimum itself stays 0.5 s.
_RATE_MARGIN = 0.05
RECON_MAX_REQUESTS = 40               # per run
RECON_TIMEOUT = 8                     # per-request seconds
USER_AGENT = "cve-hunter/0.3 (recon)"  # pinned literal, never from __version__
STOP_STREAK = 5                       # consecutive 5xx that aborts the run

#: probe order (11 default paths); --extra-paths are appended after these.
BASE_PROBES = ("/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
COMMON_PATHS = ("/login", "/admin", "/api", "/api/v1", "/health", "/status", "/wp-login.php")
DEFAULT_PROBE_COUNT = len(BASE_PROBES) + len(COMMON_PATHS)  # 11

# Pinned fingerprint mappings.
_COOKIE_TECH = {
    "jsessionid": "java",
    "asp.net_sessionid": "asp.net",
    "phpsessid": "php",
}
#: homepage HTML markers (lowercased substring -> tech). Order = probe order.
HTML_MARKERS = (
    ("wp-content", "wordpress"),
    ("wp-includes", "wordpress"),
    ("data-reactroot", "react"),
    ("__react_devtools_global_hook__", "react"),
    ("react-dom", "react"),
    ("__vue__", "vue"),
    ("vue.min.js", "vue"),
    ("ng-app", "angular"),
    ("ng-version", "angular"),
    ("angular.min.js", "angular"),
)


# ------------------------------------------------------------------- transport
def _raise_final(self, req, fp, code, msg, headers):
    """Surface the 3xx as an HTTPError — the redirect is the FINAL probe status."""
    raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: every 3xx becomes the returned probe status."""

    http_error_301 = _raise_final
    http_error_302 = _raise_final
    http_error_303 = _raise_final
    http_error_307 = _raise_final
    http_error_308 = _raise_final


_SSL_CTX = ssl.create_default_context()
_OPENER = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=_SSL_CTX),
    _NoRedirectHandler(),
)


def _header_list(msg) -> list[tuple[str, str]]:
    """Normalize a header container to [(name, value)] (duplicates kept)."""
    if msg is None:
        return []
    return [(k, v) for k, v in msg.items()]


def _short(reason: str) -> str:
    reason = " ".join(str(reason).split())
    return reason[:160] if reason else "transport error"


def _safe_close(response) -> None:
    """Best-effort close of an HTTP response object (never raises)."""
    try:
        response.close()
    except Exception:  # pragma: no cover - best effort
        pass


def _declared_length(msg) -> int | None:
    """The response's declared ``Content-Length`` (non-negative int) or None."""
    if msg is None:
        return None
    try:
        raw = msg.get("Content-Length")
    except Exception:
        return None
    if raw is None:
        return None
    try:
        value = int(str(raw).strip())
    except ValueError:
        return None
    return value if value >= 0 else None


def _fetch(url: str, user_agent: str, timeout: int, body_cap: int) -> dict:
    """One safe-by-construction GET — the shared S3 transport base.

    GET only, never follows a redirect (3xx is the final status), host-locked,
    no Cookie/auth headers, the caller's pinned ``User-Agent``, body capped at
    ``body_cap``, per-request timeout ``timeout``. Returns
    ``{"kind": "http", ...}`` or ``{"kind": "transport_error", ...}``; never
    raises — transport failures become a one-line reason (F15).

    The error-status (HTTPError) body read is INSIDE the transport-failure net
    (pinned S7, fixing the S6 nit): a mid-body disconnect on an error status —
    the peer closing after a PARTIAL body — is a transport failure, never a
    captured response. Depending on the runtime the bounded ``read(n)`` either
    raises ``IncompleteRead``/``OSError`` or merely returns the short read, so
    both shapes are caught: the broad ``except`` net plus a completeness check
    against the declared ``Content-Length`` (a fully-received body is always
    captured, a body cut short by the peer never is).
    """
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": user_agent, "Accept": "*/*"},
    )

    def _truncated(headers, body) -> bool:
        declared = _declared_length(headers)
        return (declared is not None and len(body) < min(declared, body_cap))

    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            headers = _header_list(resp.headers)
            body = resp.read(body_cap)
            if _truncated(headers, body):
                return {
                    "kind": "transport_error",
                    "reason": "incomplete body (peer closed mid-body)",
                }
            return {
                "kind": "http",
                "status": resp.status,
                "headers": headers,
                "body": body,
            }
    except urllib.error.HTTPError as e:  # 3xx/4xx/5xx land here (not followed)
        headers = _header_list(e.headers)
        try:
            body = e.read(body_cap)
        except (
            socket.timeout,
            TimeoutError,
            http.client.HTTPException,
            ConnectionError,
            OSError,
        ) as e2:  # read raised mid-body (e.g. IncompleteRead on some runtimes)
            _safe_close(e)
            return {"kind": "transport_error",
                    "reason": _short(str(e2) or "mid-body disconnect")}
        if _truncated(e.headers, body):
            # Pinned S7: declared Content-Length cut short by the peer
            # (partial body + close) — a transport failure, never a capture.
            _safe_close(e)
            return {
                "kind": "transport_error",
                "reason": "incomplete body (peer closed mid-body)",
            }
        _safe_close(e)
        return {"kind": "http", "status": e.code, "headers": headers, "body": body}
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", None) or str(e)
        return {"kind": "transport_error", "reason": _short(str(reason))}
    except (
        socket.timeout,
        TimeoutError,
        http.client.HTTPException,
        ConnectionError,
        OSError,
    ) as e:  # broad net: any socket-level failure is a transport error
        return {"kind": "transport_error", "reason": _short(str(e))}


def _do_request(url: str) -> dict:
    """One recon GET (pinned UA ``cve-hunter/0.3 (recon)``) via ``_fetch``.

    Returns {"kind": "http", ...} or {"kind": "transport_error", ...}; never
    raises — safe by construction (GET only, pinned UA, no redirect following,
    body capped).
    """
    return _fetch(url, USER_AGENT, RECON_TIMEOUT, RECON_BODY_CAP)


# ------------------------------------------------------------------- probes
def build_probe_list(extra_paths: list[str]) -> list[str]:
    """The full probe list: base + common + deduped extra paths (in order)."""
    paths = list(BASE_PROBES) + list(COMMON_PATHS)
    for raw in extra_paths or []:
        p = (raw or "").strip()
        if not p:
            continue
        if not p.startswith("/"):
            p = "/" + p
        if p not in paths:
            paths.append(p)
    return paths


def _url_for(base_url: str, path: str) -> str:
    """Join the site base with the probe path on the SAME host (pinned)."""
    return urllib.parse.urljoin(base_url.rstrip("/") + "/", path)


# ------------------------------------------------------------- fingerprinting
def split_name_version(value: str) -> tuple[str, str]:
    """``nginx/1.25.3`` -> (``nginx``, ``1.25.3``); ``PHP/8.1`` -> (``php``, ``8.1``).

    Name before ``/`` = tech (lowercase); part after = version (if present).
    Falls back to a whitespace split when there is no ``/``.
    """
    value = value.strip()
    if "/" in value:
        name, _, ver = value.partition("/")
        return name.strip().lower(), ver.strip()
    parts = value.split(None, 1)
    if len(parts) == 2:
        return parts[0].strip().lower(), parts[1].strip()
    return value.lower(), ""


def _header_views(headers: list[tuple[str, str]]):
    first: dict[str, str] = {}
    allv: dict[str, list[str]] = {}
    for name, value in headers:
        key = name.lower()
        first.setdefault(key, value)
        allv.setdefault(key, []).append(value)
    return first, allv


def _generator_content(html: str) -> str | None:
    for tag in re.findall(r"<meta\b[^>]*>", html, re.IGNORECASE):
        if re.search(r'name\s*=\s*["\']generator["\']', tag, re.IGNORECASE):
            m = re.search(r'content\s*=\s*["\']([^"\']*)["\']', tag, re.IGNORECASE)
            if m:
                return m.group(1)
    return None


def fingerprint(probes: list[dict]) -> dict[str, tuple[str, str]]:
    """Pinned fingerprinting over the probed responses.

    ``probes`` are the recorded ``http`` outcomes in probe order, each a dict
    with ``path``/``headers``/``is_home``/``html``. Returns an ordered dict
    ``tech -> (version, evidence)``; first-in-probe-order wins on conflict.
    """
    found: dict[str, tuple[str, str]] = {}
    for p in probes:
        first, allv = _header_views(p["headers"])
        # --- header heuristics (all probes) ---
        for hname in ("Server", "X-Powered-By", "X-Generator"):
            val = first.get(hname.lower())
            if val:
                tech, ver = split_name_version(val)
                if tech and tech not in found:
                    found[tech] = (ver, f"{hname}: {val}")
        val = first.get("x-aspnet-version")
        if val and "asp.net" not in found:
            found["asp.net"] = (val, f"X-AspNet-Version: {val}")
        for cookie in allv.get("set-cookie", []):
            cname = cookie.split("=", 1)[0].strip().lower()
            tech = _COOKIE_TECH.get(cname)
            if tech and tech not in found:
                found[tech] = ("", f"Set-Cookie: {cookie.strip()}")
        # --- homepage HTML heuristics (home probe only) ---
        if p.get("is_home") and p.get("html"):
            html = p["html"]
            gen = _generator_content(html)
            if gen:
                tech, ver = split_name_version(gen)
                if tech and tech not in found:
                    found[tech] = (ver, gen)
            lowered = html.lower()
            for marker, tech in HTML_MARKERS:
                if marker in lowered and tech not in found:
                    found[tech] = ("", marker)
    return found


# --------------------------------------------------------------------- output
def _print_probe(name: str, method: str, path: str, status, extra) -> None:
    if isinstance(status, str):  # transport error (no HTTP status)
        print(f"RECON {name} {method} {path} -> {status} ({extra})", flush=True)
    else:
        print(f"RECON {name} {method} {path} -> {status} ({extra}b)", flush=True)


def _persist(name, started, finished, status, requests, note, found) -> None:
    """recon_runs row + fingerprint upserts (atomic) + the summary audit row."""
    conn = db.connect()
    try:
        with conn:
            db.record_recon_run(conn, name, started, finished, status, requests, note)
            for tech, (version, evidence) in found.items():
                db.upsert_fingerprint(conn, name, started, tech, version, evidence)
    finally:
        conn.close()
    db.log_action("recon", target=name, result=status, detail=f"requests={requests}")


# ------------------------------------------------------------------- the run
def run_recon(site: dict, extra_paths: list[str]) -> int:
    """Run the safe recon against ``site``; returns the CLI exit code (0 or 1).

    The caller has already passed the fail-closed gate for ``recon``.
    """
    name = site["name"]
    base_url = site["url"]
    all_probes = build_probe_list(extra_paths)

    started = utc_now_iso()
    probes: list[dict] = []          # recorded http outcomes (for fingerprints)
    sent = 0                          # attempts sent (drives the 40-cap + rate limit)
    streak = 0
    final_status = "completed"
    note = ""
    last_start = None

    for path in all_probes:
        if sent >= RECON_MAX_REQUESTS:
            break
        # rate limit: at most one request per RECON_MIN_INTERVAL (measured on the
        # request START of the previous probe, + a small timing-safety margin)
        if last_start is not None:
            target = last_start + RECON_MIN_INTERVAL + _RATE_MARGIN
            now = time.monotonic()
            if now < target:
                time.sleep(target - now)
        last_start = time.monotonic()

        result = _do_request(_url_for(base_url, path))
        sent += 1

        if result["kind"] == "transport_error":
            if sent == 1:
                # the target is unreachable -> hard error (pinned)
                final_status = "error"
                note = result["reason"]
                _print_probe(name, "GET", path, "ERROR", result["reason"])
                break
            # a mid-run transport hiccup resets the 5xx streak (pinned) and we continue
            streak = 0
            _print_probe(name, "GET", path, "ERROR", result["reason"])
            continue

        status = result["status"]
        body = result["body"]
        is_home = (path == "/")
        html = body.decode("utf-8", "replace") if is_home else ""
        probes.append(
            {"path": path, "status": status, "headers": result["headers"],
             "is_home": is_home, "html": html}
        )
        _print_probe(name, "GET", path, status, len(body))
        db.log_action("recon_request", target=name, result=str(status), detail=f"GET {path}")

        if status >= 500:
            streak += 1
            if streak >= STOP_STREAK:
                final_status = "aborted_5xx"
                note = "5xx storm"
                print("RECON STOPPED: 5xx storm", flush=True)
                break
        else:
            streak = 0

    found = fingerprint(probes)
    finished = utc_now_iso()
    # ``requests`` = completed HTTP requests (== the recon_request audit rows).
    _persist(name, started, finished, final_status, len(probes), note, found)

    for tech in sorted(found):
        version, evidence = found[tech]
        print(f"FINGERPRINT {tech} {version or '-'}  [{evidence}]", flush=True)
    print(f"RECON {name}: {final_status} requests={len(probes)} fingerprints={len(found)}", flush=True)

    return 1 if final_status == "error" else 0
