"""SSRF detection (A16, contracts/s16.md Scope 2) — scanner-side canary.

CWE-918, OWASP A10. The strongest proof class of the three: the scanner
binds its OWN loopback listener and the finding stands on the target
fetching it.

- **canary** — ``_Canary`` binds the deterministic ``127.0.0.1:18099``
  (OS free port only on collision, so detection still runs), serves the
  PINNED token ``vh_ssrf_canary_5e8a1c`` (a scanner-generated non-secret
  constant, allowed in evidence) on path ``/vh-ssrf-canary``, records the
  FIRST request (method, path, User-Agent) and CLOSES after exactly 1 hit
  or a 2.5 s timeout. Loopback-only bind; the port is released on close
  (asserted in tests). One canary per (endpoint, param) probe, sequential —
  never one shared listener for a batch;
- **verdict per (endpoint, param)** — a finding iff the canary recorded a
  hit (the finding stands on the hit ALONE); if the app response also
  contains the token the evidence is flagged ``reflected=yes`` (else
  ``reflected=no``) — reflection only strengthens, it never gates;
- **candidates** — own bounded scan filtered to the PINNED param list
  ``url|target|dest|fetch|callback|redirect|next|return|to`` (exact
  case-insensitive name match); capped at 8 pairs; total SSRF probes ≤ 8;
- **evidence** — the FULL request in ``injection._poc_evidence`` shape
  (REQUEST: / --- / RESPONSE: / RESPONSE_BODY / DETECTION:) PLUS the
  canary-hit line (method, path, User-Agent, the pinned token, and the
  literal ``reflected=yes`` / ``reflected=no`` flag);
- **documented limitation** (rendered in the finding + report): proof
  requires the target to reach the scanner's loopback (true for
  127.0.0.1 targets); external OOB callbacks are OUT of scope.

check_id reuses ``injection._ep`` + ``injection._slug``: ``ssrf-<ep>-<param>``.
Severity HIGH 7.5. Stateless (the A16 endpoints are public); self-gated to
permission ``full`` — ZERO requests under ``safe``.
"""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import gate
from . import paramscan
from .bounty import _sev_band, derived_score
from .injection import _decode, _ep, _poc_evidence, _request, _slug

#: pinned scanner-generated canary token (non-secret; allowed in evidence).
CANARY_TOKEN = "vh_ssrf_canary_5e8a1c"
#: pinned canary path the target must fetch.
CANARY_PATH = "/vh-ssrf-canary"
#: pinned wait before the canary closes without a hit (≤3 s total lifetime).
CANARY_TIMEOUT = 2.5
#: pinned deterministic canary port (byte-stable reports; OS free port is
#: only the collision fallback in ``_Canary.start()``).
CANARY_PORT = 18099
#: PINNED param list (Scope 2) — exact case-insensitive name match.
PARAMS = ("url", "target", "dest", "fetch", "callback",
          "redirect", "next", "return", "to")
#: pinned total SSRF probe budget per run.
MAX_PROBES = 8

CWE_SSRF = "CWE-918"
OWASP_SSRF = "A10:2021 Security Misconfiguration"


class _Canary:
    """The scanner-side loopback canary listener (pinned lifecycle).

    ``start()`` binds 127.0.0.1:18099 (deterministic; OS free port only on
    collision) and returns the port;
    ``wait()`` blocks until the first hit (recording method/path/UA) or the
    2.5 s timeout, then CLOSES the server and releases the port — on every
    code path (hit, timeout, exception). Loopback-only; never serves any
    other content.
    """

    def __init__(self) -> None:
        self._srv: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._hit: dict | None = None
        self.port: int | None = None

    def start(self) -> int:
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", CANARY_PORT), _canary_handler(self))
        except OSError:
            # Collision (e.g. a second scanner canary is live): fall back to an
            # OS free port so detection still runs; the report port is then
            # non-deterministic (documented edge case, loopback only).
            srv = ThreadingHTTPServer(("127.0.0.1", 0), _canary_handler(self))
        self._srv = srv
        self.port = int(srv.server_address[1])
        self._thread = threading.Thread(
            target=srv.serve_forever, daemon=True, name="vh-ssrf-canary")
        self._thread.start()
        return self.port

    def wait(self, timeout: float = CANARY_TIMEOUT) -> dict | None:
        """Block until the first hit or ``timeout``; ALWAYS closes."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if self._hit is not None:
                    self.close()
                    return self._hit
            time.sleep(0.02)
        self.close()
        return None

    def close(self) -> None:
        srv, self._srv = self._srv, None
        if srv is None:
            return
        try:
            srv.shutdown()
        except Exception:  # pragma: no cover - best effort
            pass
        try:
            srv.server_close()
        except Exception:  # pragma: no cover - best effort
            pass


def _canary_handler(canary: _Canary):
    """Build the canary handler class bound to ``canary`` (records once)."""

    class _H(BaseHTTPRequestHandler):  # noqa: N801 - stdlib API shape
        def log_message(self, *a) -> None:  # quiet
            pass

        def _record(self) -> None:
            with canary._lock:
                if canary._hit is None:  # FIRST request only (pinned)
                    canary._hit = {
                        "method": self.command,
                        "path": self.path,
                        "ua": self.headers.get("User-Agent") or "",
                    }

        def _serve(self) -> None:
            self._record()
            body = CANARY_TOKEN.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        def do_GET(self) -> None:  # noqa: N802
            self._serve()

        def do_POST(self) -> None:  # noqa: N802
            self._serve()

    return _H


def _probe(candidate: dict, value: str) -> tuple[dict, dict]:
    """One GET probe with the canary URL as the param value (no re-encode)."""
    url = candidate["url"]
    sep = "&" if "?" in url else "?"
    full = f"{url}{sep}{candidate['param']}={value}"
    return _request("GET", full)


def _finding(candidate: dict, meta: dict, resp: dict, hit: dict,
             reflected: bool, canary_url: str) -> dict:
    status = resp.get("status")
    note = (
        "scanner-side loopback canary recorded the target's request — the "
        "application fetched an attacker-chosen URL server-side (CWE-918); "
        "finding stands on the canary hit alone"
    )
    ev = _poc_evidence(meta, resp, canary_url, note)
    ev += (
        "\n"
        f"CANARY HIT: {hit.get('method', 'GET')} {hit.get('path', CANARY_PATH)} "
        f"UA={hit.get('ua', '')} token={CANARY_TOKEN} "
        f"reflected={'yes' if reflected else 'no'}"
    )
    ref_txt = ("carried the canary token in the response (reflected)"
               if reflected else
               "did not reflect the token — the hit is the proof")
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
    score = derived_score(vector)  # A18 D1: official score of the vector (8.2)
    return {
        "category": "ssrf",
        "check_id": f"ssrf-{_ep(candidate)}-{_slug(candidate['param'])}",
        "title": f"Server-side request forgery on parameter '{candidate['param']}'",
        "severity": _sev_band(score).title(),
        "cvss_score": score,
        "cvss_vector": vector,
        "cwe": CWE_SSRF,
        "owasp": OWASP_SSRF,
        "description": (
            f"The parameter '{candidate['param']}' caused the server to "
            f"fetch an attacker-chosen URL: a scanner-side loopback canary "
            f"(127.0.0.1:{CANARY_PORT}, path {CANARY_PATH}) recorded the "
            f"target's request ({hit.get('method', 'GET')} "
            f"{hit.get('path', CANARY_PATH)}) and the response "
            f"{ref_txt}. Detection only: the canary served one bounded "
            "response and closed."
        ),
        "impact": (
            "The application's network position is the attack surface: "
            "internal services, admin interfaces and cloud metadata "
            "endpoints reachable from the backend become reachable by an "
            "unauthenticated attacker; classic chains reach credential "
            "theft and internal pivoting."
        ),
        "evidence": ev,
        "remediation": (
            "Never fetch user-supplied URLs without a strict scheme+host "
            "allow-list, and block loopback/private ranges:\n"
            "\n"
            "```python\n"
            "# before (vulnerable): the requested URL is fetched as-is\n"
            "urllib.request.urlopen(request.GET[\"url\"]).read()\n"
            "\n"
            "# after (safe): allow-listed hosts, private addresses blocked\n"
            "import ipaddress, socket, urllib.parse\n"
            "\n"
            "ALLOWED_HOSTS = {\"api.example.com\"}\n"
            "\n"
            "def safe_fetch(url: str) -> bytes:\n"
            "    parts = urllib.parse.urlparse(url)\n"
            "    if parts.scheme not in (\"http\", \"https\") or parts.hostname not in ALLOWED_HOSTS:\n"
            "        raise PermissionError(\"url not allowed\")\n"
            "    for info in socket.getaddrinfo(parts.hostname, parts.port or 443):\n"
            "        ip = ipaddress.ip_address(info[4][0])\n"
            "        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:\n"
            "            raise PermissionError(\"private address not allowed\")\n"
            "    return urllib.request.urlopen(url, timeout=5).read()\n"
            "```\n"
            "\n"
            "Additionally: egress-filter the backend network, log and alert "
            "on fetches to non-allow-listed hosts, and treat any URL "
            "parameter as untrusted input — not as a destination."
        ),
        "references": (
            "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery; "
            "https://cwe.mitre.org/data/definitions/918.html"
        ),
        "status": "found",
    }


def run_ssrf(site: dict) -> tuple[int, list[dict], str, int]:
    """Run the SSRF family (permission ``full`` only, stateless).

    Returns ``(requests, findings, note, candidates)``. One canary per
    probe, sequential, ≤ ``MAX_PROBES`` (8) probes total; every canary is
    closed and its port released (pinned). ZERO requests under ``safe``.
    """
    decision = gate.Gate.check(site, "exploit_verify")
    if isinstance(decision, gate.Deny):
        return 0, [], f"gate deny: {decision.reason}", 0

    candidates = paramscan.discover(site, PARAMS)
    if not candidates:
        return 0, [], "candidates=0", 0

    findings: list[dict] = []
    requests = 0
    for cand in candidates:
        if requests >= MAX_PROBES:
            break
        canary = _Canary()
        try:
            port = canary.start()
        except OSError:
            continue  # no free loopback port: clean skip, never a traceback
        canary_url = f"http://127.0.0.1:{port}{CANARY_PATH}"
        try:
            resp, meta = _probe(cand, canary_url)
            requests += 1
        except Exception:
            canary.close()
            continue
        # the wait ALWAYS closes the canary (1 hit or 2.5 s) and releases
        # the port before the next probe may start.
        hit = canary.wait()
        if hit is None:
            continue  # canary never hit -> correctly blocked / not fetched
        body = _decode(resp.get("body", b"")) if resp.get("kind") == "http" else ""
        reflected = CANARY_TOKEN in body
        findings.append(_finding(cand, meta, resp, hit, reflected,
                                 canary_url))

    if findings:
        note = f"{len(findings)} ssrf finding(s) in {requests} probes"
    else:
        note = f"no SSRF canary hits in {requests} probes"
    return requests, findings, note, len(candidates)


__all__ = [
    "run_ssrf", "_Canary", "CANARY_TOKEN", "CANARY_PATH", "CANARY_TIMEOUT",
    "PARAMS", "MAX_PROBES", "CWE_SSRF", "OWASP_SSRF",
]
