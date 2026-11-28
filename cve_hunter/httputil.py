"""HTTP transport for the CVE sources (contract S2): stdlib urllib only.

Pinned resilience (spec F15): per-request timeout 10 s + 2 retries with
exponential backoff. Transport failures surface as ``SourceError`` with a
one-line reason — they never propagate as tracebacks.
"""
from __future__ import annotations

import http.client
import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any

TIMEOUT_S = 10
RETRIES = 2  # retries after the first attempt (3 attempts total)
BACKOFF_BASE_S = 0.5  # 0.5 s, then 1.0 s

USER_AGENT = "cve-hunter/0.1"

#: HTTP statuses worth retrying (client errors are permanent for our sources).
_RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


class SourceError(Exception):
    """One-line, user-facing source failure (reason text, never a traceback)."""


def request_json(
    method: str,
    url: str,
    body: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    """Perform an HTTP request and decode the JSON body.

    Retries transient transport failures (timeouts, connection errors,
    408/425/429/5xx) up to ``RETRIES`` times with backoff. Raises
    ``SourceError`` with a short reason on final failure — never raises
    urllib/socket exceptions directly.
    """
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    last_error: SourceError | None = None
    for attempt in range(RETRIES + 1):
        if attempt:
            time.sleep(BACKOFF_BASE_S * (2 ** (attempt - 1)))
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:  # must be caught before URLError (parent)
            if e.code in _RETRYABLE_STATUS:
                last_error = SourceError(f"HTTP {e.code} from source")
                continue
            raise SourceError(f"HTTP {e.code} from source") from None
        except (
            urllib.error.URLError,
            socket.timeout,
            TimeoutError,
            ConnectionError,
            http.client.HTTPException,
            OSError,
        ) as e:
            reason = getattr(e, "reason", None) or str(e)
            last_error = SourceError(f"transport error: {reason}")
            continue
        try:
            return json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise SourceError("source returned invalid JSON") from None
    assert last_error is not None  # loop always ends via raise or this
    raise last_error
