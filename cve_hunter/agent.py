"""Agent core (S5, spec F9): one structured LLM call that triages a hunt.

Pinned by contracts/s5.md:
- the single LLM call is a plain ``urllib`` POST to the local Ollama
  OpenAI-compatible API (``LLM_BASE_URL + '/chat/completions'``); no LLM SDKs;
- endpoint knobs come from the environment with these defaults (never
  hardcoded in tests): ``LLM_BASE_URL`` default
  ``http://10.69.0.217:11436/v1``, ``LLM_API_KEY`` default ``ollama-local``
  (sent as ``Authorization: Bearer *** ``LLM_MODEL`` default
  ``qwen3.8:27b-256k``, ``LLM_TIMEOUT_S`` default ``120``,
  ``LLM_MAX_TOKENS`` default ``4096`` (the 27b model is a reasoning model —
  it spends ~1k tokens on chain-of-thought before emitting the JSON
  decision, so the completion budget must clear that, else ``content`` is
  empty and ``parse_decision`` fails);
- **pinned testability seam**: ``agent_call(context, transport)`` builds the
  pinned request and invokes ``transport(url, body, headers) -> dict`` (the
  real transport is ``real_transport`` below, the ~20-line urllib client in
  this same module; tests pass a scripted fake). Every non-2xx, network
  error, timeout, or parse failure raises the single module error type
  ``LLMError``;
- ``parse_decision(content)`` is fail-closed: any violation of the pinned
  decision shape raises ``LLMError`` (first balanced ``{...}`` candidate
  only — no rescan);
- ``run_hunt(site, transport=real_transport)`` wires the CLI ``hunt``
  command: fail-closed gate, pinned context derivation, exactly ONE
  ``agent_runs`` INSERT per attempt (success AND error alike), pinned
  AGENT/HUNT output lines. Exit codes: 0 ok, 1 no fingerprints, 2 gate DENY,
  3 LLM failure (DB left in pre-hunt state except the pinned error row).
  No Python traceback reaches the user (spec F15).
"""
from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from typing import Any, Callable

from . import db, gate, match
from .sites import utc_now_iso

#: Pinned defaults (contracts/s5.md); environment wins when set.
DEFAULT_BASE_URL = "http://10.69.0.217:11436/v1"
DEFAULT_API_KEY = "ollama-local"
DEFAULT_MODEL = "qwen3.8:27b-256k"
DEFAULT_TIMEOUT_S = "120"

#: messages[0].system — verbatim per contracts/s5.md.
SYSTEM_PROMPT = (
    "You are a bug-bounty triage agent. Return ONLY a JSON object with exactly "
    "these keys: verdict, confidence, rationale, next_probe. verdict must be "
    "exactly one of: exploitable, probably_not, inconclusive. confidence must "
    "be a number between 0 and 1. rationale must be a non-empty string. "
    "next_probe must be exactly one of: none, version_probe, header_probe, "
    "path_probe. Never emit prose outside JSON."
)

VERDICTS = ("exploitable", "probably_not", "inconclusive")
PROBES = ("none", "version_probe", "header_probe", "path_probe")


class LLMError(Exception):
    """The ONLY error type the agent module raises (transport/timeout/parse)."""


# --------------------------------------------------------------------- env
def _env(name: str, default: str) -> str:
    """Env lookup with the pinned default; empty/missing falls back."""
    value = os.environ.get(name)
    if value is None or not str(value).strip():
        return default
    return str(value).strip()


def _timeout_seconds() -> float:
    try:
        return max(float(_env("LLM_TIMEOUT_S", DEFAULT_TIMEOUT_S)), 0.1)
    except ValueError:
        return float(DEFAULT_TIMEOUT_S)


# ------------------------------------------------------------------ context
def build_context(
    site_name: str,
    permission: str,
    fingerprints: list[tuple],
    findings: list[dict],
) -> dict:
    """Build the pinned hunt context (contracts/s5.md).

    ``fingerprints``: ``(tech, version, evidence)`` rows — sorted by ``tech``
    ascending, each entry exactly ``{"tech", "version", "marker"}`` (version
    is an empty string, never null).

    ``findings``: dicts carrying the S4 rank keys — sorted in the S4 pinned
    total rank order (``match.sort_key``) and projected to exactly the 7
    pinned keys each (``cvss_score`` float, 0 if null).

    No timestamp column may appear anywhere in the context (pinned).
    """
    fps_sorted = sorted(fingerprints, key=lambda row: str(row[0]))
    findings_sorted = sorted(findings, key=match.sort_key)
    return {
        "site": site_name,
        "permission": permission,
        "fingerprints": [
            {
                "tech": tech,
                "version": str(version if version is not None else ""),
                "marker": evidence if evidence is not None else "",
            }
            for tech, version, evidence in fps_sorted
        ],
        "findings": [
            {
                "cve_id": f["cve_id"],
                "severity": f["severity"],
                "cvss_score": float(f.get("cvss_score") or 0),
                "kev": int(f.get("kev") or 0),
                "confidence": f["confidence"],
                "status": f["status"],
                "reason": f["reason"],
            }
            for f in findings_sorted
        ],
        "gate": {
            "probes_allowed": (
                [] if permission == "safe"
                else ["version_probe", "header_probe", "path_probe"]
            )
        },
    }


# ----------------------------------------------------------------- request
def build_request(context: dict) -> tuple[str, dict, dict]:
    """Assemble the pinned request: ``(url, body, headers)``.

    url = ``LLM_BASE_URL + '/chat/completions'``; body carries the pinned
    model/temperature/max_tokens/response_format and exactly 2 messages
    (system verbatim; user = ``JSON:`` + ``json.dumps(context, sort_keys=True)``).
    """
    url = _env("LLM_BASE_URL", DEFAULT_BASE_URL) + "/chat/completions"
    body = {
        "model": _env("LLM_MODEL", DEFAULT_MODEL),
        "temperature": 0.2,
        "max_tokens": int(_env("LLM_MAX_TOKENS", "4096")),
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "JSON:" + json.dumps(context, sort_keys=True)},
        ],
    }
    headers = {
        "Authorization": "Bearer " + _env("LLM_API_KEY", DEFAULT_API_KEY),
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    return url, body, headers


def agent_call(context: dict, transport: Callable) -> dict:
    """Invoke ``transport(url, body, headers)`` with the pinned request.

    Returns the parsed JSON response. Any failure mode — non-2xx, network
    error, timeout, unparseable response, a non-callable/non-dict transport
    result — is normalized to :class:`LLMError` (pinned: one type only).
    """
    url, body, headers = build_request(context)
    try:
        return transport(url, body, headers)
    except LLMError:
        raise
    except Exception as e:  # single error type for ALL failure modes (pinned)
        raise LLMError(f"LLM transport failed: {type(e).__name__}: {e}") from e


# ------------------------------------------------------------------ parsing
def _first_balanced_object(text: str) -> str | None:
    """The first balanced ``{...}`` substring (string/escape aware), or None."""
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    in_str = False
    escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


def _parse_confidence(value: Any) -> float:
    """int/float or numeric string in [0,1]; booleans rejected (pinned)."""
    if isinstance(value, bool):
        raise LLMError(f"confidence must be a number in [0,1], not a boolean ({value!r})")
    if isinstance(value, (int, float)):
        conf = float(value)
    elif isinstance(value, str):
        try:
            conf = float(value.strip())
        except ValueError as e:
            raise LLMError(f"confidence is not numeric: {value!r}") from e
    else:
        raise LLMError(f"confidence has invalid type {type(value).__name__}: {value!r}")
    if not (0.0 <= conf <= 1.0):
        raise LLMError(f"confidence out of [0,1]: {conf}")
    return conf


def parse_decision(content: str) -> dict:
    """Parse the agent's decision block (pinned, fail-closed).

    ``content`` must be a non-empty string (``None``/empty -> ``LLMError``).
    If it parses directly as a JSON object, use it; otherwise take the FIRST
    balanced ``{...}`` substring — if that candidate fails ``json.loads`` or
    is not an object, ``LLMError`` (no rescan of later candidates); if there
    is no balanced candidate, ``LLMError``. The object must carry all four
    keys with pinned value domains; the result is normalized (confidence a
    float in [0,1]).
    """
    if content is None or not isinstance(content, str) or not content:
        raise LLMError("decision content is missing or empty")
    obj: Any = None
    try:
        obj = json.loads(content)
    except ValueError:
        obj = None
    if not isinstance(obj, dict):
        candidate = _first_balanced_object(content)
        if candidate is None:
            raise LLMError("no balanced JSON object candidate in decision content")
        try:
            obj = json.loads(candidate)
        except ValueError as e:
            raise LLMError(f"first balanced candidate is not valid JSON: {e}") from e
        if not isinstance(obj, dict):
            raise LLMError("first balanced candidate is not a JSON object")

    for key in ("verdict", "confidence", "rationale", "next_probe"):
        if key not in obj:
            raise LLMError(f"decision is missing key '{key}'")
    verdict = obj["verdict"]
    if verdict not in VERDICTS:
        raise LLMError(f"invalid verdict {verdict!r} (pinned: {', '.join(VERDICTS)})")
    rationale = obj["rationale"]
    if not isinstance(rationale, str) or not rationale:
        raise LLMError("rationale must be a non-empty string")
    next_probe = obj["next_probe"]
    if next_probe not in PROBES:
        raise LLMError(f"invalid next_probe {next_probe!r} (pinned: {', '.join(PROBES)})")
    return {
        "verdict": verdict,
        "confidence": _parse_confidence(obj["confidence"]),
        "rationale": rationale,
        "next_probe": next_probe,
    }


# ----------------------------------------------------------------- transport
def real_transport(url: str, body: dict, headers: dict) -> dict:
    """The real seam: ~20-line ``urllib`` POST of the pinned request.

    Returns the parsed JSON response on 2xx. Non-2xx, network errors,
    timeouts, and unparseable bodies all raise :class:`LLMError` — the single
    error type of this module (pinned).
    """
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    for key, value in headers.items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=_timeout_seconds()) as resp:
            status = int(getattr(resp, "status", 0) or (resp.getcode() or 0))
            raw = resp.read()
    except urllib.error.HTTPError as e:
        raise LLMError(f"LLM HTTP {e.code} {e.reason}".strip()) from e
    except Exception as e:  # URLError, TimeoutError, HTTPException -> one type
        raise LLMError(f"LLM transport failed: {type(e).__name__}: {e}") from e
    if not 200 <= status < 300:
        raise LLMError(f"LLM returned non-2xx status {status}")
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as e:  # UnicodeDecodeError, JSONDecodeError
        raise LLMError(f"LLM response is not valid JSON: {e}") from e


# --------------------------------------------------------------------- hunt
def _extract_content(resp: Any) -> str:
    """Pinned wrapper extraction: ``resp["choices"][0]["message"]["content"]``.

    Missing/empty ``choices``, missing ``message``, or non-string ``content``
    -> ``LLMError`` (fail-closed).
    """
    if not isinstance(resp, dict):
        raise LLMError("LLM response is not a JSON object")
    choices = resp.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LLMError("LLM response has no choices")
    first = choices[0]
    if not isinstance(first, dict):
        raise LLMError("LLM response choices[0] is not an object")
    message = first.get("message")
    if not isinstance(message, dict):
        raise LLMError("LLM response has no message")
    content = message.get("content")
    if not isinstance(content, str):
        raise LLMError("LLM message content is not a string")
    return content


def _load_findings(conn, site: str) -> list[dict]:
    """All findings rows for the site (any count, including zero)."""
    rows = conn.execute(
        "SELECT cve_id, matched_tech, matched_version, severity, cvss_score, "
        "kev, confidence, status, reason FROM findings WHERE site = ?",
        (site,),
    ).fetchall()
    findings = []
    for (
        cve_id, matched_tech, matched_version, severity,
        cvss_score, kev, confidence, status, reason,
    ) in rows:
        findings.append(
            {
                "cve_id": cve_id,
                "matched_tech": matched_tech,
                "matched_version": matched_version,
                "severity": severity,
                "cvss_score": cvss_score,
                "kev": int(kev or 0),
                "confidence": confidence,
                "status": status,
                "reason": reason,
            }
        )
    return findings


def run_hunt(site: dict, transport: Callable | None = None) -> int:
    """``cve-hunter hunt <url-or-name>`` core (S5, spec F9).

    Pinned exit codes: 0 hunt completed; 1 no fingerprints; 2 gate DENY
    (invalid permission — one audit row, zero side effects, transport never
    invoked); 3 LLM failure (error row in ``agent_runs``, DB otherwise
    untouched). One ``agent_runs`` INSERT per attempt, success AND error
    alike; ``prompt_hash = sha256(request_body_utf8)``. No tracebacks.
    """
    if transport is None:
        transport = real_transport
    name = str(site.get("name") or "")

    # Gate (fail-closed, pinned): permission must be in {safe, full}.
    permission = site.get("permission") if isinstance(site, dict) else getattr(
        site, "permission", None
    )
    if permission not in gate.VALID_PERMISSIONS:
        shown = "missing" if permission is None else f"invalid ({permission!r})"
        print(f"GATE DENY {name}", flush=True)
        db.log_action(
            "hunt", target=name, result="denied",
            detail=f"permission {shown}; no LLM call, no side effects",
        )
        return 2

    conn = db.connect()
    try:
        fps = conn.execute(
            "SELECT tech, version, evidence FROM fingerprints WHERE site = ? "
            "ORDER BY tech",
            (name,),
        ).fetchall()
        if not fps:
            print(f"NO FINGERPRINTS for {name}", flush=True)
            db.log_action("hunt", target=name, result="no_fingerprints",
                          detail="fingerprints=0")
            return 1

        findings = _load_findings(conn, name)
        context = build_context(name, permission, fps, findings)
        _url, body, _headers = build_request(context)
        model = body["model"]
        prompt_hash = hashlib.sha256(json.dumps(body).encode("utf-8")).hexdigest()
        started_at = utc_now_iso()

        try:
            resp = agent_call(context, transport)
            decision = parse_decision(_extract_content(resp))
        except LLMError as e:
            # One pinned error row; everything else stays in pre-hunt state.
            db.record_agent_run(
                conn, name, started_at, utc_now_iso(),
                "error", 0, str(e), "none", model, prompt_hash,
            )
            conn.commit()
            print(
                f"HUNT {name}: fingerprints={len(fps)} findings={len(findings)} "
                f"agent=ERROR {e}",
                flush=True,
            )
            db.log_action("hunt", target=name, result="error", detail=str(e))
            return 3

        db.record_agent_run(
            conn, name, started_at, utc_now_iso(),
            decision["verdict"], decision["confidence"], decision["rationale"],
            decision["next_probe"], model, prompt_hash,
        )
        conn.commit()
        print(
            f"AGENT {decision['verdict']} conf={decision['confidence']:.2f} "
            f"next={decision['next_probe']} — {decision['rationale']}",
            flush=True,
        )
        print(
            f"HUNT {name}: fingerprints={len(fps)} findings={len(findings)} "
            f"agent=ok model={model}",
            flush=True,
        )
        db.log_action(
            "hunt", target=name, result="OK",
            detail=f"verdict={decision['verdict']} next={decision['next_probe']}",
        )
        return 0
    finally:
        conn.close()
