# A18 GENERATOR BRIEF (authoritative instruction set)

You are the GENERATOR for sprint A18 (cve-hunter). The contract `contracts/s18.md` is
AUTHORITATIVE (it won 3 independent contract-review rounds: R1 15 findings → fixed, R2 7
findings → fixed, R3 = CLEAN HANDOFF). `tasks/plan-a18-calibration.md` is the summary — on
conflict, the contract wins. Implement EXACTLY what the contract pins; where the contract
lees no latitude, do not improvise.

## Environment
- Workdir: `/mnt/second_drive/cve-hunter` (git master, tree clean at HEAD before you start).
- Python: activate the venv first: `cd /mnt/second_drive/cve-hunter && . .venv/bin/activate`
  (Python ≥3.11). STDLIB ONLY — zero new dependencies (tests may use pytest, already present).
- Targets (must be UP; shared scratch target at
  `/home/alexheiz/.hermes-fresh/cache/scratch/vuln_target/vuln_target.py`):
  127.0.0.1:8091 (public A13/A17 target), 127.0.0.1:8092 (full app, authed),
  127.0.0.1:8093 (fail-closed). If 8091 is down: restart from that scratch dir with the
  CURRENT file. NEVER `pkill -f vuln_target.py` (it matches reviewers' greps).
- Quote-bearing payloads: file + `curl --data @file` (shell-quoting discipline).
- The scratch target is a LOCAL ARTIFACT — your A18 target-extension changes to it are NOT
  committed to the scanner repo (they are documented in the contract D2).

## Deliverables (contract sections)

### D1 — CVSS derivation rule
- Add ONE derivation helper (contract suggests `bounty.derived_score(vector) -> float | None`;
  place it where imports stay acyclic — R3 verified bounty.py is a safe home: no module imports
  bounty that would cycle) using the existing `bounty._cvss31_score` (official-certified; do NOT
  rewrite it).
- Apply it at EVERY finding-construction site in the D1 table (injection.py xss, ssrf.py, lfi.py
  PRIMARY branch, jsonapi.py jsonxss, idor.py non-critical, checks.py: all rows in the table
  including the four latent sites cors-misconfig/sensitive-file/error-stack-leak/
  tls-cert-expiring). Exact new (severity, score, vector) triples = the D1 table, no more, no
  less. The Info rows become `severity="Info", cvss_score=None, cvss_vector=""`.
- lfi.py docstring line ~22 ("CRITICAL 9.1 (PRIMARY) / HIGH 7.5 (SECONDARY)") → update to
  "HIGH 8.2 (PRIMARY) / HIGH 7.5 (SECONDARY)".
- New file `tests/test_s18.py`: the A1 invariant (scoped to the 3 re-assessed site keys;
  official = bounty._cvss31_score; NULL-score iff empty-vector) + the per-row pins the contract
  lists. Re-runnable/idempotent.

### D2 — JSON XSS rendering-context proof
- Scratch target extension per contract (POST /api/comment stores raw + echoes; GET
  /api/comment/view renders stored list RAW/unescaped in `<div class="comment">{stored}</div>`;
  POST /api/safecomment stores html.escape(v) with echo body unchanged `{"stored": null}`;
  home link anchor text EXACTLY `API Comment View`; POST /api/comment/view → 405 body
  `method not allowed`; existing A13–A17 endpoint behavior byte-identical).
- jsonapi.py: runner-level conditional probe in `run_jsonapi` (NOT in `_probe_pair`): after a
  positive JSON marker-echo verdict on the comment endpoint, POST the pinned probe tag
  `<i id="cvehunter-xss-render-4b9d1f">vh</i>` then GET `{endpoint}/view`; verbatim tag present
  → "echo + rendering context" verdict + the two pinned evidence lines; absent view → the
  pinned fallback wording; escaped render → ZERO findings (safe direction).
- View-endpoint exclusion: endpoints whose GET is text/html are excluded from probe pairs and
  from meta (live 8091 keeps 4 endpoints / 8 candidates / 2 fields).
- `jsonapi.py:62` MAX_PROBES 32 → 34 (the 2 probe requests); `injection.MAX_PROBES` (24)
  UNTOUCHED.

### D3 — hygiene
- H1: no bare `?` in a status slot (lfi.py:141, oredirect.py:87, idor.py:203 pattern; root-cause
  the None status and render the real captured status or `(no response captured)`).
- H2: SSRF note distinguishes detection canary (2.5 s / 1 hit) vs replay canary (15 s / 1 hit)
  with the contract's pinned sentence.
- H3: lfi report must not show `(no body captured)` when its evidence block shows a captured
  body (bounty.py:1124/1145/1225/1256 fallbacks — carry the captured body into the PoC step).
- H4: one Target block + one Date line in every rendered report (verify the A17 C4 dedup covers
  all categories; generalize if IDOR-only).

### D4 — re-pin frozen tests (ONLY the documented lines)
- test_s13.py (xss 7.5→8.2 needles), test_s16.py (lfi 9.1→8.2 + Critical→High; ssrf 7.5→8.2),
  test_s17.py (jsonxss 7.5→8.2 + RENDERING CONTEXT + verbatim tag), any S-series score
  assertions (test_s3.py / test_s12.py etc.) → official values per D1.
- test_s17.py explicitly: extend `_A17Handler` (comment store + /api/comment/view + safecomment
  escape store; preserve the XSS_MODE escaped-echo variant —
  test_escaped_echo_still_byte_exact_marker_detection stays green); the FOUR budget lines
  (test_s17.py:355 → `reqs == 34 and meta["candidates"] == 8`; :423 →
  `reqs == jsonapi.MAX_PROBES == 34`; :424 → `len(calls) == 33`; jsonapi.py:62 → 34).
  The hermetic home page keeps its 4 endpoint links (view route added to the handler but not
  linked) so `meta["endpoints"] == 4` holds.
- NO other line in those files may change (docstrings quoting old values are exempt where they
  would otherwise freeze stale text — prefer updating them).

## Acceptance (run ALL, capture the transcript, then commit it)
A0–A12 exactly as pinned in the contract, including: A1 invariant via test_s18.py; A2 lfi band
flip (two SEPARATE substrings); A3 ssrf + execute the SELF-CONTAINED REPLAY as printed vs live
8092 (200 + token `vh_ssrf_canary_5e8a1c`); A4 xss-login; A5 jsonxss rendering proof + control
zero-FP; A6 unchanged pins (jsonsqli 9.1, sqli-admin 8.8 + Scanner-rating line, idor 8.1 +
rationale, oredirect 6.1); A7 hygiene sweep (incl. `grep -c '^- \*\*Target:\*\*'` = 1 each);
A8 full `python -m pytest -q` green (202 + test_s18 tests; no other test file touched beyond
D4); A9 determinism ×2 WITH the deterministic 8091 reset between runs (stop by PID, restart from
the current scratch file; 8092/8093 stay up); A10 credential hygiene (0 matches for
alice123/bob123/admin123); A11 real acceptance log committed at `reports/qa/a18_accept.log`;
A12 Info rows (DB + proreport `n/a`, no `CVSS 0.0` token).

## Commit rule
ONE commit, message EXACTLY:
`A18: official-CVSS calibration (derivation rule + invariant), JSON XSS rendering-context proof, report hygiene (status/wording/body/Target-dedup); re-pinned A13–A16 score needles`
The commit MUST include, in addition to implementation + tests: `reports/qa/a18_accept.log` (real
acceptance transcript) AND the three A18 input docs `contracts/s18.md`,
`tasks/plan-a18-calibration.md`, `tasks/a18-generator-brief.md` (absorbing them per A0). No other
files.

## Standing discipline
- A17 C1–C4 rendered output stays BYTE-IDENTICAL (A6 verifies).
- The A17 C4 IDOR business-rating (Critical over 8.1) is a carve-out — do NOT re-band it.
- Where the contract says "pinned", reproduce the exact string. Where it doesn't, follow the
  codebase style. Never invent a second severity-band function.
