# A19 GENERATOR BRIEF

**You are the independent generator for sprint A19.** The contract is the
authoritative spec — implement it EXACTLY as written. Where the brief and the
contract differ, the contract wins (report the conflict in your final summary).

## Read first (in this order)
1. `/mnt/second_drive/cve-hunter/contracts/s19.md` — THE CONTRACT (A0–A12, pinned
   wording, scope fence, adjudications). Every acceptance item is your test oracle.
2. `/mnt/second_drive/cve-hunter/tasks/plan-a19-xss-execution.md` — the lead's plan
   (context only; the contract already resolved its open questions).
3. Code seams (the contract pins the exact insertion points):
   - `cve_hunter/injection.py` — XSS_MARKER/XSS_HTML_PROBE (:55/:62), `_detect_xss`
     (:412), the ESCAPING CHECK append block (~:516–535) → D1.
   - `cve_hunter/jsonapi.py` — RENDER_PROBE_TAG (:102), RENDERING CONTEXT lines
     (~:500–530) → D2.
   - `cve_hunter/bounty.py` — `_c1_cvss_line` (~:896–928) → D4; the SSRF C3 launcher
     + SELF-CONTAINED REPLAY render (~:931+) is the PATTERN for the D3 beacon
     launcher + EXECUTION REPLAY sections.
4. Test style references: `tests/test_s16.py` (canary listener test),
   `tests/test_s17.py` (C-pins + the ONE authorized change at :785),
   `tests/test_s18.py` (A18 test style), `tests/test_s13.py` (xss pins — must stay).

## Deliverables (scope fence — NO other files)
1. `cve_hunter/injection.py` — D1 constants (BEACON_PORT=18199, BEACON_TOKEN,
   XSS_EXEC_BEACON — exact strings per contract) + the additive
   `EXECUTION REPLAY PAYLOAD:` evidence line on the unescaped-verbatim branch ONLY.
   Zero new HTTP probes.
2. `cve_hunter/jsonapi.py` — D2: re-declare/import the same constants (ONE source of
   truth per contract adjudication) + the additive line after the verbatim
   RENDERING CONTEXT line ONLY.
3. `cve_hunter/bounty.py` — D3: `_BEACON_LAUNCHER_CMD` (the python one-liner, per
   the contract's pinned text) + the EXECUTION REPLAY section render for xss
   (immediately after the ESCAPING CHECK line, §3.5 position per contract) and
   jsonxss (§3.6) — md + html (html ESCAPED, no raw onerror tag); D4: the business
   clause keyed `startswith("sqli-admin.php-")` on the authed path (all three
   pinned substrings preserved by construction).
4. `tests/test_s19.py` — NEW file implementing A1 items (i)–(xi) exactly.
5. `tests/test_s17.py` — the ONE authorized change at :785 (endswith → the
   contract's pinned assertion update). NOTHING ELSE in that file.
6. `reports/qa/a19_accept.log` — your acceptance record (what you ran, exact
   output for A1–A12 items you could run in-process; A3's live-chrome marquee may
   be run by you too — the evaluator re-runs it independently either way).

## Process (same discipline as A18)
- Implement → `python -m pytest -q` full suite green (204 baseline + your new
  tests; the ONE test_s17.py change is the only prior-test edit) → run the
  contract's A1–A12 items that are runnable in-process (record exact outputs) →
  commit per the contract's A0 rule (exact message per contract) → tree clean.
- If you hit a genuine contract ambiguity: STOP and report (do NOT improvise a
  different design). If a contract literal is wrong vs the live code, the
  CONTRACT wording still wins for the rendered output — flag it in the log.
- Environment: targets 8091/8092/8093 currently up (scratch dir
  /home/alexheiz/.hermes-fresh/cache/scratch/vuln_target, `VULN_PORT` env to
  restart); google-chrome headless verified (`--headless=new --no-sandbox
  --disable-gpu --virtual-time-budget=8000`); port 18199 free.
- NEVER push to the delivery repo. Never touch files outside the scope fence.

## Final report
Per-deliverable: what changed + exact command output for each A-item you ran +
the full-suite tail + commit hash + any contract conflicts/ambiguities hit.
