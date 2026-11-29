# A21 GENERATOR BRIEF

**You are the independent generator for sprint A21** (bounty 9.0 calibration: D1 ssrf §3.3
no-dead-port, D2 xss §3.4 body capture+render, D3 professional attribution, D4 executive
summary, D5 STRUCTURAL merge of the 5 twin reports into 5 files, D6 add the 2 missing
findings). The contract is the authoritative spec — implement it EXACTLY. Where brief and
contract differ, the contract wins (report the conflict in your final summary).

## Read first (in order)
1. `/mnt/second_drive/cve-hunter/contracts/s21.md` — THE CONTRACT (D1–D6, A0–A12 verbatim
   acceptance, the 3-level authorized-unfreeze, the AUTHORIZED D2 TAIL MOVES (3) table,
   the D6 6-tuple merge gate, the D4 10-row summary table, scope fence, adjudications,
   commit rule). This is the spec.
2. `/mnt/second_drive/cve-hunter/tasks/plan-a21-bounty-9.md` — the lead's plan (context).
3. Code seams (contract pins exact shapes + lines):
   - `cve_hunter/bounty.py` — `run_bounty` (~:1800, the render entry; D5/D6 change the
     grouping to per-weakness + the 6-tuple merge gate), `_pick` (~:747), the ssrf §3.3
     render (~:1472 md / ~:1594 html — D1), the ssrf §3.6 SELF-CONTAINED REPLAY (~:1379 md
     / ~:1717 html — FROZEN A18 C3, keep byte-identical), the attribution lines
     (~:1321/1327-1328/1534 md + ~:1757/1763/1790 html — D3), the xss §3.4 render (D2), the
     `_parse_poc` evidence parser (~:60-110 — D2 body line), the D4 summary render (NEW).
   - `cve_hunter/injection.py` — the XSS verbatim branch (~:556-577, where D2 appends the
     body line; `r_esc["body"]` is available ~:556-560).
   - `cve_hunter/cli.py` — the report generation loop + the NEW `summary` subcommand (D4).
4. Test references: the AUTHORIZED D2 TAIL MOVES (3) table (test_s17:788-791,
   test_s19:262-263, test_s20:310-311 — the ONLY test lines you may re-point), plus
   tests/test_s13.py…test_s20.py (the frozen pins that must stay).

## Deliverables (scope fence — NO other files)
1. `cve_hunter/bounty.py` — D1 (ssrf §3.3 pointer), D3 (attribution), D4 (summary render),
   D5 (per-weakness merge, 6-tuple gate, per-instance #### Instance blocks), D6 (render
   sqli-login 9.8 merged + xss-admin 8.2 single).
2. `cve_hunter/injection.py` — D2 (capture the HTML-probe body line on the verbatim
   branch ONLY).
3. `cve_hunter/cli.py` — the D4 `summary` subcommand + the D5/D6 generation loop.
4. `tests/test_s21.py` — NEW (the contract's A1).
5. `tests/test_s17.py` + `tests/test_s19.py` + `tests/test_s20.py` — EXACTLY the 3
   AUTHORIZED D2 TAIL MOVES re-points (nothing else).
6. The 10 finding reports (8 existing re-rendered with D1/D3/D2 + the D5 merge of the 5
   twins + the 2 D6 findings) + ASSESSMENT_SUMMARY.md/.html (D4) + the 10 stale twin files
   DELETED (per the contract's D5).
7. `reports/qa/a21_accept.log` — your acceptance record (exact outputs for every A-item).

## Process
- Implement per the contract (D1 → D2 capture → D2 render → D3 → D4 → D5 merge → D6 →
  re-pin the 3 AUTHORIZED D2 TAIL MOVES → tests/test_s21.py) → full suite
  `python -m pytest -q` green (225 baseline, with the 3 authorized tail re-points + your
  new tests) → run the in-process-runnable A0–A12 items and record EXACT outputs in the
  accept log → commit per the contract's Commit rule → `git status --short` clean.
- If a contract literal conflicts with the live code: STOP and report (do not improvise).

## Final report
Per-deliverable: what changed + exact A-item outputs + suite tail + commit hash + any
contract conflicts/ambiguities hit.
