# A20 GENERATOR BRIEF

**You are the independent generator for sprint A20** (presentation calibration:
sqli-admin CRITICAL headline + xss-login TAG REFLECTION line). The contract is the
authoritative spec — implement it EXACTLY. Where brief and contract differ, the
contract wins (report the conflict in your final summary).

## Read first (in order)
1. `/mnt/second_drive/cve-hunter/contracts/s20.md` — THE CONTRACT (A0–A12, byte-exact
   pinned lines, the AUTHORIZED-UNFREEZE inventory, scope fence, adjudications, commit
   message). The unfreeze inventory is your ONLY permission to touch prior tests.
2. `/mnt/second_drive/cve-hunter/tasks/plan-a20-presentation.md` — the lead's plan
   (context; the contract already resolved its open questions and caught two pins the
   plan missed — test_s19.py:257-258 and :438).
3. Code seams (contract pins exact shapes + lines):
   - `cve_hunter/bounty.py` — `_c1_cvss_line` (the D1 branch replaces the A19
     business_clause block per the contract's pinned code shape; keep the EXISTING
     `band` assignment — do not duplicate it) and the XSS ESCAPING/REPLAY render seam
     (+ `_parse_poc` regex path for the new `TAG REFLECTION:` evidence line).
   - `cve_hunter/injection.py` — the verbatim branch (append the pinned TAG REFLECTION
     line AFTER ESCAPING_VERBATIM_LINE, BEFORE XSS_EXEC_REPLAY_LINE — the A20
     three-line order); escaped branch: NO change.
4. Test references: `tests/test_s17.py` (:635-657, :785-790, :1151-1152 per the
   inventory), `tests/test_s19.py` (:257-258, :438, :447-448, :631-635, :664-666 per
   the inventory; :681-686 must stay green UNCHANGED), `tests/test_s13.py` (must stay).

## Deliverables (scope fence — NO other files)
1. `cve_hunter/bounty.py` — D1 (sqli-admin CRITICAL headline + rationale line per the
   contract's byte-exact shape; non-sqli-admin authed findings keep the A17 line
   byte-identical) + D2 render (TAG REFLECTION line in md + escaped in html, A20
   three-line order).
2. `cve_hunter/injection.py` — D2 evidence line on the unescaped-verbatim branch ONLY
   (zero new probes).
3. `tests/test_s17.py` + `tests/test_s19.py` — EXACTLY the inventory's old→new changes,
   nothing else.
4. `tests/test_s20.py` — NEW, implementing the contract's A1 (i)–(viii).
5. `reports/qa/a20_accept.log` — your acceptance record (exact outputs for every
   A-item you ran in-process; the A3 renders + byte checks are runnable by you).

## Process
- Implement D1 → D2 (evidence) → D2 (render) → test re-pins → `tests/test_s20.py`
  → full suite `python -m pytest -q` green (217 baseline, with the inventory's
  re-pins + your new tests) → run the A0–A12 items you can run in-process and record
  EXACT outputs in the accept log → commit per the contract's A0 rule (exact message
  pinned in the contract) absorbing the untracked A20 input docs + the accept log →
  `git status --short` clean.
- If a contract literal conflicts with the live code: STOP and report (do NOT
  improvise a different design; the contract wording wins for rendered output).
- Environment: targets 8091/8092/8093 up (scratch dir
  /home/alexheiz/.hermes-fresh/cache/scratch/vuln_target; `VULN_PORT=<p> python3
  vuln_target.py` to restart); 18199 free; leave all three up + 18199 free when done;
  kill any listener you start. NEVER touch the delivery repo
  (/mnt/second_drive/security_scan_tescase_web) — the lead delivers after evaluator
  PASS.

## Final report
Per-deliverable: what changed + exact A-item outputs + suite tail + commit hash + any
contract conflicts/ambiguities hit.
