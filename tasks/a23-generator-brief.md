# A23 GENERATOR BRIEF

**You are the independent generator for sprint A23** (Data-Extract SQLi: escalate
the scanner from detection to exploitation). The contract is the authoritative spec
— implement it EXACTLY. Where brief and contract differ, the contract wins (report
the conflict in your final summary).

## Read first (in order)
1. `/mnt/second_drive/cve-hunter/contracts/s23.md` — THE CONTRACT (D1 injection.py
   UNION_CANARY/UNION_EXTRACT/ESCALATION_MARKER + D2 vuln_target2.py + D3 bounty.py
   evidence-gated §2 bullet, A0–A12 verbatim acceptance, the 2 AUTHORIZED-UNFREEZE,
   the 6 adjudications, scope fence, frozen-safe clause, commit rule, honesty fence).
2. `/mnt/second_drive/cve-hunter/tasks/plan-a23-dataextract-sqli.md` — the lead's plan.
3. Code seams (contract pins exact shapes):
   - `cve_hunter/injection.py` — the EXISTING SQLi probe (detection-only). A23 ADDS
     the escalation (UNION SELECT → data extraction).
   - `cve_hunter/bounty.py` — the render layer (A23 D3 enhances the SQLi finding).
   - `/home/alexheiz/.hermes-fresh/cache/scratch/vuln_target2/vuln_target2.py` — the
     D2 target (port 8095, SQLi sink allows UNION SELECT + users table).
   - `tests/test_s13.py:274` — the AUTHORIZED-UNFREEZE #1 (n2==2 → n2==3).
   - `tests/test_s23.py` — NEW (the contract's A1).

## Deliverables (scope fence — NO other files)
1. `cve_hunter/injection.py` — D1 (the SQLi UNION SELECT escalation probe: UNION_CANARY,
   UNION_EXTRACT, ESCALATION_MARKER, the confirmation rule, the detection-only branch
   stays byte-identical, MAX_PROBES=24 untouched, exactly 2 docstring lines deleted).
2. `cve_hunter/bounty.py` — D3 (the evidence-gated §2 demonstrated-extraction bullet,
   the endpoint-accurate scope/dedup claims, the honest §6 disclosure; the gate is
   false for every A22 seed → all A13–A22 pins hold, bounty.py diff = 0 deletions pinned).
3. `tests/test_s23.py` — NEW (the contract's A1).
4. `tests/test_s13.py:274` — the AUTHORIZED-UNFREEZE #1 (n2==2 → n2==3).
5. The re-rendered package in `reports/2026-11-30/` (the A23 new finding + the A22
   findings byte-identical).
6. `reports/qa/a23_accept.log` — your acceptance record (exact outputs for every A-item).

## Process
- Implement per the contract (D1 → D3 → tests) → full suite `python -m pytest -q` green
  (247 baseline + your new tests) → run the in-process-runnable A0–A12 items and record
  EXACT outputs in the accept log → commit per the contract's Commit rule → `git status
  --short` clean.
- If a contract literal conflicts with the live code: STOP and report (do not improvise).

## Final report
Per-deliverable: what changed + exact A-item outputs + suite tail + commit hash + any
contract conflicts/ambiguities hit.
