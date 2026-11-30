# A22 GENERATOR BRIEF

**You are the independent generator for sprint A22** (bounty 9.0 calibration: D1 SSRF honest
impact framing + D2 SQLi/XSS class-overlap dedup justification + D3 beacon 18199 seam documented
as KNOWN LIMITATION). The contract is the authoritative spec — implement it EXACTLY. Where
brief and contract differ, the contract wins (report the conflict in your final summary).

## Read first (in order)
1. `/mnt/second_drive/cve-hunter/contracts/s22.md` — THE CONTRACT (D1 + D2 + D3, A0–A12
   verbatim acceptance, the 4 adjudicated deviations, scope fence, frozen-safe clause,
   commit rule, honesty fence). This is the spec.
2. `/mnt/second_drive/cve-hunter/tasks/plan-a22-bounty-9.md` — the lead's plan (context).
3. Code seams (contract pins exact shapes + lines):
   - `cve_hunter/bounty.py` — `_impact_bullets` (~:709–718, the D1 SSRF early-return for
     CWE-918), the 4 Dedup render seams (~:1635/:1883/:2055/:2307, the D2
     _DEDUP_JUSTIFICATION append), the 4 ssrf md/html call sites (:1470/:1883/:2055/:2307).
   - `tests/test_s22.py` — NEW (the contract's A1).
4. The A21 reports (the D1/D2/D3 targets):
   - `reports/2026-11-30/bounty_ssrf-fetch.php-url.md` (D1 honest impact, lines 26/28).
   - `reports/2026-11-30/bounty_sqli-login.php-password.md` + `bounty_jsonsqli-api-login-user.md`
     + `vulntarget_bounty_xss-login.php-password.md` + `bounty_jsonxss-api-comment-body.md`
     + `vulntarget-auth_bounty_xss-admin.php-name.md` (D2 dedup + D3 KNOWN LIMITATION).
   - `reports/2026-11-30/ASSESSMENT_SUMMARY.md` (D3.1 summary Limitations bullet).

## Deliverables (scope fence — NO other files)
1. `cve_hunter/bounty.py` — D1 (SSRF honest impact, `_impact_bullets` CWE-918 early-return
   with the 3 pinned bullets), D2 (`_DEDUP_JUSTIFICATION` constant + the 4 Dedup render
   seams append), D3 (the summary Limitations bullet + the Disclosure paragraph in the 3
   beacon-carrying reports).
2. `tests/test_s22.py` — NEW (the contract's A1: D1 honest framing + D2 dedup + D3
   KNOWN LIMITATION).
3. The re-rendered 22-file package in `reports/2026-11-30/` (the D1/D2/D3 changes
   applied, everything else byte-identical).
4. `reports/qa/a22_accept.log` — your acceptance record (exact outputs for every A-item).

## Process
- Implement per the contract (D1 → D2 → D3 → tests/test_s22.py) → full suite
  `python -m pytest -q` green (235 baseline + your new tests) → run the in-process-runnable
  A0–A12 items and record EXACT outputs in the accept log → commit per the contract's
  Commit rule → `git status --short` clean.
- If a contract literal conflicts with the live code: STOP and report (do not improvise).

## Final report
Per-deliverable: what changed + exact A-item outputs + suite tail + commit hash + any
contract conflicts/ambiguities hit.
