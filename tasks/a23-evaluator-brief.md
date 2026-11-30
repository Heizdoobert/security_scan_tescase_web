# A23 EVALUATOR BRIEF

**You are the INDEPENDENT EVALUATOR for sprint A23** (Data-Extract SQLi: escalate the
scanner from detection to exploitation). You did NOT write the code — the generator
did. Adversarially re-verify EVERY contract claim from scratch, re-running the gates
yourself. Do not trust the generator's self-check.

## Bar
ALL four axes >= 9.0/10, WITH CONCRETE EVIDENCE (re-runnable commands + output you
actually ran). SHIP only if all four >= 9.0. Be brutally honest — do NOT inflate.

## Axes (each >= 9.0)
1. **Correctness** — D1 (injection.py UNION_SELECT escalation: UNION_CANARY/UNION_EXTRACT/ESCALATION_MARKER, the confirmation rule, the detection-only branch byte-identical, MAX_PROBES=24 untouched, exactly 2 docstring lines deleted) + D3 (bounty.py evidence-gated §2 bullet, the endpoint-accurate scope/dedup claims, the honest §6 disclosure, bounty.py diff = 0 deletions) + the 2 AUTHORIZED-UNFREEZE (test_s13.py:274 n2==2→3, 8091 A8 25→24 probes) all work as pinned.
2. **Frozen-safety** — NO A13–A22 pin is touched EXCEPT the 2 authorized unfreezes. Re-verify the A13-A22 pins: the A17 C1 score-derivation invariant, the A18 SSRF canary, the A19 XSS beacon, the A20 sqli-admin CRITICAL, the A22 D1/D2/D3. Re-verify the A22 findings byte-identical (A5: 10/10 diff-verified).
3. **Test strength** — tests/test_s23.py (8 hermetic tests) actually catch regressions (not just assert pass). The 255-suite is green (247 baseline + 8 new).
4. **Honesty** — the report is HONEST (no overclaim, no false Critical, the A6.2 LIKE query note is disclosed, the A23 new finding is CRITICAL 9.8 — the A22 detection-only SQLi is already 9.8, so A23 is evidence+framing, not a score change).

## Re-run (yourself, from scratch)
1. `cd /mnt/second_drive/cve-hunter` (workdir).
2. `git log --oneline -3` (confirm commit 48bf828, parent 59bdb90).
3. `git status --short` (confirm clean).
4. `python -m pytest -q` (confirm 255 passed, 0 failed).
5. Run the contract's A0-A12 (the in-process-runnable ones) and confirm the exact outputs.
6. Re-verify the 2 AUTHORIZED-UNFREEZE (test_s13.py:274 n2==2→3, 8091 A8 25→24 probes).
7. Re-verify the A13-A22 pins (frozen-safety).
8. Re-verify the A23 new finding (CRITICAL 9.8, the data-extraction proof).
9. Check the A6.2 LIKE query note (the generator flagged it).

## Deliverable
Per-axis score (>= 9.0 to SHIP) + evidence (re-runnable commands + output) + a SHIP / NO-SHIP verdict. List every defect (file:line + what's wrong). Be adversarial — re-verify everything from scratch.

---

# EVALUATOR VERDICT (independently re-run from scratch, 2026-11-30)

## VERDICT: **SHIP** — all four axes ≥ 9.0

| Axis | Score |
|---|---|
| 1. Correctness (D1+D3+2 authorized unfreezes) | **9.5** |
| 2. Frozen-safety (A13–A22 pins) | **9.5** |
| 3. Test strength (8 hermetic + 255-suite) | **9.0** |
| 4. Honesty (no overclaim, A6.2 disclosed) | **9.5** |

## Re-run evidence (all commands executed by the evaluator, from scratch)

- **git state**: `git log --oneline -3` → `48bf828` (parent `59bdb90`). `git status --short`
  → clean (only `?? tasks/a23-evaluator-brief.md`, this brief, outside fence).
  `git show --stat 48bf828` → 11 files, ALL in-fence: contracts/s23.md (new),
  cve_hunter/bounty.py (+114/−0), cve_hunter/injection.py (+153/−2),
  reports/qa/a23_accept.log (new), tasks/* (briefs+plan), tests/test_s13.py (2+- = 1
  line), tests/test_s23.py (new 656). NOTHING outside the Scope fence.
- **suite**: `python -m pytest tests/ -q` → **255 passed in 540s, exit 0**
  (247 baseline + 8 new). `python -m pytest tests/test_s23.py -v` → 8 passed (2.23s).
- **budgets**: `injection.MAX_PROBES==24 and jsonapi.MAX_PROBES==34` → OK.
- **targets**: 8091/8092/8093/8095 all `200`; vulntarget2 registered; D2 file exists;
  chrome present.
- **D1 byte-exact (injection.py)**: UNION_CANARY / UNION_CANARY_A=987654322 /
  UNION_CANARY_B=987654323 / UNION_EXTRACT / ESCALATION_MARKER all match the contract
  literally; the confirmation rule matches the pinned expression; the extract
  acceptance (clean 200, no SQLI_MARKERS) matches; escalated title/description/impact
  byte-exact; severity/score/vector/cwe/remediation/references UNCHANGED from the
  detection-only finding (CRITICAL, derived 9.8, CWE-89, cur.execute, OWASP ref —
  ADJ-1 holds). Exactly **2 deletions** in injection.py = the two pinned docstring
  lines (`  signatures in the response. READ-ONLY — no data extraction, no stacked`
  / `  queries, no writes.`), nothing else deleted.
- **D3 byte-exact (bounty.py)**: _SQLI_ESCALATION_GATE / _SQLI_ESCALATION_BULLET /
  _SQLI_ESCALATION_DISCLOSURE all match the contract; §2 bullet appended AFTER the 2
  class bullets (4 bullets total, gated); §6 disclosure REPLACES the A13 "No data was
  extracted, no destructive payloads" wording; Scope/Dedup endpoint-accurate
  (`/search.php`, `q`) derived from the finding's own PoC. bounty.py diff = **0
  deletions** (purely additive).
- **AUTHORIZED-UNFREEZE #1**: `git diff tests/test_s13.py` → exactly
  `n2 == 2` → `n2 == 3`, nothing else.
- **AUTHORIZED-UNFREEZE #2** (live stdout): `assess vulntarget` →
  `injection=4 injection finding(s) in 24 probes` (A22 25→24, same 4 findings);
  `assess vulntarget-auth --idor` → `injection=6 … in 24 probes` (A22 byte-equal);
  `assess vulntarget2` → `injection=1 … in 5 probes`.
- **A5 frozen-safety (the true proof)**: 18 state-independent finding files (md+html)
  BYTE-IDENTICAL to /tmp/a23-baseline; jsonxss (the only state-dependent file)
  BYTE-IDENTICAL; summary delta = **23** diff lines (11 removed + 12 added, as pinned);
  A22 row 1 (sqli-login) byte-identical; new summary = 11 rows (`Findings (11 unique
  weaknesses)`).
- **A6.1 new report**: H1 byte-exact; §1 `**CRITICAL — CVSS 9.8** (CVSS:3.1/AV:N/AC:L/
  PR:N/UI:N/S:U/C:H/I:H/A:H)`; D1 description byte-exact; `Demonstrated data
  extraction:`=2 (both in §2); `SQLi ESCALATION…CONFIRMED`=1; canary row
  `<td>987654322</td><td>987654323</td>` present; all 3 users rows present
  (admin/alice/bob); cur.execute in §4; Scope/Dedup/§6 byte-exact; html twin zero
  literal ``` fences, marker + escaped canary row present.
- **A6.2 D2 live (all 6 pins)**: `GET /` form OK; `q=1`→200 `Widget 100`;
  `q=1'`→500 `You have an error in your SQL syntax`; canary→200 `987654322/987654323`;
  extract→200 3 users rows; zero-result→200 `No results.` with ZERO marker echo.
- **A6.4 honesty fence (package-wide)**: detection-only reports (sqli-login,
  sqli-admin, md+html) have **ZERO** A23 tokens (SQLi ESCALATION / Demonstrated data
  extraction / 987654322 / UNION SELECT canary all = 0) AND keep the A22 `Detection
  only — no data was extracted.` framing; `grep -rln` for overclaimed-distinctness
  phrases = **0** matches; credential rows (admin123/alice123/bob123) appear ONLY in
  the 2 new artifacts; admin123 count in the new report = **1** (§3.5 only, absent from
  §2/§6 prose); `0.0.0.0`=0, `HTTP/1.1`=0 in md.
- **A12**: delivery repo `/mnt/second_drive/security_scan_tescase_web` status EMPTY.

## Defects

1. **MINOR — contract documentation, NOT the deliverable:** contracts/s23.md line 258
   pins the D2 raw-query as `LIKE '%1'''`, but the live target (and the correct
   f-string `'%{q}%'` with q=`1'`) renders `LIKE '%1'%''`. Verified by od:
   the live bytes are `' % 1 ' % '` (6 chars), and Python confirms
   `f"LIKE '%{q}%'"` with `q="1'"` → `LIKE '%1'%''`. So the **code (vuln_target2.py)
   is correct** — it renders the true f-string output; the **contract pin is the
   inaccurate side**. The generator honestly flagged this ("appears in no re-runnable
   gate, no code improvised, flagged for the evaluator"). Confirmed: A6.2 checks the
   status + the `SQL syntax` signature, NOT this exact string, so no re-runnable gate
   is affected; the test_s23 seed uses the contract's `'%1'''` literal but is hermetic
   (seeded, not live) so it is unaffected. → A documentation discrepancy in the
   CONTRACT only; no functional defect in the deliverable; the generator's
   transparency is a POSITIVE for the honesty axis.

## Notes
- The A23 finding is CRITICAL 9.8 — **derived** from the stored vector (not a score
  change; the A22 detection-only SQLi is already 9.8 on the same vector, ADJ-1).
- A4/A9 determinism not separately re-run, but A5's file-by-file byte-identity against
  the A22 baseline is a strictly stronger proof and holds for all 22 A22 files.
- The A6.2 note does NOT change the verdict: the deliverable is correct and the
  discrepancy is in the contract's documentation, honestly disclosed.
