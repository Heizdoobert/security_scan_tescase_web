# A22 Plan — Bounty 9.0 calibration: SSRF honest impact + SQLi/XSS dedup justification

**Goal:** Lift the A21 package (8.9/10) to 9.0+ by fixing the 2 big deductions from the
A21 bounty re-score (SSRF impact overshoot + SQLi/XSS class-overlap payout risk).
The 3rd deduction (beacon port seam) is a KNOWN LIMITATION (documented, NOT fixed —
fixing it unfreezes the A19 frozen beacon pin; the risk outweighs the minor benefit).
**Frozen-safe:** all changes are RENDER-LAYER and ADDITIVE (bounty.py only, no new
probes/detection, A17 C1 / A18 C3 / A19 beacon / A20 pins stay byte-identical).

## Scope (bounty.py render layer only — NO detection, NO new probes, NO budget change)
- **D1 — SSRF honest impact framing** (bounty.py ssrf render): replace the
  "IMDS credential theft + internal pivoting" overclaim (lines 26/28 of the A21 ssrf
  report) with an HONEST loopback-only framing — the evidence is a loopback canary hit
  (`127.0.0.1:18099`), so the impact is "SSRF to loopback addresses — can reach local
  services on the same host (e.g. localhost admin panels, 127.0.0.1 services)"; the
  IMDS/pivoting chains are noted as POTENTIAL (not demonstrated by the captured
  loopback-only canary). This is the BIGGEST deduction (the A21 "Honesty" 8.5 dock).
- **D2 — SQLi/XSS class-overlap dedup justification** (bounty.py sqli-login + jsonsqli +
  xss-login + jsonxss + xss-admin render): add a clear DEDUP section to each affected
  finding explaining why it's a DISTINCT endpoint (not a duplicate):
  - sqli-login (form POST `user_name`/`password`) vs jsonsqli (JSON API
    `api/comment` `user` field) — SAME login function, DIFFERENT endpoint + parameter +
    input channel (form vs JSON). A strict triager may consolidate, but the distinct
    endpoint + parameter + input channel is a defensible separate finding.
  - xss-login (form `password` field) vs jsonxss (JSON API `body` field) vs xss-admin
    (admin form `name` field) — DIFFERENT forms + endpoints + parameters + contexts
    (login vs comment vs admin). Each is a distinct reflected-XSS instance.
  This is the 2nd deduction (the A21 "Submission-readiness" 8.5 dock).

## What A22 does NOT do (scope fence)
- (c) Beacon port seam (18199 hardcoded) — NOT fixed (would unfreeze the A19 frozen
  beacon pin; the risk outweighs the minor reproducibility benefit). Documented as a
  known limitation in the D1/D2 report + the executive summary.
- No new probes, no new detection, no budget change (injection.MAX_PROBES=24,
  jsonapi.MAX_PROBES=34 UNTOUCHED).
- No changes to the A17 C1 score-derivation, the A18 C3 SSRF canary replay, the A19 XSS
  beacon (byte-identical inside the reports).
- No changes to the finding set (10 findings), the scores, the CVSS vectors.
- No push to the delivery repo (the lead delivers after evaluator PASS).

## Acceptance (verbatim-runnable, exact exit codes)
- A0: preconditions (targets up, 235 tests green at A21 baseline, env clean).
- A1: new tests in tests/test_s22.py (D1 SSRF honest framing + D2 dedup justification).
- A2: full suite green (235 + new tests), `git diff tests/` confined to test_s22.py (new)
  — NO A13–A21 test lines moved.
- A3: package re-rendered (10 finding files + summary), D1 honest framing + D2 dedup
  present, the A19 beacon + A18 canary + A20 pins byte-identical.
- A4: deterministic (render ×2, idempotent).
- A5: vs A21 baseline — the ONLY byte moves are D1 (ssrf impact lines) + D2 (dedup
  sections) — no other finding's bytes change.
- A6: hygiene (no `CVSS 0.0`, no `HTTP/1.1 ?`, loopback-only binds, zero credentials).
- A7: budgets UNTOUCHED (injection=24, jsonapi=34).
- A8: assess stdout byte-equal to A21 baseline (zero new probes).
- A9: fresh-store determinism.
- A10: credential hygiene.
- A11: the A13–A21 pins hold (A17 C1, A18 C3, A19 beacon, A20 sqli-admin CRITICAL + xss
  TAG REFLECTION + D2 body).
- A12: repo fence (the 22-file package + the A13–A21 code changes, no stray files).

## Risks
1. **D1 honest framing** — rewording the ssrf impact must not LOSE the finding's value
   (a loopback SSRF is still a valid finding, just with honest impact). The reword must
   keep the "SSRF" detection + the canary evidence + the 8.2 score (the impact framing
   is the only change).
2. **D2 dedup justification** — the dedup section must be HONEST (acknowledge the
   consolidation risk, justify the distinctness). It must not OVERCLAIM (sqli-login and
   jsonsqli ARE the same login function — the dedup must say so + explain why it's still
   a distinct finding).
3. **Frozen pins** — the D1/D2 changes must NOT touch the A17 C1 / A18 C3 / A19 beacon /
   A20 pins (byte-identical inside the reports).
