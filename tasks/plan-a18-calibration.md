# A18 plan — official-CVSS calibration + JSON XSS rendering proof + hygiene

Status: APPROVED (user "approve 1", 2026-11-29). Bar 9/10 (bounty task). Model qwen3.8:27b-256k.
Authority: contracts/s18.md (this plan is the summary; contract wins on conflict).

## Why (evidence)
Post-A17 bounty re-score: **7.5/10** (7.2 baseline → +0.3). 5/8 submittable; jsonxss 5.0
(would bounce — inert marker in JSON body, no rendering context); lfi 6.0 (CRITICAL label on a
HIGH vector, unexplained); xss-login 6.5 (executability claimed, not shown). Root cause found and
verified by the lead: **13/24 stored finding rows have cvss_score that does not equal the official
CVSS 3.1 score of their own printed cvss_vector** (computed with the official-certified
`bounty._cvss31_score`, certified by evaluator R2 over the full 1944-vector space).

## Deliverables
- **D1 — derivation rule (structural fix).** `cvss_score` is derived from `cvss_vector` via
  `bounty._cvss31_score` at every finding-construction site (injection.py, ssrf.py, lfi.py,
  jsonapi.py, idor.py, checks.py). Informational findings carry NO CVSS (severity=Info,
  score=None, vector=""). DB-wide invariant test in tests/test_s18.py.
- **D2 — JSON XSS rendering-context proof.** vuln_target extension: /api/comment stores body
  (in-memory); new GET /api/comment/view renders stored bodies UNescaped (vulnerable consumer);
  /api/safecomment stores HTML-escaped (control). jsonapi jsonxss verdict probes the rendering
  context after marker echo; report carries `RENDERING CONTEXT:` evidence; control zero-FP.
- **D3 — hygiene.** No `?` in any rendered evidence line (status root-caused); SSRF note
  distinguishes detection canary (2.5 s) vs replay canary (15 s); lfi "no body captured"
  contradiction root-caused; lfi/oredir single Target/Date block on re-render.
- **D4 — re-pin frozen tests.** test_s13 (xss 7.5→8.2), test_s16 (lfi 9.1→8.2 Critical→High,
  ssrf 7.5→8.2), test_s17 (jsonxss 7.5→8.2 + RENDERING CONTEXT needle), config-check pins →
  official values. Diff of frozen files = ONLY documented score lines.

## Value changes (stored → official; all verified with the certified _cvss31_score)
xss ×4 7.5→8.2 · ssrf 7.5→8.2 · lfi-primary 9.1→8.2 (Critical→**High**) · jsonxss 7.5→8.2 ·
idor non-critical 5.9→**4.3** (latent, vector adjusted) · referrer 2.3→5.3 · x-content-type 3.1→4.3 ·
cookie-no-httponly 5.4→6.5 · cookie-no-samesite 3.1→4.3 · cookie-no-secure 5.3→5.3 (latent, vector
adjusted) · missing-hsts 5.3→6.1 (latent) · cors-misconfig Medium branch 5.3→**4.3** (latent) ·
sensitive-file 8.2→7.5 (latent) · error-stack-leak 5.3→5.3 (latent, vector adjusted) ·
tls-cert-expiring 5.3→5.3 (latent, vector adjusted; ≥14d branch → Info/None/"") ·
no-tls non-localhost 4.3→5.3 (vector adjusted) · server-header 0.0→Info(None) · no-tls localhost
0.0→Info(None).
Unchanged (already official): jsonsqli 9.1, sqli 9.8, idor-critical 8.1, oredirect 6.1,
csp 4.3, clickjacking 4.3, lfi-secondary 7.5, sqli-admin render 8.8.

## Task order
T1 D1 derivation + invariant test → T2 D2 rendering context (target + jsonapi + report) →
T3 D3 hygiene → T4 D4 re-pin frozen tests → T5 acceptance A0–A12 ×2 + log → T6 commit.

## Files
cve_hunter/{injection,ssrf,lfi,jsonapi,idor,checks}.py (score derivation) ·
cve_hunter/bounty.py (display guards for None score, IF NEEDED) ·
tests/test_s18.py (NEW: invariant + rendering + hygiene pins) ·
tests/test_s1[3-7].py (documented score-pin lines only) ·
scratch target vuln_target.py (A18 extension, documented in contract) ·
contracts/s18.md · tasks/a18-generator-brief.md (generator phase).

## Frozen-safe rule
A17 C1–C4 render pins UNCHANGED (8.8 / ESCAPING CHECK / executable replay / rationale).
Stored-value changes ONLY per the derivation table above. Frozen test diffs ONLY on score lines.
