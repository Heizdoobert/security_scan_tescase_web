# A21 — Bounty 9.0 calibration (presentation + engagement packaging)

**Goal:** lift the delivered package from 8.5/10 → 9.0/10 by fixing the 5 levers the
independent A20 scorer cited as the 9.0 path. All changes are **presentation-layer /
additive** (render + one capture + one new deliverable) — **zero detection-logic
changes, zero new probes beyond the already-sent HTML-probe, zero CVSS-derivation
changes, no false Critical**. Precision over recall; every A-item verbatim-runnable.

## Scorer's 9.0 path (the acceptance target)
1. Fix ssrf §3.3: the printed curl hits a **dead canary port (18099)**; as-printed it
   doesn't prove the claim. Make it a pointer to the §3.6 SELF-CONTAINED REPLAY (or inline
   the launcher) so no printed step hits a dead port.
2. Show the TAG REFLECTION probe's **own verbatim response body** in xss-login §3.4
   (currently asserted, not shown — jsonxss §3.5 VIEW SNIPPET is the template).
3. **Merge the 5 twin reports** (8091+8092) into one finding per weakness ("Affected
   instances: :8091, :8092") — kills the padding smell.
4. Replace the scanner attribution ("CVE Hunter (automated detection-only scan) —
   verified by human review" + UA `cve-hunter/0.3 (recon)`) with a **professional
   assessment identity**; drop/ground the "verified by human review" claim.
5. Add **one engagement-level summary doc** (scope, findings table w/ severity+CVSS,
   methodology, disclosure policy) to round out the package.

## Data model (lead-verified — do not re-litigate)
- 3 site definitions in `data/hunter.db`: `vulntarget` (127.0.0.1:8091, unauthenticated),
  `vulntarget-auth` (127.0.0.1:8092, authenticated w/ alice+bob profiles), and the shadow
  `vulntarget-auth:authed` (preserved last-authenticated batch, `assess.AUTHED_RUN_SUFFIX`).
- **The 5 "twin" findings** (jsonsqli, jsonxss, lfi, ssrf, oredirect) are the SAME
  weakness found on BOTH `vulntarget` (8091) and `vulntarget-auth` (8092) — two access
  contexts of the app. The **3 auth-gated findings** (sqli-admin, xss-admin, idor-invoices)
  exist ONLY on `vulntarget-auth` (8092). `xss-login`/`sqli-login` exist on both sites.
- 13 rendered finding reports (26 md+html): 8 unique weaknesses; 5 of them appear on both
  sites (the "twins"). The scorer read the 5 twins as "near-identical padding."

## DELIVERABLES

### D6 (Lever 6, ADDITIVE — user-approved 2026-11-29) — add the 2 missing findings to the package
The store has 2 findings **not in the delivered package**: `sqli-login` (SQLi on the login
form, **9.8 Critical, PR:N — unauthenticated**, the HIGHEST-score finding in the store) and
`xss-admin` (XSS on the admin form, **8.2 High**). Add both as bounty reports so the package
carries the full finding set (8 → 10 unique weaknesses).
- **sqli-login (lead-verified store facts):** `sqli-login.php-password` AND
  `sqli-login.php-user-name`, both 9.8 Critical, vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
  (=9.8, derived — A17 C1 invariant, no re-derivation), on BOTH `vulntarget` (8091) and
  `vulntarget-auth` (8092) → a TWIN. Render the representative `sqli-login.php-password`
  (matching the already-delivered `xss-login.php-password` pattern) as ONE merged file (extend
  the D5 merge gate from the 5-tuple to include `sqli-login`), listing both instances' §3
  evidence and noting BOTH affected parameters (user_name + password).
- **xss-admin (lead-ADJUDICATED 2026-11-30):** `xss-admin.php-name`, **7.6 High** (PR:L) —
  the stored "technical base" is 8.2 PR:N, but xss-admin's representative PoC is the
  auth-gated `vulntarget-auth` instance which CARRIES a session cookie → the frozen A17 C1
  cookie rule fires (PR:N→PR:L) → **derived score 7.6** `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N`.
  CORRECT per the A17 C1 derived-score invariant — NOT a false 8.2 (the plan's 8.2 was the
  error — it assumed PR:N, but xss-admin is an auth-gated admin endpoint). Contrast xss-login
  (renders from the cookie-less `vulntarget` instance → 8.2). Render the derived 7.6 (PR:L) —
  ONE single file (no merge), like the sqli-admin/idor pattern.
- **D4 interaction:** the executive summary findings table grows from 8 → 10 rows (add
  sqli-login 9.8 + xss-admin 8.2, each with severity/CVSS/vector/affected instances).
- **Package:** 8 finding files → 10 finding files. The D5 merge gate becomes a 6-tuple
  (jsonsqli, jsonxss, lfi, ssrf, oredirect, sqli-login).
- **Honesty:** the 2 added findings must carry the same quality bar (real PoC/evidence,
  correct CVSS, no false Critical). The sqli-login 9.8 is the HIGHEST-score finding in the
  package — it must be airtight (a 9.8 that doesn't hold up is worse than not shipping it).

### D5 (Lever 3, STRUCTURAL) — merge the 5 twin reports into 5 single files
**HIGHEST-RISK lever (user-approved 2026-11-29).** The 5 shared weaknesses
(jsonsqli, jsonxss, lfi, ssrf, oredirect) are currently rendered as 10 files
(5 × 2 sites: `vulntarget_*` 8091 + `vulntarget-auth_*` 8092). Merge into 5 files
(one per weakness), each listing **Affected instances** (both 8091 + 8092) and both
instances' evidence.
- **Seam:** `bounty.py run_bounty(site, check_id)` (the render entry, ~:1800) +
  `_pick(site_name, check_id)` (~:747) + the CLI generation loop that calls
  `run_bounty` per (site, check_id). The filename scheme is
  `{slug}_bounty_{tag}.md` (slug=site name, tag=check_id) — the merge changes the
  grouping from per-site to per-weakness.
- **Change:** for a check_id present on MULTIPLE sites, render ONE file (a stable,
  site-neutral slug e.g. `bounty_{check_id}.md`) that lists all affected instances
  (host:port + path) and both instances' §3 evidence. The 3 auth-gated findings
  (sqli-admin, xss-admin, idor-invoices) and the 8091-only `xss-login` stay as single
  files (they're not twins). Result: 8 unique finding files (the "8 findings" the
  scorer scored).
- **AUTHORIZED-UNFREEZE (the core risk):** the 5 merged findings (jsonsqli, jsonxss,
  lfi, ssrf, oredirect) carry FROZEN A13–A20 pins on their bytes (e.g. the jsonxss §3.5
  VIEW SNIPPET, the ssrf §3.6 replay, the lfi `root:x:0:0`, the oredirect Location).
  Merging changes those bytes (now 2 instances). The contract MUST list the EXHAUSTIVE
  authorized-unfreeze inventory (file:line old→new for EVERY pin D5 moves) and prove
  the rest of A13–A20 stays byte-identical. The A18 C3 SSRF replay, the A19 XSS replay,
  and the A17 C1 score-derivation invariant stay intact inside the merged reports.
- **Honesty:** the merge must not drop or alter any instance's evidence — both 8091 and
  8092 instances keep their full §3 (PoC/evidence). No new probes, no new findings.

### D1 (Lever 1) — ssrf §3.3: no dead-port curl (render-only, bounty.py)
- **Seam:** the ssrf §3.3 "Replayable curl" block (bounty.py ~:1472 md / ~:1594 html)
  currently prints `curl ... http://127.0.0.1:8091/fetch.php?url=http://127.0.0.1:18099/vh-ssrf-canary`.
  Port 18099 is the DETECTION-time canary — ephemeral, long closed → as-printed it hits a
  dead port. The §3.6 SELF-CONTAINED REPLAY (bounty.py ~:1379 / ~:1717) is the real
  replay (spins up its own one-shot canary on a free port).
- **Change:** §3.3 must NOT print a curl to the dead detection canary. Replace the
  dead-port curl with an explicit pointer to §3.6 (e.g. "the detection canary is ephemeral
  and closed; the replayable proof is the SELF-CONTAINED REPLAY in §3.6, which spins up
  its own canary — run that block as-printed"). Keep the §3.2 "Exact request (captured at
  detection time)" and §3.5 evidence as-is (they show the historical capture, which is
  correct). §3.6 unchanged.
- **Constraint:** render-only; no new probes; the §3.6 launcher, port-file, token, and
  `CANARY HIT` expected line are byte-identical (A18 C3 frozen).

### D2 (Lever 2) — xss §3.4: show the HTML-probe verbatim body (capture + render)
- **Seam (capture):** injection.py ~:556-560 — `r_esc = _probe(c, XSS_HTML_PROBE, session)`;
  the branch fires when `XSS_HTML_PROBE in _decode(r_esc["body"])`. `r_esc["body"]` IS the
  probe's own response (available) but is NOT stored. Add ONE additive evidence line
  (e.g. `TAG REFLECTION BODY: <the response line containing the probe, verbatim, trimmed>`)
  on the unescaped-verbatim branch ONLY. The fragment must contain the live `<b>x</b>`
  (unescaped) exactly as served.
- **Seam (render):** bounty.py §3.4 — render that body line (the md shows it verbatim; the
  html twin ESCAPES it, no raw `<b>` tag in the .html). Insert after the TAG REFLECTION
  assertion line, before the EXECUTION REPLAY line (keep the A20 three-line order intact:
  ESCAPING → TAG REFLECTION → [TAG REFLECTION BODY] → EXECUTION REPLAY).
- **Constraint:** the ESCAPED branch (`ESCAPING_ESCAPED_LINE`) must NOT gain the body line
  (precision over recall); the six other findings are byte-identical; budgets 24/34 untouched;
  the body fragment is a VERBATIM capture of an already-served response (zero new probes).
- **Template:** jsonxss §3.5 `VIEW SNIPPET (first 1200 bytes)` shows the live tag inline —
  xss §3.4 should show the probe's own response the same way (proven, not asserted).

### D3 (Lever 4) — professional assessment identity (render-only, honest)
- **Seam:** bounty.py ~:1321/1327-1328/1534 (md) + ~:1757/1763/1790 (html) — the
  `Reporter:` / `Assessor:` / `_Report generated … by CVE Hunter — automated, detection-only`
  lines.
- **Change:** present the report as a professional **security assessment**: a report TITLE
  (e.g. "Web Application Security Assessment"), a `Prepared by:` identity, a `Date:`, a
  short `Engagement:` line. **Honest** — keep the "automated / detection-only" nature truthfully
  stated (do NOT claim a manual pentest or an unverified "human review"). If a human did
  review/replay, ground it as "independently re-verified (PoC replay)" — otherwise drop the
  ungrounded "verified by human review" claim.
- **DO NOT fake the captured evidence:** the `REQUEST_HEADER: User-Agent: cve-hunter/0.3 (recon)`
  line in §3.5 evidence is a REAL captured header — leave it as-is (a real report shows the
  tool's UA; faking it would be evidence falsification). Only the report's SELF-IDENTIFICATION
  (Reporter/Assessor/Generated-by) changes.

### D4 (Lever 5 + Lever 3) — engagement-level executive summary (new deliverable)
- **New file:** `reports/<date>/ASSESSMENT_SUMMARY.md` (+ `.html` twin) — ONE engagement-level
  document for the whole scope, containing:
  - **Scope:** the endpoints/contexts under assessment (8091 unauthenticated + 8092 authenticated).
  - **Findings table:** ONE row per UNIQUE weakness (8 rows: sqli-login, xss-login, jsonsqli,
    jsonxss, lfi, ssrf, oredirect, sqli-admin, idor-invoices — deduplicated), each with
    severity + CVSS score + vector + the **affected instances/contexts** (the 5 shared ones
    listed ONCE with "affected in both the unauthenticated (8091) and authenticated (8092)
    contexts"; the 3 auth-gated ones "authenticated context only"). **This is the twin
    consolidation (Lever 3) — the "one finding per weakness, affected instances :8091/:8092"
    the scorer asked for**, achieved at the summary level (the per-finding reports remain as
    the detailed evidence appendix — standard pentest-report structure).
  - **Methodology:** automated detection-only, bounded probes, no data extraction, detection
    + optional self-contained replay.
  - **Limitations:** honest (loopback canary is ephemeral, detection-only, scope = the named
    endpoints, no out-of-scope testing).
  - **Disclosure policy:** short, professional.
- **Constraint:** additive (a NEW file); it must not alter the 13 existing finding reports'
  bytes (those are the frozen A19/A20 deliverables). The summary's finding rows must be
  consistent with each finding's own §1 (severity/CVSS vector) — no new scores, no
  re-derivation. The 8.8 sqli-admin and 8.1 idor lines carry over verbatim from the
  per-finding reports.

## Acceptance skeleton (contract author pins byte-exact + verbatim-runnable A0–A12)
- A0 env + git hygiene (3 targets up, chrome, budgets 24/34, git clean outside fence)
- A1 new `tests/test_s21.py` (D1 ssrf §3.3 no-dead-port + §3.6 intact; D2 xss §3.4 body line
  present + escaped-branch absent + six-others unchanged; D3 attribution identity + no
  ungrounded "human review" + evidence UA untouched; D4 summary present + findings table 8
  rows + affected-instances + severity/CVSS consistent with per-finding §1)
- A2 full suite green (225 baseline + new)
- A3 marquee: the 4 changed/new shapes byte-exact; the 13 finding reports' other sections
  intact; the 5 twins still render (now cross-referenced in the summary)
- A4 render ×2 diff clean (determinism, strip the `_Report generated` line)
- A5 additive-scope: only ssrf §3.3, xss §3.4, the attribution lines, + the NEW summary
  change; all other report bytes identical to the A20 state
- A6 exact new-wording needles (dead-port curl GONE from ssrf §3.3; §3.6 pointer present;
  TAG REFLECTION BODY present in xss md + escaped in html; professional identity present;
  "verified by human review" GONE or grounded; summary findings table 8 rows)
- A7 hygiene (no HTTP/1.1? literal, no CVSS 0.0, Target/Date dedup, loopback ports)
- A8 budgets 24/34 + zero new probes (assess stdout byte-equal to A20 baseline)
- A9 fresh-store determinism (kill/restart 8091 by PID, re-assess, diff clean, leave up)
- A10 credential/secret hygiene
- A11 prior pins intact (A13–A20) + scoped diff (only inventory lines move)
- A12 scope fence (bounty.py, injection.py, test_s17/test_s19 re-pins IF any, test_s21 new,
  ASSESSMENT_SUMMARY.md/.html new, s21.md, plan, brief, a21_accept.log)

## Risks / adjudications
- **D2 capture:** the body fragment is a VERBATIM substring of an already-served response —
  NOT a new probe. The contract must pin the exact fragment shape + the escaped-branch
  absence (a false "proven" body on an escaped finding would be a precision violation).
- **D4 is additive:** it must not touch the 13 finding reports (frozen A19/A20). The summary
  is a NEW render path; the contract pins its full structure + the 8-row findings table.
- **Honesty:** D3/D4 must NOT overstate (no fake "manual pentest", no ungrounded "human
  review", no faked evidence UA). The user's standing rule: honest scoring, never oversold.
- **Twin consolidation (D5):** the user chose the STRUCTURAL merge (5 twin files → 5
  single files). This is the highest-risk lever — it changes the report grouping and the
  bytes of the 5 merged findings, so the contract must list the EXHAUSTIVE
  authorized-unfreeze of every A13–A20 pin D5 moves (the jsonxss VIEW SNIPPET, the ssrf §3.6
  replay, the lfi `root:x:0:0`, the oredirect Location, the A17 score lines) and prove the
  non-twin reports (sqli-login, xss-login, sqli-admin, idor-invoices) stay byte-identical.
  The A18 C3 SSRF replay, the A19 XSS replay, and the A17 C1 score-derivation invariant stay
  intact INSIDE the merged reports (both instances keep their full §3 evidence).
- **Frozen-safe:** all A13–A20 detection pins, the A17 C1 score-derivation invariant, the
  A18 C3 SSRF replay, the A19 XSS replay, and the A20 sqli-admin/xss lines stay byte-identical
  EXCEPT where D1/D2/D5 explicitly re-pin (the contract lists the exact authorized-unfreeze).
