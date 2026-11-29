# A20 — Presentation calibration: sqli-admin CRITICAL headline + xss-login reflected-tag line

## Context

- Bounty re-score post-A19: **8.3/10** (8.0 → +0.3). 8/8 submittable, 0 bounce, 0 regression.
- Scorer's 8.5+ path (verbatim intent): "Fix sqli-admin's severity-label presentation —
  mirror idor-invoices' clean pattern: make the headline severity CRITICAL (matching the
  title), show 8.8 as the base, give a self-contained business rationale, and remove the
  'A14 batch rating' internal reference … a cheap, high-confidence lift (8.0→8.3). Honest
  caveat: 8.5+ needs this plus rewording xss-login 3.4 (inert-marker → an actual
  reflected-tag line, as jsonxss already shows)."
- 9.0 is OUT OF REACH by presentation alone (scorer: needs data-extraction PoC / internal
  SSRF — target-set ceiling). A20 target: **batch 8.5+**.

## The two model facts (verified by lead)

**IDOR §1 (the house pattern that scores 8.4):**
```
**CRITICAL — CVSS 8.1** (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)
Severity rationale: CRITICAL (business rating — bulk PII / object-table exposure) vs CVSS base 8.1 (HIGH)
```

**SQLI-ADMIN §1 (current — the recurring ding):**
```
**HIGH — CVSS 8.8** (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
Scanner rating: CRITICAL (A14 batch rating — business case: SQLi on the privileged
members table = full credential/PII exposure across all accounts; the technical base
with PR:L is HIGH 8.8)
```

## Scope (2 deliverables — render layer + ONE evidence line; zero new probes)

### D1 — sqli-admin CRITICAL headline + idor-pattern rationale (bounty.py)
Target §1 shape (contract finalizes exact wording; constraints):
```
**CRITICAL — CVSS 8.8** (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
Severity rationale: CRITICAL (business rating — SQLi on the privileged members table =
full credential/PII exposure across all accounts) vs CVSS base 8.8 (HIGH, PR:L)
```
- Headline CRITICAL = title [CRITICAL] (consistency — the ding is GONE).
- **8.8 stays the official `_cvss31_score` derivation of the PR:L vector** (A17 C1
  invariant preserved: score always derived, never pinned; only the LABEL moves).
- Vector line UNCHANGED. No "A14 batch rating", no "Scanner rating:" on this finding.
- Discriminator UNCHANGED: `check_id.startswith("sqli-admin.php-")` on the authed
  path (A19 adjudication 8). Every other authed finding keeps the A17 line
  (`Scanner rating: CRITICAL (A14 batch rating — the technical base with PR:L is HIGH
  8.8)`) byte-identical — test_s19:681-686 negative control stays green.
- The idor-invoices line is UNTOUCHED (A17 C4 pin).

### D2 — xss-login reflected-tag line (injection.py evidence + bounty.py render)
- On the unescaped-verbatim branch (where ESCAPING_VERBATIM_LINE already fires because
  the A17 C2 HTML probe `XSS_HTML_PROBE = cvehunter_xss_html_7c2d4e<b>x</b>` was
  reflected verbatim), append ONE additive static line — NO new probe (the C2 probe is
  already sent and its outcome already known):
  `TAG REFLECTION: cvehunter_xss_html_7c2d4e<b>x</b> — served UNESCAPED in the
  response (live element, captured verbatim)` (exact wording: contract).
- Rendered in the xss report immediately after the ESCAPING CHECK line and BEFORE the
  A19 EXECUTION REPLAY PAYLOAD line → the proof narrative now shows a LIVE TAG (like
  the jsonxss view snippet) instead of an inert alphanumeric marker — the exact gap
  the A19 scorer cited on §3.4.
- Escaped branch: NO TAG REFLECTION line (precision over recall; the escaped probe
  outcome is the negative control).
- Evidence order pinned: `…ESCAPING line → TAG REFLECTION line → EXECUTION REPLAY
  PAYLOAD line`.
- html twin: escaped (no raw executable tags — the A19 rule; `<b>` is inert but keep
  the `_e()` pattern for consistency).

## Affected-pins inventory (lead-verified; the contract must carry the exact old→new)

| File:line | Current pin | A20 disposition |
|---|---|---|
| test_s17.py:638 | `"HIGH — CVSS 8.8" in md` | → `"CRITICAL — CVSS 8.8" in md` (headline) |
| test_s17.py:640 | `"Scanner rating: CRITICAL" in md` | → new rationale-line needle |
| test_s17.py:641 | `"(A14 batch rating" in md` | → REMOVED (internal ref gone) |
| test_s17.py:642 | `"the technical base with PR:L is HIGH 8.8" in md` | → new wording needle |
| test_s17.py:653,655 | html twins of 638/640 | same |
| test_s17.py:1151-1152 | A18-era re-pins | same |
| test_s17.py:785-789 | 2-line tail (ESCAPING + EXECUTION REPLAY) | → 3-line tail (ESCAPING + TAG REFLECTION + EXECUTION REPLAY) |
| test_s17.py:663-689 | negative control (`"Scanner rating:" not in md` on cookieless) | UNCHANGED — new line is `Severity rationale:` |
| test_s19.py:632-634 | D4 byte-exact A19 rating line | → new line |
| test_s19.py:664-666 | A6 needles | → new needles |
| test_s19.py:681-686 | non-sqli-admin keeps A17 line + `business case` absent | UNCHANGED |
| test_s19.py:430,444 | D1 line "immediately after the ESCAPING CHECK line" | → "after the TAG REFLECTION line" (order pin) |
| test_s13/s15/s16/s18 | — | UNCHANGED |

## Acceptance (A0–A12 skeleton — contract finalizes verbatim)

- **A0** env + git hygiene (3 targets up, chrome resolvable, tree clean at handoff).
- **A1** re-pinned tests (the inventory above, exact old→new) + new `tests/test_s20.py`:
  sqli-admin CRITICAL headline + rationale line + NO `A14 batch rating` + NO
  `Scanner rating:` on that finding; vector + 8.8 derivation intact; xss 3-line tail
  order; TAG REFLECTION absent on escaped branch + on non-xss findings; non-sqli-admin
  authed finding keeps the A17 line byte-identical; determinism.
- **A2** full suite green (217 + new).
- **A3** rendered sqli-admin + xss reports carry the new shapes byte-exact; jsonxss/
  idor/lfi/ssrf/oredir/jsonsqli reports UNCHANGED (byte-equal to the A19 renders).
- **A4** determinism (render ×2 diff empty).
- **A5** additive-scope control (only the two reports' two spots change).
- **A6** exact new-wording needles.
- **A7** hygiene (single Target/Date, no `HTTP/1.1 ?`, no `CVSS 0.0`, html escaped).
- **A8** budget pins 24/34 untouched; zero new probes (assess stdout byte-equal to A19).
- **A9** fresh-store determinism.
- **A10** no credential/secret leaks.
- **A11** all A13–A19 pins intact EXCEPT the documented inventory (zero others).
- **A12** scope fence: `cve_hunter/bounty.py`, `cve_hunter/injection.py`,
  `tests/test_s17.py`, `tests/test_s19.py`, `tests/test_s20.py` (new),
  `contracts/s20.md`, `tasks/plan-a20-*.md`, `tasks/a20-generator-brief.md`,
  `reports/qa/a20_accept.log`. No other files.

## Risks / open questions for the contract

1. The new sqli-admin rationale line must read self-contained (a triager with zero
   context): prefer the idor cadence "CRITICAL (business rating — X) vs CVSS base 8.8
   (HIGH, PR:L)".
2. TAG REFLECTION wording: must carry the FULL XSS_HTML_PROBE literal verbatim in .md
   (that IS the proof — the live tag) and be escaped in .html.
3. The `Scanner rating:` label is still used by non-sqli-admin authed findings (A17
   line) — A20 must not touch that path; the A17 negative-control test (:663-689)
   stays green because the cookieless finding has neither line.
