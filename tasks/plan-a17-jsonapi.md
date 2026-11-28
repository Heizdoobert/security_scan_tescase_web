# A17: JSON API Injection Surface (SQLi + XSS in JSON body fields)

> Roadmap: A17 = the last step to "~7.5/10 hunter-lite" — after S1–S12, A13 (bounty), A14 (auth/session), A15 (IDOR/BOLA), A16 (SSRF/LFI/Open-Redirect).

**Goal:** Give the scanner a JSON API attack surface — detect SQLi and XSS through JSON request-body fields on discovered JSON endpoints, with zero-FP gates and replayable stateless PoCs — AND close the four report-calibration defects the independent bounty scorer filed (7.2/10: SQLi PR:N overrating on authed findings, XSS "unescaped" not demonstrated, SSRF replay not self-contained, IDOR label/method hygiene).

**Architecture:** New probe module `cve_hunter/jsonapi.py` following the A16 family pattern (bounded candidate scan → bounded probes → marker-based verdict → evidence) + `assess.py` integration (new family, stateless, `full`-permission gated, deterministic order) + `bounty.py` extension (two new categories, named-check path, default pick stays injection-only) + scratch target extension (4 JSON endpoints, 2 vulnerable + 2 controls) + `tests/test_s17.py` (≥12 tests). Stdlib only, zero new deps.

**Tech stack:** Python ≥3.11 stdlib only (urllib, http.server for tests), pytest for tests. No LLM calls.

**Spec:** this plan (the contract `contracts/s17.md` will pin every value verbatim).

## Global Constraints
- Python ≥3.11, stdlib only, zero new runtime deps (pytest allowed in tests).
- `safe` sites: jsonapi family SKIPPED with one-line note (like A16 families); `full` sites: runs.
- ALWAYS STATELESS (no session cookie; PoC carries no Cookie header) — the JSON API area is public.
- Detection-only, bounded, non-destructive; no data extraction; no stacked queries.
- Credentials NEVER in stdout/stderr/reports/audit.
- Precision over recall: 2 negative controls = first-class zero-FP gates (any FP on them = FAIL).
- Cross-family zero-FP: form/query injection family must NOT fire on the new /api/* endpoints; jsonapi must NOT fire on form endpoints.
- FROZEN (byte-identical, verified by `git diff`): tests/test_s13.py,
  test_s14.py, test_s15.py, test_s16.py — plus ALL A13–A16 reports stay
  byte-identical EXCEPT the C1 calibration lines in the sqli-admin
  report (contract Scope 4 regression pin).
- 8091 (A13 public target) stays running the A13 build; never `pkill -f vuln_target.py`.
- check_id: ep = endpoint path segments joined with `-` (api/login →
  `api-login`), field = `injection._slug` — pinned ids
  `jsonsqli-api-login-user`, `jsonxss-api-comment-body` (byte-exact
  everywhere — A16 dual-spelling lesson).

## File map
| File | Action | Responsibility |
|---|---|---|
| `cve_hunter/jsonapi.py` | CREATE | JSON endpoint discovery (bounded), field candidate scan (pinned list in pinned order, cap 2/endpoint → `{user, body}`), 4-probe fixed sequence per pair (SQLi baseline, SQLi quote, XSS marker, XSS HTML), per-site budget 32 (own constant; injection MAX_PROBES=24 untouched), verdict, severity, evidence (JSON request + marker), bounds |
| `cve_hunter/assess.py` | MODIFY | run jsonapi family in order `config → injection → lfi → ssrf → oredirect → jsonapi → idor`; `full`-gate + skip note; audit row `json_run` |
| `cve_hunter/bounty.py` | MODIFY | categories `jsonsqli`/`jsonxss`; `_pick` named path resolves them from current + `:authed` batches; default pick REMAINS injection-only; per-class rendering (JSON request evidence, exact curl, remediation), endpoint-accurate claims |
| `cve_hunter/injection.py` | MODIFY (C2 only) | `_detect_xss` UNCHANGED (n==1 frozen by test_s13); run_injection-level CONDITIONAL second probe `cvehunter_xss_html_7c2d4e<b>x</b>` after marker-positive detection + ESCAPING CHECK line appended to stored evidence |
| `tests/test_s17.py` | CREATE | ≥12 tests (hermetic in-process server with the pinned JSON shape) + Phase 4 render-regression tests |
| scratch `vuln_target.py` | MODIFY (outside repo) | +4 JSON endpoints (2 vuln + 2 control), home links all; A13/A14/A15/A16 endpoints byte-compatible; restart 8092/8093 only |

## Task list (vertical slices, each independently verifiable)

### Phase 1: Probe module
- **Task 1: `jsonapi.py` core** — discovery (page links with `/api/` path segment or `.json` suffix, cap 8, independent of `injection._discover_forms` caps); field candidate scan (pinned list IN PINNED ORDER `user|body|id|username|password|name|email|query|search|comment|text|message|url|page|q`, exact case-insensitive, cap 2/endpoint → exactly `{user, body}`); per-pair probe sequence EXACTLY 4 (SQLi baseline `1`, SQLi quote `1'`, XSS marker, XSS HTML probe), pairs in endpoint order x field order, jsonapi own per-site budget 32 (injection MAX_PROBES=24 untouched); SQLi-in-JSON (detection markers IDENTICAL to `injection.py` SQLi: status-based + 'error'-in-body); XSS-in-JSON (marker `cvehunter_xss_probe_9f3a2c` POSTed as the JSON string value; detection = marker echoed verbatim in response body); verdict matrix; severity (jsonsqli CRITICAL 9.1, jsonxss HIGH 7.5); evidence = full JSON request (compact) + the single detection marker line; bounds: 128 KiB body cap.
  - Acceptance: unit-level hermetic tests for vuln+control per class; evidence contains marker but no full response dump; no session cookie attached.
  - Deps: none (paramscan.py + injection.py constants already exist).
- **Checkpoint 1:** `python -m pytest -q tests/test_s17.py` green for Task-1 tests; no other file touched.

### Phase 2: Integration
- **Task 2: `assess.py` integration** — family order pin; `full`-gate; `safe` skip note; audit row `json_run` (action, target=site, result='ok', detail carries candidate/finding counts, NO credential values; zero-candidate still logs 'candidates=0'); idor stays last when `--idor` eligible.
  - Acceptance: assess exit 0 on the A17 target; DB batch contains jsonsqli/jsonxss findings + ALL A13–A16 findings coexist; audit row present; safe site skips.
  - Deps: Task 1.
- **Task 3: `bounty.py` integration** — categories `jsonsqli`/`jsonxss`; named-check path for both (current + `:authed` batches); default top-finding path UNCHANGED (injection-only — a CRITICAL jsonsqli must not hijack); per-class rendering (impact CWE-89/CWE-79 + OWASP + severity + business impact; exact JSON request; marker evidence; ONE replayable stateless curl with `Content-Type: application/json` — body must be shlex-quoted so the rendered line is replayable verbatim even though the SQLi probe value contains a single quote; remediation: parameterized queries + strict JSON schema allow-list, fenced in .md / `<pre>` in .html, zero ` ``` ` in .html); endpoint-accurate claims (name the /api/ endpoint, never the login-form wording).
  - Acceptance: both `--check` reports exit 0 with pinned needles, zero credentials, html fence-free; default pick still `sqli-admin.php-name`; A13–A16 reports byte-identical.
  - Deps: Task 2.
- **Checkpoint 2:** full `python -m pytest -q` green (existing 176 + new); A13–A16 byte-identity verified on a live run.

### Phase 3: Target + acceptance
- **Task 4: scratch target extension** — on T-8092/8093 (A14+ shapes): `/api/login` POST JSON `{"user":"<v>","password":"x"}` → 500 + 'error' + 'SQL' when `<v>` contains `'`, else 200 `{"ok":true}`; GET → 405 'method not allowed' (NO 'error' substring); `/api/comment` POST JSON `{"body":"<v>"}` → 200 `{"stored":"<v>"}` (verbatim echo); GET → 405; controls: `/api/safelogin` POST JSON → 400 'invalid credentials format' (never 500, no 'error', no reflection); `/api/safecomment` POST JSON → 200 `{"stored":null}` (marker echoed ZERO times); unknown /api/* → 404 'not found' (no 'error'); home links ALL four JSON endpoints (+ existing links intact). A13/A14/A15/A16 endpoints byte-compatible. Restart 8092/8093 only; 8091 untouched.
  - Acceptance: A3-style live curls match every pin (vuln 500+error, control 400, XSS echo, control no-echo, 405 body pin, 404 pin).
  - Deps: none (target is scratch, independent).
- **Task 5: `test_s17.py` full suite (≥12)** — jsonsqli vuln → finding (Critical 9.1, JSON request + marker in evidence, no full-response dump); jsonsqli control → NO finding; jsonxss vuln → finding (High 7.5, marker echo); jsonxss control → NO finding; cross-family zero-FP BOTH directions (form-injection family on /api/* → zero; jsonapi on form endpoints → zero); severity table; bounty needles md+html (zero credentials, html fence-free, replayable curl); determinism (two assess runs → same check_id set); A13/A14/A15/A16 byte-identity regression.
  - Deps: Tasks 1–4.
- **Task 6: report calibration (Phase 4, render layer)** — C1: bounty.py renders PR:L + recomputed score + band label for findings whose PoC evidence carries a session cookie (`_is_authed(poc)` seam — NOT the site-key suffix; H1 title badge keeps stored severity; pinned: sqli-admin → `HIGH — CVSS 8.8 (…PR:L…)` — the standard CVSS 3.1 recomputation of that vector per `_cvss31_score`, NO hardcoded pin override — scanner-rating line, no `PR:N` on its CVSS line, stdout `severity=Critical` UNCHANGED); C2: `_detect_xss` unchanged; run_injection-level conditional probe `cvehunter_xss_html_7c2d4e<b>x</b>` after marker-positive detection; ESCAPING CHECK line appended to stored evidence; bounty.py renders it; C3: bounty.py adds the `SELF-CONTAINED REPLAY` SSRF section — MUST be executable as printed: background launcher (port written to a temp file immediately, flushed) + bounded wait + `PORT=$(cat ...)` + curl; synchronous `PORT=$(launcher)` PROHIBITED (R1 BUG-2); all A16 SSRF needles intact; C4: IDOR `Severity rationale:` line + class-specific dual-session Method line + additive session-cookie hygiene note (A14 cookie line byte-unchanged) + Target/Date deduped (Scope-section duplicate removed, Assessor stays in Scope, each appears once).
  - Acceptance: A10.1–A10.6 all hold; frozen suites test_s13/s14/s15/s16 still green (frozen-safe rule).
  - Deps: Tasks 1–5 (needs the live stored batches + reports).
- **Task 7: acceptance A0–A11 (verbatim, ×2 passes) + commit** — A0 sites RE-RUN case; A1 test_s17 green; A2 full suite + frozen files git-diff empty; A3 live shape checks (all pins incl. 405/404 bodies); A4 assess DB gates; A5 bounty jsonsqli; A6 bounty jsonxss; A7 determinism; A8 regression coexistence (default pick = injection, --idor fail-closed intact); A9 credential hygiene; **A10 Phase 4 calibration checks (C1–C4 + frozen regression)**; A11 commit (contracts/s17.md, tasks/plan-a17-jsonapi.md, all in-scope files) + `git status --short` EMPTY.
  - Deps: Tasks 1–6.

## Risks & mitigations
| Risk | Impact | Mitigation |
|---|---|---|
| SQLi quote probe inside JSON body breaks the rendered curl (single-quote collision) | PoC not replayable → bounty downgrade | body passed as ONE argv element through shlex.quote; A5/A6 acceptance replays the rendered curl verbatim |
| Cross-family FP: form/query discovery picks up /api/* links (GET probe → 405) | zero-FP gate dirty → FAIL | 405 body pinned WITHOUT 'error'; cross-family gate test both directions |
| XSS control echoes the marker escaped (partial match risk) | FP | control pinned to echo the marker ZERO times (exact byte check in A3) |
| Target extension breaks A13–A16 endpoints | regression | A8 + byte-identity tests + A3 live checks on old endpoints |
| Default pick hijack by CRITICAL jsonsqli | A13–A16 reports change | default path stays injection-only (quote the filter in code); regression test pins `sqli-admin.php-name` |
| Harness credential-redaction quirk in transit | acceptance flake | JSON probes carry no literal credentials; file-based delivery if needed |
| Phase 4 render changes break A13–A16 frozen needles/byte-pins | frozen regression FAIL | frozen-safe rule (render layer, additive only); A10.6 frozen-suite gate; pinned needles re-asserted in A10 |
| C1 mis-classifies a public finding as authed (or vice versa) | wrong CVSS line | rule keyed ONLY on the PoC's session cookie (`_is_authed(poc)` seam; site-key suffix proven unreachable by R1 — dual-write); A10.1 pins sqli-admin, A13 XSS renders unchanged (PR:N) |

## Open questions (decided by the contract, pinned before approval)
- check_id shapes: `jsonsqli-api-login-user`, `jsonxss-api-comment-body` (controls: `jsonsqli-api-safelogin*`, `jsonxss-api-safecomment*` must yield zero findings).
- JSON endpoint discovery = path-hint based only (`/api/` segment or `.json` suffix) — deterministic, no extra probing.
- Severity: jsonsqli CRITICAL 9.1 (CWE-89, OWASP A03), jsonxss HIGH 7.5 (CWE-79, OWASP A03).
