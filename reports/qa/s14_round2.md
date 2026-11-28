# Evaluator evidence — Sprint A14 (auth/session layer), ROUND 2

Evaluator: independent (role 4 of three-agent harness). Inputs: contracts/s14.md + live system + round-1 failure context.
Date: 2026-11-28 (Asia/Bangkok, UTC+7). Run from /mnt/second_drive/cve-hunter, venv activated.
Pass type: RE-RUN case (sites/profiles present from round 1; contract's pinned RE-RUN exit codes applied).
Round-1 verdict was FAIL (7 items). Round 2: verify the 7 fixes AND re-grade the whole sprint fresh.

Targets at start (`ss -ltnp`): 8091 pid 1558398 (A13, untouched), 8092 pid 1649758, 8093 pid 1649760 — all up; no starts needed.
HEAD: 13794c3 (A14-R2) on top of 809c265 (A14 round 1).

## Acceptance A1–A10 (verbatim, real output)

### A1 — `python -m pytest tests/test_s14.py -q`
exit **0**. `17 passed in 7.57s` (0 failed). ✓ (round 1 had 15 tests; the 2 new claim-regression tests are in here.)

### A2 — `python -m pytest -q` (8-min allowance)
**ONE run: exit 0, `133 passed in 332.90s`** (0 failed). Includes all A13 suites (test_s13 live assumptions green). **No flake this time** — the round-1 A2 first-pass flake (bug 5) did not recur. ✓

### A3 — target shape
- `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8091/` → **200** ✓ (T-8091 untouched)
- `curl -s http://127.0.0.1:8092/` → **200**, body contains **`Member Login`** (1×) ✓
- `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8092/admin.php` (no cookie) → **403** (NOT 200) ✓
- `curl -si -X POST http://127.0.0.1:8092/auth_login.php -d 'user_name=admin&password=admin123&_token=vhcsrf_static_7d21'` → **200**, `Welcome, admin`, `Set-Cookie: vh_session=vhsess_opaque_...` ✓
- `curl -s -b 'vh_session=<captured>' http://127.0.0.1:8092/admin.php?name=x` → **200** ✓

### A4 — auth profile lifecycle (RE-RUN case)
| command | exit | output |
|---|---|---|
| `sites add http://127.0.0.1:8092/ --name vulntarget-auth --permission full` | **1** | `error: duplicate url: ... (as name 'vulntarget-auth')` |
| `auth remove vulntarget-auth` | **0** | `auth profile removed from vulntarget-auth` |
| `auth add ... --csrf-field _token --user admin --pass admin123` | **0** | `auth profile attached to vulntarget-auth (http://127.0.0.1:8092/)` |
| repeat same `auth add` | **1** | `error: duplicate auth profile for site 'vulntarget-auth'` |
| `auth show vulntarget-auth` | **0** | profile listing; **`user=a***`, `pass=***`; `admin123` absent (grep 0) |
| supporting: `auth remove vulntarget` (no profile) | **1** | `error: no profile on site 'vulntarget'` (first-run exit-1 path) |

Block ends with profile present ✓. Both username AND password masked (round-1 bug 7 fixed).

### A5 — `cve-hunter assess vulntarget-auth`
exit **0**. `ASSESS vulntarget-auth: findings=12 (found=12 n/a=0) requests=24 config=ok; injection=6 injection finding(s) in 12 probes auth=ok`
- Stored finding: **`sqli-admin.php-name | Critical | 9.8 | found`** ✓ (plus `xss-admin.php-name High 7.5` — authed-only).
- audit_log: `auth_login | vulntarget-auth | ok | login_url=/auth_login.php cookies=1` — **no credential in any column** (count of `admin123` in audit_log = 0) ✓.
- Design note: the authed batch is ALSO preserved under site key `vulntarget-auth:authed` (assess.py:29-35 `AUTHED_RUN_SUFFIX`) so A7 can still render it after the A6 contrast run replaces the site's current batch.

### A6 — `cve-hunter assess vulntarget-auth --no-auth`
exit **0**. `findings=10 (found=10 n/a=0) ... auth=plain`
- DB diff (before/after the run): the `--no-auth` run stored **10** findings under `vulntarget-auth` (6 config + 4 sqli/xss-login.php-*), **zero** `sqli-admin%`/`xss-admin%`. Gate is real, not assumed. ✓

### A7 — `cve-hunter bounty vulntarget-auth --check sqli-admin.php-name`
exit **0**. Wrote `reports/2026-11-28/vulntarget-auth_bounty_sqli-admin.php-name.{md,html}`.
- .md: `Cookie: vh_session=...` (exact-request block, L42) and `-b vh_session=vhsess_opaque_5a17` (replayable curl, L50) ✓; `vh_session` 2× in .md and .html ✓.
- `admin123` in .md = **0**, in .html = **0** ✓.
- **PoC replay (strongest functionality evidence):** ran the .md curl verbatim →
  `HTTP/1.0 500 Internal Server Error` + `You have an error in your SQL syntax … Query: SELECT * FROM members WHERE name = '1''` — **reproduces exactly** ✓.

### A8 — fail-closed (T-8093; RE-RUN case)
| command | exit | output |
|---|---|---|
| `sites add http://127.0.0.1:8093/ --name vulntarget-bad --permission full` | **1** | `error: duplicate url: ... (as name 'vulntarget-bad')` |
| `auth remove vulntarget-bad` | **0** | `auth profile removed from vulntarget-bad` |
| `auth add ... --user admin --pass wrongpass-a14` (a WRONG password) | **0** | `auth profile attached to vulntarget-bad (http://127.0.0.1:8093/)` |
| `assess vulntarget-bad` | **1 (exactly)** | `login failed: no session cookie set by the server` — **no traceback** (grep 0) |

- Findings stored for the run: `count(*) assess_runs WHERE site LIKE 'vulntarget-bad%'` → **0** before AND after (fail-closed, nothing stored) ✓.
- audit_log: `auth_login | vulntarget-bad | failed | login_url=/auth_login.php reason=no session cookie set by the server` — **no credential** ✓.
- Combined stdout/stderr of the assess run contains `wrongpass-a14`? **0** ✓.

### A9 — credential hygiene sweep
- exact contract sqlite3 check → **0** ✓
- `grep -R 'admin123' reports/2026-11-28/` → **zero hits** (grep rc 1) ✓
- `admin123` echoed by the tool across A4–A8 (`auth show` + `assess` + `bounty`) → **0** ✓
- `admin123` exists only in `sites.json` (local, gitignored) — the sanctioned store ✓.

### A10 — git state (run BEFORE writing any evaluator artifact)
- `git status --short` → **empty** ✓ (at check time)
- `git log --oneline -3` → `13794c3 A14-R2: …`, `809c265 A14: …`, `3a4ac57 A13-R: …` ✓
- A14 commit `809c265`: **A** contracts/s14.md; **M** assess.py, bounty.py, checks.py, cli.py, injection.py; **A** session.py; **M** sites.py; **A** tests/test_s14.py ✓
- A14-R2 commit `13794c3`: **M** bounty.py, cli.py, tests/demo_target.py, tests/test_s14.py; **A** reports/qa/s14.md (round-1 artifact) ✓
- gitignore pins: `.gitignore:9 sites.json`, `:10 data/`, `:13 reports/[0-9]*/` ✓; `reports/qa/` NOT ignored (tracked) ✓.

## Round-1 fix verification (F1–F7) — ALL FIXED

- **F1 — "no authentication required" impact bullet**: FIXED. `bounty.py:227-239` `_impact_bullets(finding, authed)` now branches the CWE-89 bullet on the derived `authed` flag — authed → "Requires a valid authenticated session (member account)"; public → "Requires no authentication…". Authed report L27 = session-aware; public report keeps "Requires no authentication". One code path.
- **F2 — "only the public login form" scope**: FIXED. `bounty.py:129-136` authed scope → "the member-area endpoint /admin.php — the assessment ran inside a provided member session…". Authed report L14; public report keeps the A13 public-form wording (bounty.py:150-152).
- **F3 — dedup named the login-form endpoint**: FIXED. `bounty.py:137-140` authed dedup → "functional endpoint (/admin.php)" (endpoint DERIVED from the captured PoC URL via `_finding_path`, bounty.py:104). Authed report L87.
- **F4 — "no accounts accessed beyond the public form"**: FIXED. `bounty.py:141-146` authed disclosure → "The member session was used exactly as provided by the site owner… no production data was accessed." Authed report L91.
- All four claims derive from ONE source `_is_authed(poc) == bool(poc.get("cookie"))` (bounty.py:101) — a single code path with two correct outcomes, NOT a second hardcoded block. Verified in BOTH .md and .html: the 4 round-1 phrases are absent (0 hits each) and the session-conditional claims + `/admin.php` (5×) + `vh_session` (2×) are present.
- **F5 — flaky `test_poc_safe_by_construction`**: FIXED. Root cause in `tests/demo_target.py:253-266` `_StampedServer` — `(index, ts)` stamps reserved IN THE ACCEPT THREAD (strict arrival order, immune to handler-thread scheduling) + index-ordered log flush (demo_target.py:140-161). The pinned `intervals >= 0.5s` assertion (test_s6.py:468-470) is UNCHANGED. 12/12 isolated runs green; A2 full suite green (133/133).
- **F6 — missing claim-regression test**: FIXED. `test_s14.py:379 test_authed_report_claims_are_session_conditional` (4 negatives + 3 positives + endpoint naming, in .md AND .html) and `test_s14.py:414 test_public_finding_report_keeps_public_form_claims` (public positives + auth negatives). Both in the 17/17 A1 and 133/133 A2 passes.
- **F7 — unmasked username in `auth show`**: FIXED. `cli.py:510` `user={user[:1]}***` (first char kept) + `cli.py:511 pass=***`. Live: `user=a***`, `pass=***`, `admin123`/`wrongpass-a14` absent (grep 0) for both sites.

## Public-report reverse-direction regression (F1–F4)
Regenerated the public report (site `vulntarget` on 8091): `assess vulntarget` exit 0 (findings=10, auth=plain), `bounty vulntarget --check sqli-login.php-password` exit 0.
- Public report KEEPS the A13 public-form claims: "only the public login form" (1×), "no accounts were accessed beyond the public form" (1×), "Requires no authentication" (1×) ✓.
- Public report has NO member/authed claims ("provided member session" 0, "member-area endpoint /admin.php" 0), names `login.php` (3×) NOT `admin.php` (0), no `vh_session` (0), no `admin123` (0) ✓.

## Scope verification
- **Replayable authed PoC** (Scope 6): replayed the .md curl verbatim → 500 SQL error reproduces exactly (A7 above).
- **Audit rows carry no credentials**: A9 + reads of `auth_login` rows (ok + failed) — clean.
- **Tests meaningful** (test_s14.py, 17 tests): hermetic `ThreadingHTTPServer` implementing the pinned A14 target shape (test_s14.py:86-192); asserts cookie persistence (L207), CSRF extraction+success (L230), no-token→no-invented-token+fixed-vocab reason (L237-248), wrong-password→exit1+zero-findings+failed-audit (L262-284), authed-vs-unauthed contrast (L288-316), A5→A6→A7 via preserved `:authed` batch (L319-353), bounty-curl cookie + credential-mask (L357-376), **authed-claims session-conditional (L379-412)**, **public-claims kept (L414-452)**, PoC roundtrip (L455), CSRF-in-probe (L479-515), audit-row hygiene (L517-537), CLI masking (L539-577), sites.json shape (L579+). No mocks of the subject.
- **In-scope sources**: session.py (exemplary, 277 lines), assess.py (fail-closed `_login_failed`, `--no-auth`, documented `AUTHED_RUN_SUFFIX` + asserting test), sites.py (auth_add/show/remove + validation), cli.py (auth subcommands, user+pass masking, `_masked_site`), injection.py (session-routed probes, Cookie in PoC evidence, class CVSS baseline), checks.py (session-routed fetches), bounty.py (`_claims`/`_impact_bullets` session-conditional, `_pick` `:authed` fallback).
- **T-8091 unchanged**: only the contract's own A3 GET + the `assess vulntarget` public run; A2 includes test_s13 (live) — green.

## Bugs / deviations (NOT fixed)

**Generator bugs: NONE found.** All 7 round-1 items are fixed and regression-guarded; no new defects surfaced.

Observations / deviations (none block the bar):
1. **Contract-level nuance (not a generator defect)**: the authed `sqli-admin.php-name` report's CVSS is `PR:N / 9.8` (injection.py:350-351, a class-level baseline) while its prose is session-aware ("Requires a valid authenticated session", bounty.py:235-237). A strictly session-scoped CVSS 3.1 would be `PR:L` (~8.1). Contract A5 explicitly pins "sqli-admin.php-name (Critical, 9.8)", so 9.8 is mandated — the generator followed the contract. A picky reviewer may note the PR:N-vs-"requires a session" tension in the artifact.
2. **A8 redacted-secret**: the contract's `--pass «redacted-secret»` materialized as `wrongpass-a14` — the only value under which A8's login-failure pin is satisfiable (admin/admin123 is the target's VALID credential). Same interpretation as round 1.
3. **Evaluator process note (mine, caught & corrected)**: the first PoC replay was typed as `name=1%` (dropped the `27`) → returned 200 "Member: 1%"; re-run with the .md's EXACT `name=1%27` reproduced the pinned 500. Recorded for transparency.
4. **`reports/qa/s14.md` (round-1 evaluator artifact)** contains `admin123` only as the verbatim A3 acceptance command quoted from the contract — outside A9's pinned scope (`reports/<today>/`), not a product leak.

## Scores (9/10 bar per axis; every claim reproducible from the outputs above)

- **depth: 9.5/10** — Genuinely usable authenticated scanning, not a stub: real login flow with CSRF extraction (server requires the token); ALL discovery/config/probe traffic session-carried (A6 contrast proves the gate: with-auth 12 findings incl. `sqli-admin`, without-auth 10, no admin); fail-closed verified (A8: exit 1, zero findings, clean audit); replayable authed PoC that actually replays (A7 → 500 SQL error); credential hygiene in 3 layers (A9); session-conditional professional reporting (F1–F4 derived, not hardcoded). Only nuance: the CVSS PR:N is a contract-pinned class baseline, not session-aware.
- **function: 9.5/10** — Every pinned command matched its pinned exit code/content on the run: A1 17/17; A2 133/133 in ONE run (no flake — improvement over round 1); A3 all 5 checks; A4 RE-RUN 1/0/0/1/0 (+no-profile 1); A5 Critical 9.8 + ok audit; A6 10 findings zero-admin; A7 files+cookie+no-cred; A8 exit exactly 1 + zero findings + failed audit; A9 0/0/0; A10 clean tree + commits + ignore pins. PoC replay reproduced.
- **design: 9.5/10** — A7 `.html` judged as a human reviewer: clean CSS, CRITICAL badge, meta card, dark `<pre>` blocks with correct escaping, session cookie visible in exact-request + curl, zero credentials, no artifacts, no self-contradictions; all four round-1 contradictory claims gone, session-conditional claims present and naming `/admin.php`. A human reviewer would find it clean and accurate. Only note: the PR:N CVSS vs session-aware prose nuance (contract-pinned).
- **code: 9.5/10** — session.py exemplary (bounded, never-raises, fixed-vocabulary credential-free reasons, stdlib-only, no dead code); bounty.py claims/impact derived off one `_is_authed` source (not a second hardcoded block); assess.py `AUTHED_RUN_SUFFIX` has a stated role AND an asserting test; cli.py masks user+pass; tests hermetic and meaningful (negative + positive, authed + public); demo_target.py flake fix is a sound root-cause (accept-thread stamping) that leaves the assertion intact.

## Verdict

**PASS** — all four axes ≥ 9 (depth 9.5, function 9.5, design 9.5, code 9.5). All 7 round-1 items verified fixed and regression-guarded; A1–A10 all pass on the run; PoC replay reproduces the 500; no generator bugs found. Sole non-blocking notes are a contract-pinned CVSS nuance and the A8 redacted-secret interpretation (both consistent with round 1).
