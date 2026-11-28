# A17 GENERATOR BRIEF (authoritative — the contract pins every value)

Contract: `contracts/s17.md` (user-approved, round-2 VERIFIED — single source of truth).
Plan: `tasks/plan-a17-jsonapi.md` (7 tasks, 4 checkpoints — follow its ordering).

## Deliverables

### 1. `cve_hunter/jsonapi.py` (NEW)
- **endpoint discovery**: bounded scan of the discovered page set for links whose
  path has an `/api/` segment or ends in `.json`; cap 8 endpoints; path-hint
  based only (no extra probing).
- **field candidates**: per endpoint, EXACT case-insensitive match against the
  pinned list IN PINNED ORDER `user|body|id|username|password|name|email|query|search|comment|text|message|url|page|q`,
  capped at 2 fields per endpoint → exactly `{user, body}` (4 endpoints → 8 pairs).
- **probe order/budget**: per pair EXACTLY 4 probes in this order — SQLi
  baseline `1`, SQLi quote `1'`, XSS inert marker `cvehunter_xss_probe_9f3a2c`,
  XSS HTML probe `cvehunter_xss_html_7c2d4e<b>x</b>`; pairs probed in endpoint
  discovery order x field order; jsonapi's OWN per-site budget constant = 32
  (8 x 4). injection.py's MAX_PROBES=24 (injection.py:37) stays UNTOUCHED.
- **SQLi-in-JSON detection**: markers IDENTICAL to injection.py's SQLi logic
  (status-based + `error`-in-body; 500 + `SQL` + `error` on the vuln endpoint;
  the pinned 405/404/400 bodies never contain `error`).
- **XSS-in-JSON detection**: marker appears VERBATIM in the response body
  (byte-exact; the control `{"stored":null}` matches zero times).
- **finding**: check_id = `jsonsqli-<ep>-<field>` / `jsonxss-<ep>-<field>`
  where ep = endpoint path segments joined with `-` (api/login → `api-login`)
  and field = `injection._slug` — PINNED ids `jsonsqli-api-login-user`
  (CRITICAL, 9.1, CWE-89, A03) / `jsonxss-api-comment-body` (HIGH, 7.5, CWE-79,
  A03). Byte-exact spelling everywhere (A16 dual-spelling lesson).
- **evidence**: full compact JSON request (single line, exact body sent) + the
  single detection marker line — never the full response dump.
- **bounds**: request body ≤2 KiB; response cap 128 KiB; ALWAYS stateless
  (no Cookie sent, no Cookie in PoC); non-destructive; never follow redirects.

### 2. `cve_hunter/assess.py`
- family order PINNED: `config → injection → lfi → ssrf → oredirect → jsonapi → idor`
  (idor last, only when --idor eligible).
- jsonapi runs under permission `full`; `safe` → SKIPPED one-line note.
- audit row `json_run` (action, target=site, result='ok', detail =
  endpoint/field/finding counts; zero-candidate site logs 'candidates=0';
  NO credential values).
- All A13/A14/A15/A16 families and order positions unchanged.

### 3. `cve_hunter/bounty.py`
- categories `jsonsqli`/`jsonxss`; `_pick` named-check path resolves both from
  the current batch AND the preserved `<site>:authed` batch.
- DEFAULT top-finding path REMAINS injection-only (a CRITICAL jsonsqli must NOT
  hijack — the frozen stdout `check=sqli-admin.php-name severity=Critical`
  must keep working).
- per-class rendering: impact (CWE+OWASP+severity+business impact); the EXACT
  compact JSON request verbatim; the class evidence line; ONE replayable
  STATELESS curl `curl -X POST -H 'Content-Type: application/json' -d
  <shlex-quoted-json> <url>` — the body MUST go through shlex.quote so the
  single-quote SQLi value replays verbatim; remediation code example fenced in
  .md / `<pre>` in .html (ZERO literal triple-backticks in .html);
  scope/dedup/disclosure claims ENDPOINT-ACCURATE (name the finding's actual
  /api/ endpoint from its PoC URL — never the A13 login-form wording).

### 4. Phase 4 calibration (RENDER LAYER ONLY — frozen-safe rule)
Stored rows, frozen tests, frozen CLI stdout, A13–A16 needles stay
byte-/behavior-identical. Additive lines only.

- **C1** (bounty.py): discriminator = the finding's PoC evidence carries a
  captured session Cookie (the existing `_is_authed(poc)` seam,
  bounty.py:126-131). NOT the site-key suffix (rows are dual-written under
  `vulntarget-auth` AND `vulntarget-auth:authed`; _pick returns the no-suffix
  row first — a site-key rule never fires). For such findings render the
  section-1 CVSS line with PR:L and the CVSS 3.1 recomputed score:
  `sqli-admin.php-name` → `HIGH — CVSS 8.1 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)`
  plus the additive line `Scanner rating: CRITICAL (A14 batch rating — the
  technical base with PR:L is HIGH 8.1)`; NO `PR:N` on its CVSS line; the H1
  title badge KEEPS the stored severity (`[CRITICAL]`); CLI stdout
  `severity=Critical` UNCHANGED. Cookieless findings (A13 XSS, A16 families)
  render EXACTLY as today.
- **C2** (injection.py + bounty.py): `injection._detect_xss` UNCHANGED
  (test_s13.py:211-212 calls it directly and asserts `n == 1`). At the
  run_injection level, CONDITIONALLY (only when the inert marker probe
  already detected XSS) send `cvehunter_xss_html_7c2d4e<b>x</b>` immediately
  after, and APPEND one additive line to the finding's STORED evidence:
  body contains the HTML value byte-verbatim →
  `ESCAPING CHECK: unescaped-verbatim (execution-capable) — demonstrated`;
  else (escaped form or neither) →
  `ESCAPING CHECK: escaped (reflected but not executable as-is) —
  demonstrate with a browser PoC before submitting` (and the claim line
  downgraded to `not executable as-is`). bounty.py renders it from the stored
  evidence. 8091 echoes verbatim → the unescaped-verbatim branch is the
  pinned outcome for A10. All A13-pinned XSS needles (CVSS 7.5, UI:R, CWE-79,
  cvehunter_xss_probe_9f3a2c) stay present.
- **C3** (bounty.py): SSRF report gains a `SELF-CONTAINED REPLAY` section:
  (a) canary launcher as a python one-liner — bind 127.0.0.1, serve the
  pinned token `vh_ssrf_canary_5e8a1c` on `/vh-ssrf-canary`, PRINT the chosen
  free port, close after 1 hit or 2.5 s; (b) two-step replay —
  `PORT=$(<launcher>)` then curl the target endpoint with
  `url=http://127.0.0.1:$PORT/vh-ssrf-canary`; (c) the expected hit line
  (method, path, token). ALL A16-pinned SSRF needles stay present UNCHANGED
  (CANARY HIT, GET /vh-ssrf-canary, reflected=yes,
  `REQUEST: GET ...fetch.php?url=http://127.0.0.1:`, CWE-918, A10).
- **C4** (bounty.py): IDOR report gains
  `Severity rationale: CRITICAL (business rating — bulk PII / object-table
  exposure) vs CVSS base 8.1 (HIGH)`; the IDOR Method line becomes
  `dual-session object-level probe (two member sessions, same object
  identifier, response-hash equality after volatile stripping)` (the text
  `single-quote probe and inert marker only` must NOT describe IDOR); the
  A14-pinned session Cookie line in the replay curl stays EXACT with one
  additive note `Session cookie shown for replay; replace with your own
  member-session cookie of equivalent privilege.`; DEDUPE: the rendered
  report currently shows Target+Date in BOTH the header and the Scope section
  while Assessor exists only in Scope — remove ONLY the duplicated Target/Date
  lines from the Scope section; each of Target/Date/Assessor then appears
  exactly ONCE in the whole .md (mirrored once in .html); no other Scope line
  changes.

### 5. `tests/test_s17.py` (>=12 tests, hermetic)
Follow the test_s16.py pattern (in-process http.server implementing the
pinned A17 target shape byte-for-byte; monkeypatched clock for the timestamp
footer). Cover: jsonsqli vuln → finding (Critical 9.1, CWE-89, A03, JSON
request + marker line in evidence, no full-response dump, no Cookie);
jsonsqli control → NO finding; jsonxss vuln → finding (High 7.5, CWE-79,
marker-echo line); jsonxss control → NO finding (zero marker occurrences);
CROSS-FAMILY zero-FP BOTH directions (form/query injection family on /api/*
→ zero findings whose check_id starts with sqli-/xss- and contains
api-login/api-comment/api-safelogin/api-safecomment; jsonapi on A13/A14 form
shapes → zero jsonsqli-/jsonxss- findings); severity table; bounty per-class
needles md AND html (zero credentials, fenced md, zero triple-backticks in
html, replayable curl with Content-Type: application/json, NO Cookie header);
determinism (two assess runs → identical check_id set; artifacts identical
modulo the pinned timestamp footer); A13/A14/A15/A16 regression (default pick
still sqli-admin.php-name; sqli-admin report unchanged EXCEPT the C1
calibration lines with A14 session-cookie PoC lines byte-identical; A16
reports byte-identical).

### 6. Scratch target extension (OUTSIDE the repo)
File: `/home/alexheiz/.hermes-fresh/cache/scratch/vuln_target/vuln_target.py`
(read it FIRST; keep ALL existing A13/A14/A15/A16 endpoints byte-compatible).
Add EXACTLY the contract's pinned shape:
- `POST /api/login` JSON `{"user":"<v>","password":"x"}`: v contains a
  single quote → 500, body contains `SQL` AND `error`; else 200
  `{"ok":true}` (Content-Type application/json on 200). GET → 405 body
  exactly `method not allowed` — must NOT contain the substring `error`.
- `POST /api/comment` `{"body":"<v>"}` → 200 `{"stored":"<v>"}` (verbatim
  echo). GET → 405 same pin.
- `POST /api/safelogin`: ANY quote/unexpected value → 400
  `invalid credentials format`; NEVER 500; body must NOT contain `error`
  (case-insensitive); no value reflection.
- `POST /api/safecomment`: → 200 `{"stored":null}`; the marker value echoed
  ZERO times.
- ANY other `/api/*` → 404 `not found` (no `error`).
- `GET /` links ALL FOUR /api/ endpoints (vulnerable two first, then
  controls) as plain `<a href='/api/...'>` links.
Then: kill ONLY the 8092 and 8093 listeners by PID (`ss -ltnp`; NEVER
`pkill -f vuln_target.py`) and restart both from that dir with
`VULN_PORT=8092` / `VULN_PORT=8093` backgrounded. 8091 stays untouched.

### 7. Acceptance (contract A0–A11, VERBATIM, TWICE in a row, repo root,
venv active)
A0 sites RE-RUN (vulntarget-auth 8092 + vulntarget-bad 8093 listed; auth
show masked) → A1 test_s17 green ≥12 → A2 full pytest green (176 + new ≥12)
+ frozen test files git-diff EMPTY → A3 live shape checks (8 curls pinned) →
A4 assess vulntarget-auth DB gates (jsonsqli 9.1 + jsonxss 7.5 present,
zero control findings, cross-family gate, sqli-admin.php-name Critical 9.8
stored, json_run audit ok, zero credentials) → A5 bounty jsonsqli report →
A6 bounty jsonxss report → A7 determinism (same check_id set, 1 extra
json_run triple) → A8 regression coexistence (--idor batches, vulntarget-bad
--idor exit 1 fail-closed, DEFAULT pick = sqli-admin.php-name, test_s15/16
green) → A9 credential hygiene (zero alice123|bob123|admin123 across db/
reports/stdout) → A10 Phase 4 (1: sqli-admin .md has `HIGH — CVSS 8.1` +
PR:L vector + `Scanner rating: CRITICAL` + no PR:N + stdout still
`severity=Critical`; 2: `assess vulntarget` → xss finding carries the
ESCAPING CHECK line; 3: that report renders `unescaped-verbatim` + all A13
needles; 4: ssrf report has SELF-CONTAINED REPLAY md+html + all A16 needles;
5: idor report has Severity rationale + dual-session Method + single
Target/Date/Assessor block; 6: frozen suites test_s13/s14/s15/s16 green) →
A11 commit + `git status --short` EMPTY.

### 8. Commit (A11)
Include: contracts/s17.md, tasks/plan-a17-jsonapi.md, cve_hunter/jsonapi.py,
cve_hunter/assess.py, cve_hunter/bounty.py, cve_hunter/injection.py [C2
only], tests/test_s17.py, any other in-scope file actually touched. AFTER the
commit `git -C /mnt/second_drive/cve-hunter status --short` must be EMPTY
(sites.json, data/, reports/[0-9]*/ are gitignored — verify).

## Workflow
- Checkpoint 1: `python -m pytest -q tests/test_s17.py` green for Task-1
  tests; no other file touched.
- Checkpoint 2: full `python -m pytest -q` green (176 + new); A13–A16
  byte-identity verified on a live run.
- If a pinned contract value is IMPOSSIBLE to meet: STOP and report exactly
  why with the contract line quoted — do not silently deviate.

## Environment / quirks
- venv: from repo root `. .venv/bin/activate` before any python/pytest/CLI.
- `--format md` is NOT a CLI flag (reports md+html are emitted by default).
- Report footer 'Report generated <utc_now_iso>' is the only variable byte
  across same-run repeats (tests pin it via monkeypatch — A16 pattern).
- Harness redacts credential-looking literals in transit: when a payload
  carries a quote/password, write it to a file first and curl with
  `--data @file`, or drive it in-process with python urllib — never trust an
  inline shell literal.
- Scanner code paths must NOT call any LLM / model (contract: "no model
  calls in this sprint's code paths").
- Never push anywhere (delivery is the parent's job).

## Report back (concrete, with evidence)
files created/modified + line counts; final `python -m pytest -q` count;
verbatim A0–A11 results (exit codes + key needle greps, both passes); the
commit hash; `git status --short` after the commit; any deviation with the
contract line it conflicts with (there should be none).
