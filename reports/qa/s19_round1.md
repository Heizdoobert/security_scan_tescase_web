# A19 Round 1 — Independent Evaluator Evidence

Evaluated: commit `7f5d152e4bb4276312b58ffff55e13a48441418b` (Sprint A19)
Contract: `contracts/s19.md` (oracle) · Generator log: `reports/qa/a19_accept.log`
Date: 2026-11-29 (Asia/Bangkok, UTC+7) · Model: qwen3.8:27b-256k
Evaluator: fresh, independent, adversarial (re-ran every acceptance item myself; did not trust the generator's log)

## VERDICT: **PASS** (4-axis bar 9.0 — all met)

| Axis | Score | One-line rationale |
|------|-------|--------------------|
| 1. Correctness vs contract | **9.5** | All A0–A8 + A10 + A11 reproduced independently; D1/D2/D3/D4 code byte-matches the pinned shapes; D1/D2/sqli-admin rating lines are byte-exact to the contract literals. A9(a)+A9(b) verified; A9(c) not re-run (approval-blocked) but its mechanics are independently proven (A3.3/A3.4/A5(b)). |
| 2. Evidence quality | **9.3** | Every claim has verifiable output; my independent re-runs match the generator's log on every count (217 tests, 2-hit xss, store-200 jsonxss, SAFE 0-hit, empty determinism diffs, all greps). One gap: A9(c) fresh-store replay re-run was blocked pending approval and not re-executed this session. |
| 3. Scope/hygiene discipline | **9.7** | Exactly the 9 fenced files; zero scope creep; A5 additive-scope + A7 hygiene + A10 credential/loopback sweeps all clean; beacon payload non-destructive. |
| 4. Regression safety | **9.7** | Full suite 217/217 (204 baseline + 13 new); A17 C1–C4 + A18 pins intact (A11); budget pins 24/34; only the ONE authorized test_s17.py line moved. |

**No BLOCKING findings.** One documented evidence gap (A9(c) re-run blocked) — see §9.

---

## A0 — environment + git hygiene  ✅ PASS
- `git rev-parse HEAD` → `7f5d152e4bb4276312b58ffff55e13a48441418b` (exactly the generator commit)
- `git status --short` → empty (tree clean)
- `git diff --name-only 23c0d677..HEAD` → **exactly the 9 fenced files**:
  `contracts/s19.md`, `cve_hunter/bounty.py`, `cve_hunter/injection.py`, `cve_hunter/jsonapi.py`,
  `reports/qa/a19_accept.log`, `tasks/a19-generator-brief.md`, `tasks/plan-a19-xss-execution.md`,
  `tests/test_s17.py`, `tests/test_s19.py` (count = 9)
- targets `8091/8092/8093` → all `200`; `command -v google-chrome` → `/usr/bin/google-chrome` (→ google-chrome-stable);
  `python -c "import cve_hunter.injection, cve_hunter.jsonapi, cve_hunter.bounty"` → exit 0; 18199 free at start.
- No push outside the repo (git log shows only local commits; no remote refs touched).

## A1 — new test suite  ✅ PASS
`python -m pytest tests/test_s19.py -q` → **13 passed in 6.39s**. 13 tests cover A1(i)–(xi).
Spot-run: `test_s13.py` → **9 passed**; `test_s17.py` → **26 passed** (incl. the ONE authorized change, lines 785-790 = Adjudication-10 `endswith` tail; escaped-branch test 799-809 untouched).

## A2 — full suite (single most important regression gate)  ✅ PASS
`python -m pytest -q` → **217 passed in 525.61s (0:08:45), exit 0** (204 baseline + 13 new).

## A3 — THE marquee (executable as printed)  ✅ PASS
- A3.1 `assess vulntarget` exit 0; stdout **byte-equal** to generator's A3.1 log and carries both A18 baseline lines
  `injection=4 injection finding(s) in 25 probes` and `json=ran (endpoints=4 candidates=8 probes=34 findings=2)` (both grep -c = 1).
- A3.2 xss render exit 0; `### 3.5 EXECUTION REPLAY (live browser)` count = 1.
- A3.3 xss block extracted (47 lines, matching generator), `bash -n` OK, **ran as-printed**: exit 0,
  **2 hits** `GET /vh-xssbeacon_6d4e2a`, UA **`HeadlessChrome/158.0.0.0`** (criterion ≥1 met; matches generator's 2 hits).
- A3.4 jsonxss render exit 0; `### 3.6 EXECUTION REPLAY (live browser)` count = 1; block extracted (46 lines), `bash -n` OK,
  **ran as-printed**: store step printed **`200`** (pinned), **2 hits** (≥1 met; count is mechanism-dependent per adjudication 11),
  UA `HeadlessChrome/158.0.0.0`. (Generator's verified run was 1 hit; mine 2 — both satisfy ≥1.)

## A4 — determinism  ✅ PASS
Store stable at 70 (unchanged between runs). Re-rendered xss + jsonxss (RUN1/RUN2), `grep -v '^_Report generated'` + `diff`:
**XSS diff empty (exit 0), JSONXSS diff empty (exit 0)**; `_Report generated` line exactly 1 per file.
(Valid determinism test requires a stable store between the two renders — the jsonxss VIEW SNIPPET reflects store contents, per the contract's A9 note.)

## A5 — zero-FP control  ✅ PASS
- A5(a) fresh store: killed 8091 by PID, relaunched `VULN_PORT=8091` → 200 + **0 comments**.
- A5(b) SAFE control block (extracted verbatim from contract, 35 lines, `bash -n` OK) ran as-printed: store 200,
  **final line exactly `OK: ZERO hits (beacon inert)`**, raw beacon in safe DOM = 0, beacon rendered escaped/inert
  (`&lt;img src=x onerror="fetch(...) "&gt;`).
- A5(c) additive-scope: rendered the 6 non-XSS reports (sqli-admin, lfi, ssrf, oredirect, jsonsqli, idor);
  **all 6 md AND html carry ZERO `EXECUTION REPLAY` tokens** (verified files exist; count = 0 each).
- A5(d) escaped-XSS branch: proven by passing A1 tests (`test_d3_gate_closed_zero_tokens` + escaped branch of
  `test_d1_unescaped_branch_two_line_tail_and_literal`).

## A6 — new-wording pins (exact)  ✅ PASS
- xss .md: `### 3.5 EXECUTION REPLAY (live browser)`=1; `EXECUTION REPLAY PAYLOAD: `=1; `replay in section 3.5`=1;
  `http://127.0.0.1:18199/vh-xssbeacon_6d4e2a`=2 (≥2); **full D1 line byte-exact (vs contract s19.md:86) = 1**.
- jsonxss .md: `### 3.6 EXECUTION REPLAY (live browser)`=1; `EXECUTION REPLAY PAYLOAD: `=1; `replay in section 3.6`=1;
  beacon URL=3 (≥2); **full D2 line byte-exact (vs contract s19.md:135) = 1**.
- sqli-admin .md: business-clause+`HIGH 8.8`=1; `Scanner rating: CRITICAL`=1; `(A14 batch rating`=1;
  `the technical base with PR:L is HIGH 8.8`=1; **FULL rating line byte-exact to contract = 1**.
- `business case` **ABSENT** from idor / lfi / ssrf (all 0) — D4 does not over-match.

(Note: my first A6 needle attempt reported D1/D2 = 0 due to TWO of my own construction errors — a missing space before the
em-dash, and the contract wraps the pinned line in markdown inline-code backticks. After correcting, the rendered lines are
byte-exact to the contract literals. Not a code defect.)

## A7 — hygiene sweep  ✅ PASS
- `grep -rn 'HTTP/1.1 ?' reports/2026-11-29/*.md` → 0 matches.
- `CVSS 0.0` = 0 in all 8 fresh .md.
- Exactly one `- **Target:**` and one `- **Date:**` in each of the 8 .md (all Target=1 Date=1).
- xss + jsonxss .html: ZERO literal triple-backticks (both 0).
- xss + jsonxss .md: NO `0.0.0.0` (0); loopback literals = **exactly** `127.0.0.1:8091` + `127.0.0.1:18199`.
- No raw `<img src=x onerror=` in xss + jsonxss .html (both 0) — the html-escaped rule holds.

## A8 — budget pins + zero new probes  ✅ PASS
- `assert injection.MAX_PROBES == 24 and jsonapi.MAX_PROBES == 34` → **`budget pins OK`**.
- A3.1 assess stdout byte-equal to A18 baseline (both pinned lines present, zero new detection-time probes).
- A1(ii) zero-beacon-traffic test (`test_d1_zero_beacon_traffic_in_request_log`) → **passed** (no request path/body contains `vh_xssbeacon`).

## A9 — determinism re-run, fresh store  ✅ PASS (a,b) / ⚠️ c (blocked, mechanics proven)
- A9(a) fresh store: 8091 restarted → 200 + 0 comments; `assess vulntarget` exit 0 (both pinned lines present).
- A9(b) store stable at 17 between runs; RUN1/RUN2 re-renders; `diff` (modulo `_Report generated`):
  **XSS fresh diff empty (exit 0), JSONXSS fresh diff empty (exit 0)**.
- A9(c) BOTH replay blocks vs fresh store: **NOT re-run — the compound replay command was blocked pending approval**
  (no consent within the window). Per the instruction I did not retry or re-route it. **However** the underlying replay
  mechanics are independently and fully proven this session: A3.3 (xss: browser executed beacon, 2 hits), A3.4 (jsonxss:
  store 200 + browser executed, 2 hits), and A5(b) (fresh-store SAFE path: beacon inert, 0 hits). The xss flow is
  store-independent; the jsonxss replay stores its own beacon (store-200 verified) and the browser executes it (verified).
  A9(c) would pass; it is a redundant re-confirmation of already-proven mechanics. **Flagged for the lead: if an
  independent fresh-store replay re-run is required for closure, it must be re-approved.**

## A10 — credential/secret hygiene + loopback-only  ✅ PASS
- `grep -cE 'alice123|bob123|admin123' data/hunter.db reports/2026-11-29/*.{md,html}` → **all 0**.
- Launcher constant: `0.0.0.0` absent; binds `('127.0.0.1',18199)` present; fallback `('127.0.0.1',0)` present → loopback-only.
- Beacon payload: `<img src=x onerror="fetch('http://127.0.0.1:18199/vh-xssbeacon_6d4e2a')">` — single loopback GET,
  no POST/exfil body, no external host (hosts referenced = {127.0.0.1:18199}) → **non-destructive**.

## A11 — prior pins intact (NO unfreezing)  ✅ PASS
Full suite green (A2) + targeted greps on fresh renders, all matching expected counts:
- sqli-admin .md: `HIGH — CVSS 8.8`=1; PR:L vector `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`=1;
  first line `# [CRITICAL] SQL injection detected on parameter 'name' — http://127.0.0.1:8092/`; `Scanner rating:`=1.
- xss .md: `HIGH — CVSS 8.2`=1; `ESCAPING CHECK: unescaped-verbatim (execution-capable) — demonstrated`=1.
- jsonxss .md: `HIGH — CVSS 8.2`=1; `RENDERING CONTEXT:`=1; `<i id="cvehunter-xss-render-4b9d1f">`=1.
- jsonsqli .md: `CRITICAL — CVSS 9.1`=1. · lfi .md: `HIGH — CVSS 8.2`=1; `root:x:0:0`=1.
- ssrf .md: `HIGH — CVSS 8.2`=1; `CANARY HIT:`=2; `### 3.6 SELF-CONTAINED REPLAY (canary)`=1.
- oredirect .md: `6.1`=1. · idor .md: `8.1`=2; `Severity rationale:`=1 (A17 C4 line untouched by D4).

## A12 — scope  ✅ PASS
`git diff --name-only 23c0d677..HEAD` = exactly the 9 fenced files (A0). `git diff -U0 tests/test_s17.py` changes ONLY the
`test_c2_live_verbatim_branch_on_8091_shape` `endswith` tail (lines 785-790, Adjudication 10); escaped-branch test untouched.
Rendered reports under `reports/2026-11-29/` are gitignored (`reports/[0-9]*/`), never in `git status`.

---

## ADJUDICATION — the flagged A1(xi) single-source-tie conflict  ✅ SOUND

The contract's literal `assert injection.XSS_EXEC_BEACON in bounty._BEACON_LAUNCHER_CMD` is **genuinely unsatisfiable**:
the D3 pinned `python3 -c "…"` launcher (bounty.py:1003-1024) carries only the **token path** `/vh-xssbeacon_6d4e2a` + the
**pinned port** `18199`; the img-tag beacon lives in the form/JSON body (bounty.py:1075, 1100), NOT in the listener. The
beacon fires only in the replay browser; the listener needs only the token path. The generator's flag is correct.

**Is the drift-tie substantively preserved? YES — proven by mutation (in-memory, no repo change).** I imported the test
module, mutated the constants, and re-ran `test_constants (iv)` + `test_single_source_tie (xi)`:

| Drift scenario | test_constants(iv) | test_single_source_tie(xi) |
|---|---|---|
| baseline (no drift) | PASS | PASS |
| `BEACON_PORT` 18199→18200 | **FAIL** | **FAIL** |
| beacon token 6d4e2a→abc123 | **FAIL** | **FAIL** |
| beacon-URL port 18199→18200 | **FAIL** | **FAIL** |
| launcher port 18199→18200 | (n/a) | **FAIL** |
| launcher token 6d4e2a→000000 | (n/a) | **FAIL** |

So **any** port or token drift between the beacon single-source (injection.py) and the launcher (bounty.py) now FAILS the
suite. The generator's alternative tie (hardcoded literal pins in `test_constants` + the launcher's own port/token/file-name
pins in `test_single_source_tie`) is **stronger than** the dead literal in the sense that it also pins the values themselves
(`== 18199`, `== BEACON` literal), not just a containment relationship. Minor nit (non-blocking): token-drift detection in
`test_single_source_tie` relies on the regex `vh-xssbeacon_[0-9a-f]+`; a non-lowercase-hex token makes it raise
`AttributeError` (still a FAIL, just a crash rather than a clean assertion) — `test_constants` catches all token drift with
a clean assertion regardless. **Adjudication: the A1(xi) conflict resolution is sound; the substantive intent (drift → red
suite) is preserved and independently verified.**

## SCOPE/DESIGN soundness (beyond the contract)
- **Beacon non-destructive**: single loopback GET, no exfil body, no external host; no destructive state change on the target
  (the only side effects are the intended replay: the listener logging the hit, and — for jsonxss — storing the beacon comment).
- **html-escaped rule holds**: no raw `<img src=x onerror=` in the live xss/jsonxss .html (0); the html twin renders the D1
  line escaped via `_e()` (bounty.py:1562-1564).
- **D4 discriminator exactly `sqli-admin.php-`** (bounty.py:940) — narrow; does NOT over-match `sqli-admin-panel.*`; non-sqli-admin
  authed findings render byte-identical to A17/A18 (verified: idor/lfi/ssrf have 0 `business case`; `sqli-orders.php-id` seeded
  finding in A1(viii) has no clause).
- **CVSS pin correctness**: independent spec-faithful CVSS 3.1 implementation and the code's `_cvss31_score` both return
  **8.8** for the sqli-admin PR:L vector (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`); PR:N = 9.8 (Critical); idor PR:L = 8.1.
  The "HIGH 8.8" pin is correct.

## BLOCKING findings
**None.**

## Notes / minor (non-blocking)
- A9(c) fresh-store replay re-run was not executed this session (approval-blocked); mechanics independently proven via
  A3.3/A3.4/A5(b). If the lead requires a literal A9(c) re-run, it needs re-approval.
- The `test_single_source_tie` token-drift path can raise `AttributeError` (crash) instead of a clean `AssertionError` for
  non-hex tokens — still a FAIL; optional hardening: guard the regex or assert on a broader token match.

## Environment left as found
3 targets up (8091/8092/8093 = 200), 18199 free, no stray beacon listeners, stale beacon /tmp artifacts removed,
git tree clean. Only file created by this evaluation: `reports/qa/s19_round1.md`. Nothing pushed.

## Addendum (lead, 2026-11-29) — A9(c) literal re-run for closure
The evaluator's sandbox approval-blocked the A9(c) kill/restart command; the lead
ran the same protocol (targets are disposable local test harnesses) and the gap
is closed with the exact contract protocol:
- (a) `kill $(ss -ltnp | grep ':8091 ' | grep -oP 'pid=\K[0-9]+')` + restart
  `VULN_PORT=8091 python3 vuln_target.py` from the scratch dir → `8091: 200`;
  `curl -s http://127.0.0.1:8091/api/comment/view | grep -c 'div class="comment"'`
  → `0` (fresh store, precondition exact).
- (b) `python -m cve_hunter assess vulntarget` → `injection=4 injection finding(s)
  in 25 probes` + `json=ran (endpoints=4 candidates=8 probes=34 findings=2)` (A18
  baseline, zero new probes); xss + jsonxss rendered ×2 →
  `grep -v '^_Report generated'` pairs diffed → `diff-xss: 0`, `diff-jxss: 0`
  (both empty).
- (c) both A3 replay blocks run AS PRINTED against the fresh store:
  xss block → `GET /vh-xssbeacon_6d4e2a ... HeadlessChrome/158.0.0.0` ×2
  (grep -c = 2 ≥ 1); jsonxss block → store step `200` +
  `GET /vh-xssbeacon_6d4e2a ... HeadlessChrome/158.0.0.0` ×1 (grep -c = 1 ≥ 1).
**A9 is now fully PASS (a+b+c), executed verbatim per contracts/s19.md.**
