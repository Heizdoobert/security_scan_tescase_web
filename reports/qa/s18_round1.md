# A18 Independent Evaluation — s18_round1 (VERIFY, not believe)

- **Project:** /mnt/second_drive/cve-hunter (stdlib-only web-vuln scanner)
- **Commit under test:** `4bc7f10` (A18: official-CVSS calibration + JSON-XSS rendering-context proof + report hygiene; re-pinned A13–A16 needles)
- **Contract:** `contracts/s18.md` (AUTHORITATIVE). Generator self-report = CLAIM, not evidence.
- **Bar (user-locked):** ALL FOUR axes ≥ 9.0/10 with real evidence, else FAIL.
- **Evaluator method:** every acceptance command re-run fresh; CVSS-3.1 scores independently re-derived from the official first.org §7.1 spec in a throwaway script (NO import of cve_hunter's scorer); A9 determinism re-run with deterministic 8091 reset.
- **Date:** 2026-11-29

---

## 1. Acceptance A0–A12 (command → observed → verdict)

### A0 — Environment / preconditions — **PASS**
- `curl -sS -o /dev/null -w "%{http_code}" 127.0.0.1:8091/ .../8092/ .../8093/` → `200 200 200`.
- 8091 home page contains the D2 link: `grep -c "API Comment View"` → `1` (present).
- `git status --porcelain` → clean; `git log -1 --format=%H` → `4bc7f10…`.
- `python -c "import cve_hunter.jsonapi, cve_hunter.checks, cve_hunter.lfi, cve_hunter.bounty"` → OK (no import errors).

### A1 — D1 invariant (`cvss_score == official(vector)`) — **PASS**
- Command: `python -m pytest tests/test_s18.py -q`
- Observed: `2 passed in 39.22s`, exit 0.
- test_s18 asserts, for every scored row in the fresh assess, `cvss_score == bounty.derived_score(cvss_vector)` (the invariant), plus per-row D1 pins and the 8093 fail-closed (`rc3==1`).

### A2 — LFI band flip (Critical 9.1 → High 8.2) — **PASS**
- Command: `python -m cve_hunter bounty vulntarget-auth --check lfi-view.php-page`
- Observed (decisive lines): `**Severity:** HIGH — CVSS 8.2`, stored vector `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`, A16 marker `root:x:0:0` present; `daemon:`/`nobody:` absent (A16 frozen pins, test_s16.py:743-744).

### A3 — SSRF (HIGH 8.2, self-contained replay) — **PASS** (see §3 for A9 caveat on the canary PORT)
- Command: `python -m cve_hunter bounty vulntarget-auth --check ssrf-fetch.php-url`
- Observed: `**Severity:** HIGH — CVSS 8.2`, `SELF-CONTAINED REPLAY` block present, H2 canary sentence present (`lived 2.5 s (1 hit) … 15 s (1 hit)`).
- Replay block executed **exactly as printed** (bash) → `HTTP/1.0 200 OK` + body `vh_ssrf_canary_5e8a1c`. **Replay VERIFIED live.**

### A4 — XSS login (HIGH 8.2, escaping check) — **PASS**
- Command: `python -m cve_hunter bounty vulntarget --check xss-login.php-password`
- Observed: `**Severity:** HIGH — CVSS 8.2`, `ESCAPING CHECK` present, marker `cvehunter_xss_probe_9f3a2c` present.

### A5 — JSON XSS rendering-context proof — **PASS**
- Command: `python -m cve_hunter bounty vulntarget --check jsonxss-api-comment-body`
- Observed: `**Severity:** HIGH — CVSS 8.2`, `RENDERING CONTEXT` section, verbatim tag `<i id="cvehunter-xss-render-4b9d1f">vh</i>` served unescaped in HTML body context, "demonstrated, not assumed" wording.
- **Zero-FP control (safe endpoint):** `sqlite3` query for any finding `check_id LIKE '%safecomment%'` → **NONE**. Only `jsonxss-api-comment-body` (vulnerable `/api/comment`) carries a jsonxss finding. `/api/safecomment` (html.escape storage) renders `&lt;i id=&quot;…` (escaped) — no verbatim tag. **Control HOLDS.**
- `POST /api/comment/view` → `405 method not allowed`.

### A6 — A17 C1–C4 rendered pins unchanged — **PASS**
- `sqli-admin`: stored **CRITICAL 9.8 (PR:N, D1-consistent)**; rendered `**Severity:** HIGH — CVSS 8.8 (PR:L)` + `Scanner rating: CRITICAL (A14 batch rating — the technical base with PR:L is HIGH 8.8)`. Both contract pins hold (stored = D1, rendered = A17 C1 calibration).
- `idor-invoices`: `CRITICAL 8.1` (D1 carve-out preserved) + `Severity rationale:` present.
- `oredirect`: `MEDIUM 6.1`.
- xss `ESCAPING CHECK` and ssrf `SELF-CONTAINED REPLAY` (above) — all four A17 pins intact.

### A7 — Report hygiene sweep (H1–H4) — **PASS**
- H1: `grep -rn "HTTP/1.1 ?" reports/2026-11-29/` → **0 matches** (no bare `?` status line). Root cause confirmed: `cve_hunter/injection.py` else-branch now emits `RESPONSE: (no response captured)`.
- H2: SSRF canary sentence present in md (+html) — verified in A3.
- H3: LFI report — marker `root:x:0:0` present **exactly once**; pointer line `BODY: single matched marker line — rendered verbatim in 3.5 …` present; `grep -c "(no body captured)"` in lfi md → **0** (not the generic fallback); `daemon:`/`nobody:` absent.
- H4: `grep -c "^## Target"` and `grep -c "Date:"` per report → **exactly 1** each (single Target/Date block).

### A8 — Full regression suite — **PASS**
- Command: `python -m pytest -q`
- Observed: `204 passed in 498.42s (0:08:18)`, `PYTEST_EXIT=0`. (202 pre-existing + 2 new test_s18, all green.)

### A9 — Determinism (RUN1 vs RUN2 byte-identical except footer) — **FAIL** ⚠️
- Protocol (per contract): deterministic reset of 8091 (kill by PID → restart fresh so in-memory comment store is emptied; 8092/8093 stay up) → RUN1 `assess vulntarget` + `assess vulntarget-auth` + render A2/A3/A4/A5 → reset again → RUN2 same set.
- Observed (diff, footer `_Report generated` stripped):
  - `vulntarget-auth_bounty_lfi-view.php-page.md` → **byte-identical** ✓
  - `vulntarget_bounty_xss-login.php-password.md` → **byte-identical** ✓
  - `vulntarget_bounty_jsonxss-api-comment-body.md` → **byte-identical** ✓
  - `vulntarget-auth_bounty_ssrf-fetch.php-url.md` → **NOT byte-identical** ✗
    - RUN1 canary URL: `http://127.0.0.1:35623/vh-ssrf-canary`
    - RUN2 canary URL: `http://127.0.0.1:46547/vh-ssrf-canary`
    - The canary PORT differs in 5 places (form line, submit line, `GET` line, `curl` line, `REQUEST:` line).
- **Root cause:** `cve_hunter/ssrf.py:78` — `ThreadingHTTPServer(("127.0.0.1", 0), …)` binds the **OS free port** (non-deterministic by design; token `vh_ssrf_canary_5e8a1c` and path `/vh-ssrf-canary` are pinned, the PORT is not).
- **Generator/lead A9 claim is UNSOUND:** `reports/qa/a18_accept.log:245` claims `A9: PASS — 4/4 byte-identical`. Their lead-executed run (log line 236-245) got **lucky port reuse**: RUN1=33833, RUN2=33833 (identical by coincidence of OS port reassignment), which masked the non-determinism. My independent run (35623 vs 46547) exposes it. The A9 "PASS" in the acceptance log is therefore **not reliable evidence** of determinism.
- **Verdict: A9 FAIL** — the A3 (SSRF) report is not byte-identical across a clean RUN1/RUN2, violating the contract's "byte-identical except the `Report generated` UTC footer".

### A10 — Credential hygiene (zero leaks) — **PASS**
- `grep -c <ALICE_PW> data/hunter.db` → **0**; same for BOB_PW and admin pw → **0**.
- `grep -c <each cred>` across all 20 rendered report files → **0**. No credentials in DB or reports.

### A11 — Evidence log present & consistent — **PASS**
- `reports/qa/a18_accept.log` exists (15151 bytes, 259 lines).
- Its A3 replay section shows `HTTP/1.0 200 OK` + `vh_ssrf_canary_5e8a1c`, `replay-exit=0` — **matches my live replay** (A3).
- (Caveat: its A9 section is unsound — see A9 above.)

### A12 — Info rows (no fabricated CVSS) — **PASS**
- DB rows (fresh `assess vulntarget`): `server-header-disclosure` → `severity=Info, cvss_score=None, cvss_vector=''`; `no-tls` → `severity=Info, cvss_score=None, cvss_vector=''`.
- `grep -rn "CVSS 0.0" reports/2026-11-29/` → **0 matches** (no fabricated zero score).
- n/a render path (adjudicated unit-level proof, proreport.py:190-192): called `proreport._finding_md()` with an Info finding (`cvss_score=None`) → output line `**Severity:** Info (CVSS n/a)` → **`Info (CVSS n/a)` present**. n/a path VERIFIED.

---

## 2. Generator claims vs observed (D1–D4)

| Claim | Observed | Verdict |
|---|---|---|
| **D1** every scored row stores `cvss_score = official(vector)` via single `derived_score(vector)` → `bounty._cvss31_score` (no separate reimpl) | `bounty.py:872 derived_score` delegates to `bounty._cvss31_score` (spec §7.1, independently confirmed vs first.org). All 130 score sites use `derived_score(vector)`. **20 distinct stored vectors independently recomputed** (own throwaway CVSS-3.1 implementation, no cve_hunter import) — **all match** stored `cvss_score`. D1 table old→new values (xss 7.5→8.2, ssrf 7.5→8.2, lfi-primary 9.1→8.2, jsonxss 7.5→8.2, referrer 2.3→5.3, x-content-type 3.1→4.3, httponly 5.4→6.5, samesite 3.1→4.3, no-tls 4.3→5.3, server-header 0.0→Info/NULL, cors-Medium 5.3→4.3, sensitive-file 8.2→7.5, idor-non-crit 5.9→4.3, **idor-CRITICAL stays 8.1**) all confirmed. | **PASS** |
| **D2** JSON-XSS rendering-context probe + zero-FP control + `MAX_PROBES 32→34` | Vulnerable `/api/comment` → finding w/ verbatim tag; safe `/api/safecomment` → **zero** jsonxss findings (DB query confirms none); view endpoint excluded from probing (`_is_html_view`), POST→405; `jsonapi.py:81 MAX_PROBES=34` (8 pairs×4 + 2 render) pinned. | **PASS** |
| **D3** report hygiene H1–H4 | H1 no `HTTP/1.1 ?` (0 matches); H2 canary sentence present; H3 LFI single marker + pointer line (no `(no body captured)`); H4 single Target/Date. | **PASS** |
| **D4** re-pin ONLY on documented test lines | `git show 4bc7f10 --stat` = expected 17-file set (contracts/s18.md, cve_hunter/{bounty,checks,idor,injection,jsonapi,lfi,oredirect,ssrf}.py, reports/qa/a18_accept.log, tasks/{a18-generator-brief,plan-a18-calibration}.md, tests/test_s1{3,5,6,7,8}.py). `injection.py MAX_PROBES=24` unchanged. test_s13 L166 7.5→8.2; test_s15 idor High→Medium; test_s16 LFI/SSRF needles; test_s17 budget 32→34 + 7.5→8.2 — all scoped. No out-of-scope file touched. | **PASS** |
| **A17 C1–C4** rendered byte-identical | A6 pins all present (sqli-admin 8.8+CRITICAL, ESCAPING CHECK, SELF-CONTAINED REPLAY live 200+token, IDOR rationale, oredirect 6.1). | **PASS** (for the pinned lines) |

**D1 independent recomputation (≥6 distinct rows required — 20 done):** implemented the standard CVSS-3.1 base-score formula (ISS, impact/exploitability, roundup `ceil(round(min(t,10),9)*10)/10`) in `/tmp` without importing cve_hunter. Every one of the 20 distinct stored vectors reproduced its stored `cvss_score` exactly. **No mismatch → D1 holds.**

---

## 3. 4-Axis scores (bar: each ≥ 9.0 for PASS)

### 1. Correctness vs contract (D1–D4 + A0–A12) — **8.7/10**
D1–D4 and A0–A8, A10–A12 (11 of 12 acceptance items) pass with independently reproduced evidence, including the crux independent CVSS recomputation (20/20 vectors match) and the D2 zero-FP control. However **A9 (determinism) FAILS**: the SSRF (A3) report's canary port is non-deterministic (ssrf.py:78 binds `127.0.0.1:0`), so a clean RUN1/RUN2 is NOT byte-identical (my run: 35623 vs 46547). One genuine acceptance-criterion failure, narrow in blast radius (1 field in 1 report) but real and contract-relevant. Just under bar.

### 2. Evidence quality (every claim backed by reproduced output) — **8.8/10**
Every passing claim is backed by a fresh command I executed and output I captured (A0–A8, A10–A12, D1–D4). The critical weakness is **A9 evidence**: the acceptance log's `A9: PASS` rests on a coincidental OS port reuse (33833=33833 in the lead's run) and does **not** constitute reliable proof of determinism — my independent run refutes it. A PASS resting on a lucky artifact is weak evidence; I surface the true non-determinism. Strong overall, one materially unsound evidence item.

### 3. Scope / hygiene (no out-of-scope changes; A17 byte-identical; frozen pins intact) — **9.6/10**
`git show 4bc7f10 --stat` matches the expected 17-file set exactly; no out-of-scope file touched. `injection.MAX_PROBES=24` untouched; only `jsonapi.MAX_PROBES 32→34` changed as pinned. A17 C1–C4 pinned rendered lines all intact (A6). Frozen A13–A16 pins outside the documented re-pin lines untouched (A8 full suite green, 204/204). Clean scope and hygiene.

### 4. Reproducibility (all acceptance steps re-runnable from a clean target state) — **8.3/10**
11 of 12 acceptance steps are re-runnable from a clean target state and pass (I re-ran all of them). **A9 — the determinism step — is re-runnable but does NOT converge**: the SSRF canary port changes between clean runs, so the "byte-identical except footer" guarantee is not reproducible for the A3 report. Determinism is the core of this axis, and it is broken for one of the four reports.

---

## VERDICT: **FAIL**

**Reason:** Three of the four axes (Correctness 8.7, Evidence 8.8, Reproducibility 8.3) fall below the user-locked ≥ 9.0 bar, all traceable to one genuine defect:

- **A9 / Determinism — SSRF canary port is non-deterministic.**
  - File:line: `cve_hunter/ssrf.py:78` — `ThreadingHTTPServer(("127.0.0.1", 0), …)` (OS free port).
  - Observed: clean RUN1 vs RUN2 → A3 report canary URL `127.0.0.1:35623/vh-ssrf-canary` (RUN1) vs `127.0.0.1:46547/vh-ssrf-canary` (RUN2); 5 divergent lines. The other 3 reports (lfi/xss/jsonxss) ARE byte-identical.
  - Expected (contract A9): "byte-identical across RUN 1 and RUN 2 except the `Report generated` UTC footer."
  - Minimal fix: make the SSRF canary port deterministic for report purposes — either (a) bind to a fixed/derived port (e.g. from a seed or a reserved range) so the rendered URL is stable across runs, or (b) explicitly allow the SSRF canary-port line in the A9 byte-identity exception list (like the footer) and normalize it in the report. Either way, the acceptance log's `A9: PASS` (line 245) must be corrected — it currently relies on a coincidental port reuse (33833=33833), not true determinism.

Everything else (D1–D4, A0–A8, A10–A12) is verified PASS with independently reproduced, high-quality evidence. The FAIL is narrow and actionable, not a systemic defect.
