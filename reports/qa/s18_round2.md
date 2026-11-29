# A18 + A18-R Independent Evaluation — s18_round2 (VERIFY, not believe)

- **Project:** /mnt/second_drive/cve-hunter (stdlib-only web-vuln scanner)
- **Commits under test:** `4bc7f10` (A18: official-CVSS calibration + JSON-XSS rendering-context proof + report hygiene; re-pinned A13–A16 needles) + `51d6916` (A18-R: SSRF canary deterministic port fix for the R1 FAIL)
- **Contract:** `contracts/s18.md` (AUTHORITATIVE). Generator/lead self-reports = CLAIMS, not evidence.
- **Bar (user-locked):** ALL FOUR axes ≥ 9.0/10 with real evidence, else FAIL. A false PASS is worse than a FAIL.
- **Evaluator method:** every acceptance command re-run fresh by the evaluator; the A9 fresh-store protocol executed end-to-end (8091 killed by PID / restarted between RUN 1 and RUN 2); the SELF-CONTAINED REPLAY block extracted verbatim from the rendered .md and executed exactly as printed vs live 8092; CVSS-3.1 scores re-derived with an independent implementation (NO cve_hunter import) whose formula was validated against authoritative NVD/CNA scores before use; DB rows read from data/hunter.db, not from any narrative.
- **Date:** 2026-11-29

---

## 1. Acceptance A0–A12 (command → observed → verdict)

### A0 — Environment — **PASS**
- `curl -s -o /dev/null -w '%{http_code}'` on 127.0.0.1:8091/:8092/:8093/ → `200 200 200` (all three targets up; PIDs tracked via `ss -ltnp`, only 8091 ever restarted, always by PID).
- `curl -sS http://127.0.0.1:8091/ | grep -o 'API Comment View'` → `API Comment View` (D2 link present).
- `git status --short` → **empty** (no modified/untracked implementation files; only my new evidence artifact).
- `.venv/bin/python -c "import cve_hunter.jsonapi, cve_hunter.checks, cve_hunter.lfi, cve_hunter.bounty"` → `imports OK`.

### A1 — D1 invariant — **PASS**
- `python -m pytest tests/test_s18.py -q` → `2 passed in 39.23s`, exit 0.
- Plus my own fresh-DB invariant sweep (§2, D1): 16/16 stored scored rows satisfy `cvss_score == official(cvss_vector)` under an independent reimplementation.

### A2 — LFI band flip — **PASS**
- `python -m cve_hunter bounty vulntarget-auth --check lfi-view.php-page` → exit 0, stdout `severity=High`.
- Fresh .md: `**HIGH — CVSS 8.2** (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N)`; `root:x:0:0` present **exactly once**; `daemon:`/`nobody:` absent (A16 frozen pins); NO `CRITICAL` on the severity line; `grep -c '(no body captured)'` = **0**; pinned H3 pointer line present verbatim:
  `BODY: single matched marker line — rendered verbatim in 3.5 'Class evidence (captured verbatim)' (full body not retained — bounded probe)`.

### A3 — SSRF — **PASS**
- `python -m cve_hunter bounty vulntarget-auth --check ssrf-fetch.php-url` → exit 0, `severity=High`.
- Fresh .md: `**HIGH — CVSS 8.2**`; H2 pinned sentence present verbatim:
  `Note: the detection canary lived 2.5 s (1 hit); the self-contained replay canary below lives 15 s (1 hit).`
- Canary URL in evidence uses the deterministic port: `REQUEST: GET http://127.0.0.1:8092/fetch.php?url=http://127.0.0.1:18099/vh-ssrf-canary` (all 5 port occurrences = 18099).
- **SELF-CONTAINED REPLAY executed EXACTLY AS PRINTED** (block extracted verbatim from the .md after the `Run the block below EXACTLY AS PRINTED` marker, sha256-prefixed `05676dbc17b9e53d`, run via bash vs live 8092):
  ```
  HTTP/1.0 200 OK
  Server: BaseHTTP/0.6 Python/3.14.9
  Content-Length: 21

  vh_ssrf_canary_5e8a1c
  ```
  Single clean `HTTP/1.0 200 OK` + token `vh_ssrf_canary_5e8a1c`, bash exit 0, empty stderr. **Replay VERIFIED live.**
- .html render: zero literal triple-backticks.
- A18-R wording: `fixed 127.0.0.1 canary port` present in the disclosure note; legacy `127.0.0.1 free port` phrase count = 0.

### A4 — XSS login — **PASS**
- `python -m cve_hunter bounty vulntarget --check xss-login.php-password` → exit 0, `severity=High`.
- Fresh .md: `HIGH — CVSS 8.2` + `ESCAPING CHECK` (2 occurrences).

### A5 — JSON XSS rendering-context proof — **PASS**
- `python -m cve_hunter bounty vulntarget --check jsonxss-api-comment-body` → exit 0, `severity=High`.
- Fresh .md: `HIGH — CVSS 8.2` + `RENDERING CONTEXT` line verbatim:
  `RENDERING CONTEXT: POST http://127.0.0.1:8091/api/comment -> 200; GET http://127.0.0.1:8091/api/comment/view -> 200; probe tag served verbatim-unescaped in HTML body context (executability demonstrated)` + verbatim probe tag `<i id="cvehunter-xss-render-4b9d1f">` (1 occurrence, unescaped).
- **Both directions re-verified live on fresh 8091 stores (isolated per direction):**
  - Vulnerable: fresh store → `POST /api/comment` (probe) → 200; `GET /api/comment/view` → verbatim tag present, rendered raw inside `<div class="comment">…</div>`.
  - Safe: fresh store → `POST /api/safecomment` → 200 `{"stored":null}`; `GET /api/comment/view` → **verbatim tag ABSENT**, escaped form `&lt;i id=&quot;cvehunter-xss-render-4b9d1f&quot;` present → zero-FP control holds.
  - DB control: `SELECT count(*) … WHERE check_id LIKE '%safecomment%'` → **0** rows.
  - `POST /api/comment/view` → `405 method not allowed` (pinned).

### A6 — A17 C1–C4 pins unchanged — **PASS** (all four re-rendered fresh, exit 0)
- `bounty vulntarget --check jsonsqli-api-login-user` → `**CRITICAL — CVSS 9.1**` + `CWE-89`.
- `bounty vulntarget-auth --check sqli-admin.php-name` → `**HIGH — CVSS 8.8** (CVSS:3.1/…PR:L…)` + `Scanner rating: CRITICAL (A14 batch rating — the technical base with PR:L is HIGH 8.8)`.
- `bounty vulntarget-auth --check idor-invoices` → `**CRITICAL — CVSS 8.1**` (D1 carve-out intact) + `Severity rationale: CRITICAL (business rating — bulk PII / object-table exposure) vs CVSS base 8.1 (HIGH)`.
- `bounty vulntarget --check oredirect-redirect.php-url` → `**MEDIUM — CVSS 6.1**`.

### A7 — Hygiene sweep (8 fresh reports) — **PASS**
- `grep` for `HTTP/1.1 ?` across the 8 fresh .md → **0 matches**.
- `grep` for `CVSS 0.0` across the 8 fresh .md → **0 matches**.
- Target-line count = exactly 1 per report (8/8); Date-line count = exactly 1 per report (8/8).
- lfi: `(no body captured)` = 0 with the pinned pointer line present (A2 above).

### A8 — Full regression suite — **PASS**
- `python -m pytest tests/ -q` → **`204 passed in 497.21s`, exit 0**.

### A9 — Determinism (fresh-store protocol, re-run by the evaluator) — **PASS** (R1 FAIL is CLOSED — see §3)
Protocol executed exactly as specified: 8091 killed by PID (pid 2890763 → fresh start; comment store verified empty via `GET /api/comment/view` → no comment divs) → RUN 1 → 8091 killed by PID (pid 2899690 → fresh start; store verified empty) → RUN 2.
- RUN 1 (all exit 0): `bounty vulntarget-auth --check lfi-view.php-page`; `bounty vulntarget-auth --check ssrf-fetch.php-url`; `bounty vulntarget --check xss-login.php-password`; `bounty vulntarget --check jsonxss-api-comment-body`.
- RUN 2 (all exit 0): identical four commands.
- **Canary port values (verbatim):**
  - RUN 1: `127.0.0.1:18099/vh-ssrf-canary` (5/5 occurrences)
  - RUN 2: `127.0.0.1:18099/vh-ssrf-canary` (5/5 occurrences)
  - **Same port in both runs: 18099.** (R1's failure was 35623 vs 46547.)
- Byte-identity diff (`diff` after stripping only the `^_Report generated` line):
  - `vulntarget-auth_bounty_lfi-view.php-page.md` → **IDENTICAL**
  - `vulntarget-auth_bounty_ssrf-fetch.php-url.md` → **IDENTICAL** (raw unfiltered diff shows exactly ONE differing line: the footer `07:37:53Z` vs `07:38:05Z`)
  - `vulntarget_bounty_xss-login.php-password.md` → **IDENTICAL**
  - `vulntarget_bounty_jsonxss-api-comment-body.md` → **IDENTICAL**
  - **4/4 byte-identical modulo the `_Report generated` footer — the R1 flake no longer reproduces.**

### A10 — Credential hygiene — **PASS**
- Pattern built at RUNTIME from the target source (3 full credential tokens, masked: `ali***`, `bob***`, `adm***`; no literals in this file):
  - `grep -rnoE <runtime-pattern> reports/2026-11-29/` → **0 matches**
  - `grep -rnoE <runtime-pattern> data/hunter.db` → **0 matches**
  - `grep -rnoE <runtime-pattern> <this evaluator's evidence dir>` → **0 matches**
- (Note: an intermediate over-broad pattern matching the bare username prefixes produced false positives; the contract-correct full-token pattern — user + trailing digits — is the one above and returns 0 everywhere.)

### A11 — Evidence log — **PASS**
- `reports/qa/a18_accept.log` exists (17015 bytes) with the A18-R addendum (line 261+): it **corrects** the earlier unsound `A9: PASS` claim (coincidental port reuse) and documents the fix + lead re-verification. Its replay section (`HTTP/1.0 200 OK` + `vh_ssrf_canary_5e8a1c`) **matches my own live replay output** byte-for-byte on the decisive lines.

### A12 — Info rows — **PASS**
- Fresh `assess vulntarget` / `assess vulntarget-auth --idor` (both exit 0; `json=ran (endpoints=4 candidates=8 probes=34 findings=2)` — the D2 pins), then DB read:
  - `no-tls` → `'Info' | NULL | ''` (all 3 site keys)
  - `server-header-disclosure` → `'Info' | NULL | ''` (all 3 site keys)
- n/a render path (adjudicated unit-level proof): `proreport._finding_md` with `cvss_score=None` → line `**Severity:** Info (CVSS n/a)` — **present**; no `CVSS 0.0` in output; and `CVSS 0.0` count across the 8 fresh reports = 0 (A7).
- NO FINGERPRINTS gate on this target is expected S12 behavior (contract A12 NOTE), not a finding.

---

## 2. Generator claims vs observed (D1–D4)

| Claim | Observed | Verdict |
|---|---|---|
| **D1** single `derived_score(vector)` → official CVSS 3.1; no hand-written (score, vector) pairs | Fresh assess + DB read: **16/16 distinct stored scored vectors** (jsonxss 8.2 `UI:R/S:C`, lfi 8.2, ssrf 8.2, jsonsqli 9.1, sqli-admin 9.8, idor 8.1 carve-out, oredirect 6.1, xss 8.2×3, referrer 5.3, csp/clickjacking/x-content-type 4.3, sqli-login 9.8×2) all equal my independent CVSS-3.1 base recompute (±0.05). My reimplementation was validated against authoritative NVD/CNA scores first (`S:C/C:H/I:L/A:N → 8.2`; `S:C/C:L/I:L/A:N → 6.1`; plus 9.8/9.1/8.1/8.2 anchors) before use. Info rows: score NULL + vector '' (no fabricated CVSS). | **PASS** |
| **D2** rendering-context probe + zero-FP control + `MAX_PROBES 34` | Both directions verified live on fresh stores (§1 A5); `safecomment` → 0 findings in DB; view endpoint excluded from probing (`endpoints=4 candidates=8 probes=34` in fresh assess output); `POST /api/comment/view` → 405 pinned. | **PASS** |
| **D3** H1–H4 hygiene | H1 `HTTP/1.1 ?` = 0; H2 pinned sentence verbatim; H3 single marker + pointer line + 0× `(no body captured)`; H4 exactly one Target + one Date per report, 8/8. | **PASS** |
| **D4** re-pin only on documented lines | `git show 4bc7f10 -- tests/` diff limited to the D4-documented score/needle lines (7.5→8.2, lfi Critical 9.1→High 8.2, idor High→Medium for the non-critical row, 32→34 budget) plus the D2 hermetic-handler extension (comment store + raw view + escaped store + 405). `git show 51d6916 --stat` = **exactly 3 files**: `cve_hunter/bounty.py` (4 +/-), `cve_hunter/ssrf.py` (19 +/-), `reports/qa/a18_accept.log` (+27). No out-of-scope file touched by the fix. `injection.MAX_PROBES` untouched (24); only `jsonapi.MAX_PROBES` = 34 per the pinned change. | **PASS** |

**A18-R fix code audit (item-by-item):**
- (a) `ssrf.py:53` `CANARY_PORT = 18099`; `_Canary.start()` (`ssrf.py:82-95`) binds `127.0.0.1:18099` first, `except OSError:` → OS-free-port fallback (detection still runs) — **exactly as described**.
- (b) Scope: only `ssrf.py`, `bounty.py` (2-line wording: `127.0.0.1 free port` → `fixed 127.0.0.1 canary port`), `a18_accept.log` addendum. The SELF-CONTAINED REPLAY launcher (runtime port-file mechanism) intentionally unchanged — **confirmed, and my as-printed replay still works**.
- (c) A9 re-run: 4/4 identical, port 18099 both runs — **confirmed independently**.
- (d) Replay as-printed: `HTTP/1.0 200 OK` + `vh_ssrf_canary_5e8a1c` — **confirmed**.
- (e) Collision fallback: pre-bound 127.0.0.1:18099 in a throwaway script → `start()` returned **41827** (non-18099, detection path intact); after releasing the blocker → `start()` returned **18099**; lifecycle check: hit recorded (`GET /vh-ssrf-canary`, token served), `close()` released the port (subsequent `bind` with `SO_REUSEADDR` — which `http.server.HTTPServer` sets, `allow_reuse_address = True` — succeeds; the one probe failure was my probe socket omitting `SO_REUSEADDR`, i.e. TIME_WAIT residue from the test's own hit, not a held port). **Fallback exists and is sane.**

**Minor observation (not a defect):** in `ssrf.py:200` the finding *description* hard-codes `127.0.0.1:{CANARY_PORT}` (18099) even when the collision fallback actually used a different port (the evidence REQUEST line does carry the real port). This is the documented edge case (concurrent canaries on one host only) and does not affect any acceptance criterion; worth a one-line comment at most.

---

## 3. R1 finding closure

**R1's single FAIL — A9 SSRF canary-port non-determinism (`ssrf.py:78` bound `127.0.0.1:0`; R1's clean RUN1/RUN2: 35623 vs 46547, 5 divergent lines) — is FIXED and independently verified:**
1. Code: deterministic `CANARY_PORT = 18099` bound first; OS-free-port only as collision fallback (read the diff; unit-proved the fallback and the clean path).
2. Behavior: my own fresh-store RUN1/RUN2 (8091 restarted by PID between runs, store verified empty) → canary port **18099 in both runs** (5/5 occurrences each), and **4/4 .md byte-identical modulo the `_Report generated` footer** (raw diff of the ssrf pair: exactly one line, the footer).
3. No regression from the fix: replay launcher unchanged and still executable-as-printed (200 + token live); full suite 204/204; all A2–A7 needles intact; acceptance log's earlier unsound `A9: PASS` claim explicitly corrected by the A18-R addendum.

**Closure: FIXED — with evaluator-side evidence, not generator-side claims.**

---

## 4. 4-Axis scores (bar: each ≥ 9.0 for PASS)

### 1. Correctness vs contract (D1–D4 + A0–A12 incl. the A18-R fix) — **9.6/10**
All twelve acceptance items pass on fresh, evaluator-executed evidence: A0–A8, A10–A12 verified by my own command runs, and A9 — the sole R1 failure — now holds under the exact contract protocol (18099 in both runs; 4/4 byte-identical modulo footer). D1 holds under an independent CVSS-3.1 reimplementation whose formula I first validated against authoritative NVD/CNA scores (16/16 stored vectors match; Info rows carry no fabricated CVSS). D2's zero-FP control holds in both directions on fresh stores. The A18-R diff does exactly what it claims and nothing else. Deductions: the fallback-path description text still names 18099 in the collision edge case (documented, zero acceptance impact), and the fix's determinism depends on no concurrent 18099 holder on the host — an accepted, documented trade-off.

### 2. Evidence quality (every claim backed by reproduced output) — **9.5/10**
Every passing item in this report stands on a command I executed and output I captured (A0–A12, D1 recompute, both-direction A5 controls, as-printed replay, canary unit test). The D1 check is stronger than R1's: my reimplementation was cross-validated against authoritative NVD/CNA vector→score pairs before scoring the project's stored vectors (I caught and corrected my own initial formula error on the scope-changed branch — 5 false "mismatches" resolved to my bug, not the project's). The acceptance log's corrected A18-R addendum is consistent with, not merely repeated from, my independent results. Small deduction: the A10 check required one iteration (an over-broad intermediate pattern gave false positives; the contract-correct full-token pattern is the recorded one).

### 3. Scope / hygiene — **9.7/10**
`git show 51d6916 --stat` = exactly the three expected files (ssrf.py 19+/19-, bounty.py 2-line wording, a18_accept.log addendum); `git show 4bc7f10 -- tests/` confined to D4-documented lines; `injection.MAX_PROBES` untouched; A17 C1–C4 rendered pins all re-verified fresh (A6); frozen A13–A16 pins outside the documented re-pins untouched (full suite 204/204 green); working tree clean at acceptance (no modified implementation files). Replay launcher deliberately unchanged and still functional. Nothing out of scope in either commit.

### 4. Reproducibility (re-runnable from a clean target state) — **9.5/10**
I re-ran the entire acceptance surface from live targets: A9 fresh-store protocol end-to-end (PID-managed restarts, store-empty verification, RUN1/RUN2, diff), A6 renders, fresh assesses, the as-printed replay, and the full suite — all reproducible and convergent. The R1 non-convergence (port drift between clean runs) no longer reproduces: the port is now deterministic (18099) and byte-identity holds. The only residual flake-ability is the documented collision fallback (a concurrent 18099 holder forces a non-deterministic fallback port, and detection still succeeds) — an explicit, bounded, loopback-only edge case, not a default-path defect.

---

## VERDICT: **PASS**

All four axes ≥ 9.0 (9.6 / 9.5 / 9.7 / 9.5), each backed by evaluator-executed evidence. The R1 FAIL (A9 canary-port non-determinism) is closed: code fix verified in the diff, behavior verified by my own fresh-store protocol (18099 in both runs; 4/4 byte-identical modulo footer), replay verified executable-as-printed live, fallback verified sane, and no regressions anywhere (204/204 suite, all A2–A7 needles, D1 16/16, A10 clean, A12 correct).
