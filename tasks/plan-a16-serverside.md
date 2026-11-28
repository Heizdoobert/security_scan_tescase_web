# Implementation Plan: A16 — SSRF / LFI / Open-Redirect Detection

> **For agentic workers:** Feeds the MANDATORY three-agent harness (contract → independent contract review → generator → independent evaluator, bar 9/10 all four axes). Steps use checkbox syntax for tracking.

**Goal:** Detect three high-value server-side classes with deterministic, replayable PoCs: **LFI** (CWE-22, content+error markers), **SSRF** (CWE-918, loopback canary listener + marker reflection), **Open Redirect** (CWE-601, Location-header proof) — each with a pinned negative control proving zero false positives.

**Architecture:** Three new probe modules following the `injection.py`/`idor.py` family pattern, gated by permission `full` (exploit-probe family, stateless or authed). SSRF proof uses a scanner-started loopback listener (works for 127.0.0.1 targets — documented limitation for external targets). LFI/OR are pure request/response marker checks.

**Tech Stack:** Python 3.11+ stdlib only (urllib, re, http.server, hashlib), pytest; local model only.

**Spec:** this document + `contracts/s14.md`/`contracts/s15.md` conventions (audit pins, credential hygiene, session-conditional claims, zero-FP gates).

## Global Constraints
- stdlib only, zero new runtime deps; no new top-level CLI commands (extends `assess` + `bounty`)
- detection-only, bounded: ≤8 probes per endpoint per class; 128 KiB body cap; SSRF listener on loopback only (127.0.0.1), auto-closed, max 1 hit recorded before closing
- credentials never in stdout/stderr/reports/audit; A15 auth flow untouched and green
- exit codes 0/1/2; no tracebacks; fail-closed under permission `safe` (these classes run only under `full`, like injection)
- precision > recall: every class has a PINNED negative control endpoint that must NEVER be reported (auto-FAIL gate)
- T-8091 (A13) untouched; A14/A15 live areas on 8092 stay live (regression)

## Architecture Decisions
- **One module per class**: `cve_hunter/lfi.py`, `cve_hunter/oredirect.py`, `cve_hunter/ssrf.py` (family pattern; each ≤~180 lines).
- **LFI verdict (deterministic):** probe param with traversal payloads (pinned list, ≤6: e.g. `....//....//....//etc/passwd`, `..%2f..%2f..%2f..%2fetc%2fpasswd`, `../../../../../../etc/passwd`); finding iff response (2xx) contains the pinned marker `root:` followed by a passwd-line shape (`root:.*:0:0:` regex) — OR 5xx/4xx body matches a pinned error marker (`No such file or directory` containing the payload's basename) — the marker path is primary; error path Secondary flag in evidence. Evidence: request + the marker line ONLY (never the whole file).
- **SSRF verdict (deterministic, strongest class):** scanner starts `127.0.0.1:<free loopback port>` canary listener (http.server, returns pinned token `vh_ssrf_canary_5e8a1c` + records first request line+UA); probe url-ish params (`url|target|dest|fetch|callback|redirect` values) with `http://127.0.0.1:<port>/vh-ssrf-canary`; finding iff (a) listener recorded a hit AND (b) the app response reflects the token OR status indicates fetch — (a) alone is sufficient for the finding, (b) strengthens evidence; listener closes after 1 hit or 3s timeout. PoC: the listener's recorded request + the token.
- **Open-Redirect verdict (deterministic):** probe url-ish params with pinned external `http://evil.example/` (never actually fetched — we do not follow redirects); finding iff final `Location` header (after ≤3 redirects, not following) starts with the pinned external origin. Evidence: request + exact Location header.
- **Severity (pinned, deterministic):** LFI Critical 9.1 (passwd marker) / High 7.5 (error-marker only); SSRF High 7.5; Open-Redirect Medium 6.1. CWE: 22 / 918 / 601. OWASP: A03 / A10 / A05.
- **check_id:** `lfi-<ep>-<param>`, `ssrf-<ep>-<param>`, `oredir-<ep>-<param>` (same `kind-ep-slug` convention as injection.py:348).
- **Bounty rendering:** per-class PoC sections (SSRF: listener-observed request + token; LFI: request + marker line; OR: request + Location); session-conditional claims derived (A14-R2 pattern); remediation code example per class (fenced md / `<pre>` html); zero credentials.
- **OUT (honest scope):** DOM SSRF, external OOB callbacks, blind SSRF (non-HTTP protocols: DNS/gopher), RCE via LFI (php://filter read-back only noted, not executed), redirect chains beyond 3, GraphQL, race, session fixation, file upload.

## File Structure
| File | Responsibility | New? |
|---|---|---|
| `cve_hunter/lfi.py` | LFI payloads + verdict + finding | **new** |
| `cve_hunter/ssrf.py` | canary listener + verdict + finding | **new** |
| `cve_hunter/oredirect.py` | Location verdict + finding | **new** |
| `cve_hunter/assess.py` | run the 3 families under permission `full` | modify |
| `cve_hunter/bounty.py` | render the 3 classes (PoC + claims + remediation) | modify |
| `cve_hunter/injection.py` | unchanged (param-discovery reuse) | read-only |
| `tests/test_s16.py` | ≥12 tests: 3 vuln + 3 control hermetic server | **new** |
| `scratch vuln_target.py` | A16 area: /view.php (LFI vuln), /redirect.php (OR vuln), /fetch.php (SSRF vuln) + 3 controls + canary listener | outside repo |

## Task List

- [ ] **Task 1: lfi.py + target LFI area (M)** — payload list pinned, verdict (passwd-marker primary, error-marker secondary), finding shape, control endpoint 400 → never reported; tests: vuln → finding, control → none, marker-only-in-evidence (no full /etc/passwd), bounded ≤6 probes. **Depends:** none
- [ ] **Task 2: ssrf.py + canary listener (M)** — loopback listener lifecycle (free port, auto-close, 1-hit cap), verdict, PoC = observed request + token, control 403 → never reported, listener cleanup test (port released), no-hit case → none. **Depends:** none
- [ ] **Task 3: oredirect.py (S)** — Location verdict (≤3 redirects, no follow), pinned external origin, control 403 → none; relative Location → none (precision). **Depends:** none
- [ ] **Task 4: assess integration (S→M)** — 3 families under permission `full` (authed or stateless), `safe` skips with one-line note; audit rows `lfi_run`/`ssrf_run`/`oredir_run` result='ok'; deterministic order; A15 areas coexist on 8092 (INCLUDE semantics). **Depends:** T1–T3
- [ ] **Task 5: bounty rendering (M)** — per-class PoC/claims/remediation; session-conditional claims derived; regression: A14/A15 reports byte-identical; md+html pinned needles. **Depends:** T4
- [ ] **Task 6: target extension + full acceptance (M)** — 8092 A16 area + canary listener target + 3 controls; A1–A10 acceptance twice; A15 live regression (idor-invoices still found). **Depends:** T5

## Checkpoints
- [ ] After T1–T3: each class green against its own hermetic server (vuln + control)
- [ ] After T4: A15 suite (test_s15 22 tests) still green; 8092 mixed findings (A14 + A15 + A16) coexist
- [ ] After T6: A1–A10 green twice; 3× negative-control gates clean; evaluator-ready

## Acceptance (A1–A10, to be carried into contracts/s16.md)
- **A1** `pytest tests/test_s16.py -q` → 0 failed
- **A2** `pytest -q` (10 min) → 0 failed (A13+A14+A15+A16 suites)
- **A3** live: LFI vuln returns `root:...:0:0:` marker; LFI control → 400 'invalid page'; OR vuln → 302 `Location: http://evil.example/`; OR control → 403; SSRF: canary listener gets hit, app response reflects `vh_ssrf_canary_5e8a1c`; SSRF control → 403
- **A4** `assess vulntarget-auth` (full, 8092) → exit 0; findings INCLUDE `lfi-view`, `ssrf-fetch`, `oredir-redirect` (CWE-22/918/601, pinned severities); ZERO findings on the 3 controls (`lfi-viewsafe`/`ssrf-fetchsafe`/`oredir-redirectsafe` absent) — **3× zero-FP gate**
- **A5** `bounty --check ssrf-fetch` → exit 0; md+html; canary token + listener-observed request present; CWE-918 + A10; no credentials
- **A6** `bounty --check lfi-view` AND `--check oredir-redirect` → exit 0 each; LFI: marker line in evidence, NOT the full passwd file; OR: exact Location header; CWE-22/A03, CWE-601/A05
- **A7** determinism: assess re-run → same check_id set (no new FPs, no flakes); audit rows per class
- **A8** A15 live regression: `idor-invoices` still in findings for the same run (mixed app coexists); `test_s15.py` green (A2 covers)
- **A9** credential hygiene: 0 hits for `alice123`/`bob123`/`admin123` in audit_log + reports/<today>/ + child-process output
- **A10** commit includes `contracts/s16.md` + `tasks/plan-a16-*.md` + all in-scope files; clean tree after; evaluator artifact `reports/qa/s16.md` committed at delivery (A14/A15 precedent)

## Risks and Mitigations
| Risk | Impact | Mitigation |
|---|---|---|
| LFI FP (app legitimately contains 'root:0:0' text) | High | marker requires the full passwd-line regex `root:.*:0:0:` — not bare 'root:'; pinned control proves zero-FP; error-marker path flagged Secondary |
| SSRF listener port clash / leak | Med | free-port via bind-test (socket SO_REUSEADDR off), auto-close ≤3s, 1-hit cap, loopback-only bind; cleanup test asserts port released |
| SSRF on external targets (no loopback reach) | Med (real-world) | documented limitation in report methodology; OUT: OOB callback service (A17 candidate) |
| Redirect following side effects | Med | never follow redirects; Location header only; ≤3 hop analysis on the header chain the app itself declares |
| A15 regression on 8092 (mixed app) | High | A8 acceptance pin + test_s15 green + A14/A15 reports byte-identical test |
| canary token in a report looks like a secret | Low | pinned non-secret canary constant; documented as scanner-generated |

## Open Questions (for the approval gate)
1. Run the 3 families auto under permission `full` (like injection) vs new `--serverside` flag? — recommended **auto under `full`** (consistent with injection gate; `safe` sites untouched)
2. LFI error-marker path (Secondary) in scope this sprint? — recommended **YES** (cheap, real-world signal; flagged Secondary so it never inflates severity)
3. SSRF canary: loopback-only (local targets) — OUT external OOB? — recommended **YES loopback-only** (our targets are 127.0.0.1; OOB infra = A17)
