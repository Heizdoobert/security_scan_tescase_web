# Implementation Plan: A15 — IDOR / BOLA Detection (multi-session)

> **For agentic workers:** This plan feeds the MANDATORY three-agent harness (contract → independent contract review → generator → independent evaluator, bar 9/10 all four axes). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Detect IDOR/BOLA (CWE-639, OWASP A01) with two authenticated sessions: user B must not read user A's objects — and emit a replayable, both-sessions PoC in the bounty report.

**Architecture:** Reuse the A14 session layer, extended from one session per site to a keyed session registry `(site, profile)`. A new probe module `idor.py` discovers object references (path IDs and query IDs), fetches each reference as profile A (baseline), re-fetches as profile B, and compares normalized content signatures — a match (or B getting A's data) is a finding with BOTH request/response pairs as PoC. A negative-control endpoint on the test target proves zero false positives.

**Tech Stack:** Python 3.11+ stdlib only (urllib, re, hashlib, html), pytest; venv `.venv`; local model only.

**Spec:** This document + `contracts/s14.md` (session layer being extended) + A14 target shape in `contracts/s14.md` (pinned endpoints to preserve).

## Global Constraints
- stdlib only, zero new runtime deps; no new CLI top-level commands beyond the `auth` profile flags and `assess --idor`
- detection-only: no data exfiltration beyond what the app itself returns; bounded probes (≤20 object references, ≤2 requests per reference, 128 KiB body cap)
- credentials NEVER in stdout/stderr/reports/audit; every CLI action writes an audit_log row (columns: id, ts, action, target, result, detail)
- no tracebacks on any failure path; exit codes: 0 ok / 1 failure / 2 bad-arg
- T-8091 (A13 target) untouched and not restarted; A14 live acceptance (A1–A10 of contracts/s14.md) must stay green
- findings deterministic: fixed probe set, fixed order (sorted references), no randomness

## Architecture Decisions
- **Two named profiles per site** (`--profile alice|bob`, default `primary`): `auth add` gains `--profile` (repeatable per site); one profile = A14 behaviour unchanged (regression-safe).
- **Session registry** `session.py`: `get_session(site, profile)` keyed store; existing one-session callers get `profile='primary'` transparently.
- **IDOR is a separate probe family** (like `injection`), gated by the same permission matrix: runs only under permission `full` AND `--idor` AND ≥2 profiles; otherwise skipped with a one-line note (never an error).
- **Signature comparison**: SHA-256 over the response body with volatile tokens stripped (timestamps, CSRF tokens, session values, `<meta>`, `<?xml` prolog) — a stable match means B received A's object.
- **Severity heuristic (deterministic)**: finding is Critical if the endpoint path matches `(invoice|profile|private|admin|account|payment|document|order|api/v\d/)` else High. CWE-639, OWASP A01.

## File Structure
| File | Responsibility | New? |
|---|---|---|
| `cve_hunter/session.py` | session registry (site,profile)→jar; login per profile | modify |
| `cve_hunter/sites.py` | multi-profile storage in sites.json (dict profile→spec) | modify |
| `cve_hunter/cli.py` | `auth add --profile`, `auth show [--profile]`, `assess --idor` | modify |
| `cve_hunter/assess.py` | run IDOR family when eligible; fail-closed on any profile login failure | modify |
| `cve_hunter/idor.py` | object-ref discovery, dual-session probes, signature compare, findings | **new** |
| `cve_hunter/bounty.py` | render IDOR findings (both-sessions PoC, A01/CWE-639 claims) | modify |
| `cve_hunter/injection.py` | unchanged (reference for probe style/limits) | read-only |
| `tests/test_s15.py` | 12+ tests: hermetic two-account server + live assertions | **new** |
| `scratch vuln_target.py` | IDOR area: `/invoices/<id>` vulnerable + `/private/<id>` negative control | outside repo |

## Task List

### Phase 1: Multi-session foundation

- [ ] **Task 1: Profile registry + multi-profile storage (M)**
  **Description:** `session.py` session registry keyed `(site, profile)`; `sites.py` stores `auth: {profiles: {name: {login_url, user_field, pass_field, csrf_field?, user, pass}}}` while keeping the A14 single-profile shape readable (one-profile sites keep working byte-identically).
  **Acceptance:** `auth add --profile alice|bob` both stored; `auth show` masks user+pass per profile; A14 `auth show` output unchanged for one-profile sites; test: two profiles coexist on one site.
  **Files:** `cve_hunter/session.py`, `cve_hunter/sites.py`, `cve_hunter/cli.py`, `tests/test_s15.py`
  **Depends on:** none · **Size:** M

- [ ] **Task 2: Dual-session assess plumbing (S→M)**
  **Description:** `assess.py` logs in ALL eligible profiles before probes; any profile login fails → exit 1 `login failed: <profile>: <reason>`, zero findings (fail-closed, A14 semantics generalized); `--idor` flag parsed; IDOR family skipped (one line, exit 0) when <2 profiles or permission != full.
  **Acceptance:** A14 A5/A8 behaviours unchanged for one-profile sites; two-profile site with one bad credential → exit 1, 0 findings, both audit rows (`result='ok'` + `result='failed'`), no credentials in any column.
  **Files:** `cve_hunter/assess.py`, `cve_hunter/cli.py`, `tests/test_s15.py`
  **Depends on:** Task 1

### Phase 2: IDOR detection

- [ ] **Task 3: Object-reference discovery (M)**
  **Description:** `idor.py:discover_refs(site, session)` — collect candidate object refs from the pages/links/forms already discovered: path pattern `/<word>/(<int>)` and query `?<param>=<int>`; dedupe; sort; cap 20.
  **Acceptance:** unit test against pinned fixture pages yields the exact expected ref set (deterministic order).
  **Files:** `cve_hunter/idor.py`, `tests/test_s15.py`
  **Depends on:** Task 1

- [ ] **Task 4: Dual-session probe + signature verdict (L→M, core risk task)**
  **Description:** `idor.py:run_idor(site, sessions, refs)` — for each ref: A fetch (record status+body), B fetch same ref; verdict IDOR iff B got 200 AND signature(B) == signature(A) (volatile-stripped SHA-256) — OR B's body contains A-only data markers when signatures differ (looser path off by default, documented). Finding: check_id `idor-<ep>-<refname>`, CWE-639, A01, severity per the pinned heuristic, evidence = BOTH request/response pairs with their session cookies.
  **Acceptance:** vulnerable endpoint reported exactly once; negative-control endpoint NEVER reported (this is the zero-FP gate); bounded: total requests ≤ 2×refs, each ≤128 KiB; PoC evidence contains both distinct cookies.
  **Files:** `cve_hunter/idor.py`, `tests/test_s15.py`
  **Depends on:** Task 2, Task 3

### Phase 3: Reporting + acceptance

- [ ] **Task 5: Bounty rendering for IDOR (M)**
  **Description:** `bounty.py` renders `idor-*` findings: impact (CWE-639/A01, session-conditional — both member sessions, as provided by site owner), steps (login A → note object → login B → request A's object → A's data returned), exact request/response for BOTH sessions, replayable curl per session, remediation (object-level authorization check with code example, fenced), session-conditional scope/dedup/disclosure claims (A14-R2 pattern — derived, not hardcoded).
  **Acceptance:** report contains both cookies, neither profile's password, A01 + CWE-639 + severity per heuristic; public/one-session reports byte-identical to A14 output (regression test).
  **Files:** `cve_hunter/bounty.py`, `tests/test_s15.py`
  **Depends on:** Task 4

- [ ] **Task 6: Target IDOR area + full acceptance A1–A10 (M)**
  **Description:** Extend scratch `vuln_target.py`: accounts alice/alice123 (owns `/invoices/101`) and bob/bob123 (owns `/invoices/202`); `/invoices/<id>` returns the OWNER's data regardless of which session asks (the vulnerability); `/private/<id>` correctly 403s for non-owner (negative control); home page links both. Then run the acceptance block (below) TWICE in a row.
  **Acceptance:** A1–A10 both passes green; A14 acceptance still green (regression).
  **Files:** scratch target (outside repo), `tests/test_s15.py`, acceptance script
  **Depends on:** Task 5

## Checkpoints
- [ ] **After Phase 1:** A14 suite green (133), one-profile sites byte-identical
- [ ] **After Phase 2:** zero-FP gate green on the negative control; request budget enforced by test
- [ ] **After Phase 3:** A1–A15 + A14 acceptance green twice; evaluator-ready

## Acceptance (A1–A10, to be carried into contracts/s15.md)
- **A1** `pytest tests/test_s15.py -q` → exit 0, all passed
- **A2** `pytest -q` (8 min) → exit 0, 0 failed (A13/A14 suites included)
- **A3** T-8092 extended: login alice & bob both succeed (distinct cookies); `GET /invoices/101` as bob → 200 containing alice's data (vuln live); `GET /private/101` as bob → 403 (control live); T-8091 unchanged
- **A4** `auth add --profile alice` + `--profile bob` (vulntarget-auth, 8092) → exit 0 each (re-run → 1 'duplicate'); `auth show` masks BOTH profiles, zero raw credentials in output
- **A5** `assess vulntarget-auth --idor` → exit 0; stored findings INCLUDE `idor-invoices` (CWE-639, A01, Critical or High per pinned heuristic) with BOTH sessions' request/response in evidence; audit rows: 2× `auth_login ok` + `idor_run ok`, no credential values; ZERO findings on `/private` (negative control)
- **A6** `assess vulntarget-auth --no-auth` → exit 0, ZERO idor findings (gate real)
- **A7** `bounty vulntarget-auth --check idor-invoices` → exit 0; .md + .html written; both session cookies present in the PoC; NEITHER profile's password present; A01 + CWE-639 + severity; session-conditional claims (both sessions, member-area endpoint derived)
- **A8** fail-closed: bob profile with wrong password (site on 8093, profiles alice-correct/bob-wrong) → `assess --idor` exit EXACTLY 1, 'login failed', zero idor findings, audit `result='failed'` row
- **A9** credential hygiene: 0 hits for `alice123`/`bob123` in audit_log (target/result/detail), reports/<today>/, and child-process stdout+stderr
- **A10** commit includes `contracts/s15.md` + all in-scope files; `git status --short` empty after commit

## Risks and Mitigations
| Risk | Impact | Mitigation |
|---|---|---|
| False positive (volatile body content ≠ signature) | High (trust killer) | volatile-strip normalization + negative-control endpoint as a PINNED acceptance (A5) |
| A14 regression (one-profile sites) | High | regression tests asserting byte-identical A14 outputs; A2 full suite |
| Request budget blowup on large sites | Med | hard caps (20 refs, 2 req/ref, 128 KiB) asserted by test |
| Two-profile sites on real apps with shared sessions (LB affinity) | Med (real-world) | documented limitation in report methodology; verdict requires signature match, not just 200 |
| Discovery misses non-numeric refs (UUID) | Med (recall) | OUT of A15 scope (pinned: numeric refs only); noted as A16 candidate |

## Open Questions (for the approval gate)
1. Severity heuristic pinned as above (Critical on sensitive-path match)? — recommended YES (deterministic, testable)
2. Keep `--idor` explicit (opt-in) or auto-run when ≥2 profiles? — recommended **opt-in** (fail-closed default, budget control)
3. UUID/GUID object refs: OUT this sprint (numeric only) — recommended YES (scope discipline)
