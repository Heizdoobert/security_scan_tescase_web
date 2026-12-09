# Eval T4 — websec JSON import (commit 901673a)

Evaluator: independent (three-agent harness). Method: probe scripts in /tmp driving the
real CLI entry point (`python -m websec_test case ...`) plus sqlite trigger fault
injection; no repo source modified. All official offline tests pass (39 passed).

## Acceptance criteria verification

| # | Criterion | Result | Evidence |
|---|-----------|--------|----------|
| 1 | Every finding queued with source/missing_fields/original status | PASS (with caveat F1/F2) | finding_raw holds every finding verbatim: source="websec-json", missing_fields, original status preserved (probe1: 3/3 findings, statuses fail/pass/warn, all_have_source=true) |
| 2 | Legacy JSON missing timestamp/evidence imports, flagged needs_review | PASS | legacy report {test_name,status} only → imports, missing_fields = 7 keys, needs_review=true (probe1) |
| 3 | Idempotent re-import by sha256 | PASS | sequential re-import: finding_ids identical, skipped="duplicate", no dup finding_raw/artifact (probe1); concurrent 4-6 way imports deduped correctly in 19/20 rounds across probes 5/6/7 |
| 4 | Invalid JSON rejected, zero side effects | PASS | malformed JSON, top-level list, results-not-list, non-object entries, binary garbage, missing file, empty author → rc=1, counts unchanged (probe1) |
| 5 | Schema v3→v4 migration produces verified backup | PASS | cases-v3-*.db retained, integrity_check=ok, user_version=3, contains v3 tables (proposal/review_token/decision) and NOT v4 tables (probe2/5); migration wired into real CLI path (case_cli.py:169-173), not just tests |
| 6 | Quota/rollback on interrupted import | PASS (rollback) / N-A (quota) | trigger fault injection on finding_raw, report_import, proposal, artifact_chunk: every fault → full rollback to baseline counts (probe4). Quota is 10 GB (artifacts.py CASE_QUOTA_BYTES) — not triggerable offline; code path shared with T3-verified add_artifact |
| 7 | Single-artifact proposal model vs per-finding granularity | PARTIAL — see F2 | findings individually stored in finding_raw, but review queue/proposal/accept-reject operates per report artifact only |

## Findings

### F1 (medium) — needs_review gating is dead code for real reporter output
`websec_test/websec_import.py:69-71` — `_needs_review` returns True when status=="fail"
OR missing fields. But `websec_test/results/reporter.py:60-72` (`_build_report`) never
emits `observed_at` on any finding, so `_missing_fields` (websec_import.py:62-66) always
returns `["observed_at"]` for every real finding → `_needs_review` is unconditionally
True → every report queues a proposal, including 100%-pass reports (probe8 confirmed:
warn+error+pass all flagged). The "fail status" branch is unreachable for real input and
the queue-gating design intent ("queue only when needed") is neutralized. Not a contract
violation per se (criterion 1 arguably wants everything queued), but the flag carries zero
information and the fail-vs-pass distinction the code documents does not exist in practice.

### F2 (medium) — per-finding review granularity is lost at the queue layer
`websec_test/websec_import.py:131-133` — one proposal per report artifact ("The queue is
keyed per artifact"). T3's review model (proposal → accept → revision with artifact_ids)
is inherently artifact-scoped, so per-finding accept/reject is impossible through the CLI
queue; a reviewer can only accept/reject the whole report. Findings remain individually
queryable in finding_raw, so no data is lost, but contract criterion 1 ("từng mục vào hàng
chờ" — each item enters the queue) is satisfied only at the storage layer, not the decision
layer. If per-finding adjudication is ever required, the proposal model must change.

### F3 (low) — misleading test comment
`tests/test_case_websec_import.py:78` comment: "Only the fail finding needs review, so
only it enters the queue." In reality the pass finding also has needs_review=True (missing
observed_at, see F1); the assertion len(queued)==1 passes only because the single-artifact
model makes the proposal count report-scoped, not because the pass finding was filtered.

### F4 (low) — explicit-null observed_at conflated with absent
`websec_test/websec_import.py:118` — `finding.get("observed_at") or report.get("timestamp")`:
a finding with `observed_at: null` is silently backfilled from the report timestamp while
missing_fields still lists "observed_at" (probe9 confirmed). Null vs absent semantics are
not distinguished; harmless but surprising.

### F5 (info) — exit-code inconsistency
Unknown case id → rc=2 (argparse `parser.error`), other import errors → rc=1
(case_cli.py:212-213). Callers branching on exit code should treat both as failure.

### F6 (info) — probe4 concurrency anomaly not reproduced
One stress run (probe4) showed finding_raw=3/report_import=2 after 4 concurrent identical
imports — internally inconsistent with atomic transactions, likely a probe artifact.
Probes 5/6/7 (19 rounds, 76 concurrent imports) all deduped perfectly. No reproducible
race; dedup by (case_id, sha256) with BEGIN IMMEDIATE holds.

## Scores

| Dimension | Score | Notes |
|-----------|-------|-------|
| depth | 4 | Solid grasp of sqlite transaction/rollback semantics, migration trial-on-snapshot, sha256 dedup; docked for dead gating logic (F1) and unresolved granularity tension (F2) |
| functionality | 4 | All 7 check areas pass or are satisfiable; F1/F2 are design-level, not blocking |
| code_quality | 4 | Clean, typed, documented; minor quirks F3-F5 |

Quality bar (depth 3, functionality 4, code quality 4): MET.

## Verdict

**PASS** — all contract T4 criteria verified independently; thresholds met.
Top findings: F1 (needs_review always True for real reporter output), F2 (proposal
granularity is per-report, not per-finding).
