# Eval T3 — adversarial review of commit 2d019ce (review queue)

Evaluator: independent (three-agent harness). Probes written in /tmp/t3_probe1.py, /tmp/t3_probe2.py, /tmp/t3_probe3.py; no repo source modified.

## Acceptance criteria — independent verification

1. **Diff shown before head write; rejection preserves head** — PASS.
   CLI `review diff` returns before/after state + token (websec_test/review.py:112-134); `decide` with `accept=False` writes no revision and head is unchanged (websec_test/review.py:152-164). Probe: CLI history shows head revision untouched after reject; repo test test_case_review.py:92 confirms.

2. **Two sessions viewing same diff — only one accept wins** — PASS.
   Two-process race on the same token: exactly one process exits 0, the other gets "stale or invalid review token" (review.py:143-147 compares stored head_revision_id + queue_generation against live head; token rows are deleted per-case at review.py:173). Same-case concurrent accept in-process: 1 accept, 1 rejection. Cross-case token and wrong-proposal token both rejected (token lookup binds token+case_id+proposal_id, review.py:143-144).

3. **Accept creates new revision, resets approved head to draft** — PASS.
   Accept appends revision with status='draft', parent_id=old head (review.py:160-164); old head row is immutable (no UPDATE of status), so an 'approved' head stays 'approved' historically and the new head starts as 'draft' (test_case_review.py:121-135). CLI end-to-end: user_version 1→3 through the real app path (case_cli.py:159-168), head moves, history=2 revisions.

4. **Tests green** — PASS. All contract-named suites pass: test_case_review 5/5, test_case_case 9/9, test_case_artifacts 5/5, test_s20 8/8, test_s23 8/8, test_case_websec_import 4/4.

5. **Schema migration v2→v3 via backup** — PASS with caveats.
   store._upgrade (store.py:27-50): snapshot→integrity_check→FK check→migrate-on-snapshot→rollback→retain as cases-v{old}-*.db→migrate live→set user_version. Probed: failed migration propagates, user_version unchanged, backups retained (cases-v1-*.db, cases-v2-*.db present). Idempotent re-run safe (CREATE IF NOT EXISTS + column guards, review.py:19-38).
   **Caveat (Medium):** store.py:44 `snapshot.rollback()` is issued while an open transaction exists — safe here because python's implicit-BEGIN does not emit `BEGIN` (sqlite3 default isolation_level=""), so executescript() is not involved; but the pattern is fragile if isolation settings ever change.
   **Caveat (Low):** on fuseblk (/mnt/second_drive), chmod-based privacy checks (case_cli.py:17-26) are not enforceable — documented pitfall, not a T3 regression.

6. **Concurrency/locking** — PASS. CLI opens rw with `BEGIN IMMEDIATE` (case_cli.py:136); default 5s busy timeout absorbs two-process races; exactly-one-winner verified under 2-process and 2-thread races. Migration commit between BEGIN blocks (case_cli.py:161-173) is atomic per step; a crash mid-chain leaves a consistent lower version that re-migrates on next run.

7. **Silent data loss / FK bypass** — no bypass found through the app path.
   FK enforcement verified: proposal insert with nonexistent casefile blocked (FOREIGN KEY constraint failed). review.py re-checks case ownership in SQL (review.py:86-89, 114-118) independent of FK pragmas.
   **Finding (Low):** `decision.reviewed_head_id` has no CHECK that the head belongs to the same case as `case_id`; a raw-SQL writer could insert a cross-case decision row (schema-level, not reachable via review.decide which always reads head from the same case, review.py:142). Defense-in-depth gap only.

## Scores

| axis | score | note |
|---|---|---|
| depth | 4 | generation counter + head-binding + per-case token invalidation is a correct optimistic-concurrency design; legacy-artifact backfill (review.py:58-60) is a nice touch |
| functionality | 5 | all 4 T3 acceptance criteria independently verified end-to-end through the real CLI |
| code_quality | 4 | clean, defensive, typed; minor: decide() re-reads head after token check (TOCTOU-safe only due to IMMEDIATE), history orders by ISO string not rowid |

## Verdict: PASS (T3)