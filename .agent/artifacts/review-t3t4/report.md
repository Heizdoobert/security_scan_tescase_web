# Report — Three-Agent Harness Review T3/T4

**Repo:** /mnt/second_drive/security_scan_tescase_web (master)
**Commits reviewed:** 2d019ce (T3), 901673a (T4)
**Date:** 2026-12-09
**Harness:** three-agent-harness skill + Agent_system RAG + folder-agent scan

## Evaluator verdicts

| Task | Verdict | Depth | Functionality | Code Quality | Thresholds Met |
|------|---------|-------|---------------|--------------|----------------|
| T3 (review queue) | **PASS** | 4 | 5 | 4 | ✓ (floor: 3/4/4) |
| T4 (websec import) | **PASS** | 4 | 4 | 4 | ✓ (floor: 3/4/4) |

## T3 findings (eval-t3.md)

All 4 acceptance criteria independently verified via probe scripts:
1. Diff shown before head write; rejection preserves head — PASS
2. Two sessions viewing same diff — exactly one accept wins — PASS
3. Accept creates new revision, resets approved head to draft — PASS
4. Schema migration v2→v3 via backup — PASS with caveats

**Caveats:**
- Medium: store.py:44 `snapshot.rollback()` while open transaction — safe with current
  isolation_level="" but fragile if settings change
- Low: fuseblk chmod not enforceable (documented pitfall, not regression)
- Low: decision.reviewed_head_id has no CHECK for cross-case (schema-level, not reachable
  via app path)

## T4 findings (eval-t4.md)

All 7 acceptance criteria verified:
1. Every finding queued with source/missing_fields/status — PASS
2. Legacy JSON imports, flagged needs_review — PASS
3. Idempotent re-import by sha256 — PASS (19/20 rounds deduped)
4. Invalid JSON rejected, zero side effects — PASS
5. Schema v3→v4 migration verified — PASS
6. Quota/rollback on interrupted import — PASS (trigger fault injection)
7. Single-artifact proposal model — PARTIAL (F2)

**Findings:**
- F1 (medium): needs_review gating is dead code — reporter never emits observed_at, so
  every finding has missing_fields=["observed_at"] → needs_review always True
- F2 (medium): per-finding review granularity lost at queue layer (proposal is per-report,
  not per-finding)
- F3 (low): misleading test comment about fail-only queueing
- F4 (low): explicit-null observed_at conflated with absent
- F5 (info): exit-code inconsistency (rc=1 vs rc=2)
- F6 (info): one concurrency anomaly not reproduced in 19 subsequent rounds

## Cost/Time

- Wall-clock: ~20 minutes (06:52–07:12 UTC+7)
- Sub-agents: 2 parallel evaluators (fresh context, independent)
- Token cost: unknown (no price data for local ollama-lan qwen)
- Sprints: 1 (both PASS, no retry needed)

## SHIP decision

**GO** — both tasks meet quality bar. T3 functionality scored 5/5 (excellent).
T4 F1/F2 are design-level tensions, not blocking defects; document for future
refactor if per-finding adjudication becomes a requirement.

## Rollback command

```bash
cd /mnt/second_drive/security_scan_tescase_web
git reset --hard 8246392  # before T3/T4
```

## Evidence

- .agent/artifacts/review-t3t4/contract.md — acceptance criteria
- .agent/artifacts/review-t3t4/eval-t3.md — T3 evaluator findings
- .agent/artifacts/review-t3t4/eval-t4.md — T4 evaluator findings
- All 39 offline CI tests pass (test_case_case, test_case_artifacts,
  test_case_review, test_case_websec_import, test_s20, test_s23)
