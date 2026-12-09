# Eval T5 — CLI / migration path (independent adversarial review)

Commit cb37ae6. Evaluator probes in /tmp/t5_eval_cli/ (probe_all.py, probe_chain2.py,
probe_t4.py, probe_aba2.py, probe_more.py, probe_uv.py). Repo source untouched.
Python: repo .venv (3.14.9). Baseline: repo's own T5 tests 15/15 pass.

## Probe results vs. task checklist

1. **v1 -> v5 full migration via real CLI (`python -m websec_test case`)** — PASS.
   Fresh v1 case DB; single `hunter-sync` migrated to user_version=5 and retained
   `cases-v1-*.db`, `cases-v2-*.db`, `cases-v3-*.db`, `cases-v4-*.db` backups,
   every one integrity_check=ok with the expected user_version (1/2/3/4). FK check clean.
2. **Failed migration leaves live DB at previous version** — FAIL (see F1/F2).
   Even with a corrupt/incomplete *source*, the live case DB is fully migrated to v5
   (all v5 tables created) and the command exits 1 with an uncaught traceback.
3. **T4 data coexists with hunter-sync** — PASS.
   `import` (v1->v4) then `hunter-sync` (v4->v5): both table sets coexist
   (report_import/finding_raw/proposal + source_snapshot/source_state/hunter_proposal),
   foreign_key_check=[], integrity ok.
4. **Concurrent hunter-sync (4 processes)** — PASS.
   4/4 rc=0, integrity ok, fk clean, 20 pending proposals (no duplicates for 20 distinct
   keys), snapshots = 4x20 (append-only history, expected).
5. **Exit codes** — inconsistent (see F3).
6. **Read-only source** — PASS. Writes through the same `mode=ro` URI are rejected
   ("attempt to write a readonly database"); source bytes unchanged after CLI sync.

## Findings

| # | file:line | severity | note |
|---|-----------|----------|------|
| F1 | websec_test/case_cli.py:157-183 | high | Migration commits are unconditional: `if version == 1: upgrade_evidence_schema; db.commit()` etc. Each upgrade is committed before the next step, and `sync_hunter` (hunter_import.py:117 `_validate_schema`) runs only AFTER all migrations commit. So a bad hunter source cannot stop the v1->v5 schema migration — the live DB is upgraded to v5 regardless, then the command fails. Task criterion 2 ("failed migration leaves live DB at previous version") is not met for source errors; only a failure *inside* a single `_upgrade` trial would roll back. |
| F2 | websec_test/hunter_import.py:25 + websec_test/case_cli.py:225 | medium | `HunterSourceError(RuntimeError)` is NOT in the CLI's caught tuple `(OSError, ValueError, LookupError, sqlite3.Error)` at case_cli.py:225. Every bad-source failure exits 1 with a full Python traceback instead of the CLI's clean `case database: ...` message. rc happens to match (1), but error UX is inconsistent with every other failure mode. Contract criterion 3 ("báo trạng thái") is met only via traceback. |
| F3 | websec_test/case_cli.py:154-155, 225-226 | medium | Exit-code inconsistency: `parser.error` paths (unsupported case schema, missing case) exit rc=2 with usage text; sqlite/OSError paths exit rc=1; HunterSourceError exits rc=1 with traceback. Three different failure presentations for the same class of user error. |
| F4 | websec_test/hunter_import.py:168-175 vs 140-142 | medium | Absence marking is scoped to the *current* source_instance only (keyed on sha256 of resolved path, hunter_import.py:76-77). If the source DB is replaced/moved (new path => new instance id), previously-seen rows silently become invisible-but-present: no absence event is ever recorded for the old instance, and source_state rows for the old instance are never marked absent. A->B->A history across *source replacements* is not preserved, only within one path identity. |
| F5 | websec_test/hunter_import.py:151-152 | low | Proposal gating condition `(changed or already_pending is None) and not already_pending` is redundant: `already_pending is None` and `not already_pending` are equivalent for a fetchone() row. Dead clause; harmless but suggests untested simplification. Behavior verified correct anyway (retry never double-queues; A-B-A re-appearance after resolution re-queues correctly). |
| F6 | websec_test/hunter_import.py:86-88 | low | `_validate_schema` checks key columns exist but ignores column *types* and extra/unknown columns. A source with `site INTEGER` would pass validation and be snapshotted with coerced-string keys ("1" vs 1 collisions possible via str() in hunter_import.py:100). Acceptable for the declared scope but weakens contract criterion 3's "schema lạ" detection. |
| F7 | websec_test/store.py:44-49 | info | `_upgrade` trial-migrates a snapshot then rolls it back; note the trial DB never gets `PRAGMA user_version` set to the *new* version, so a migration that validates user_version==old would falsely fail. Current migrations don't read user_version, so this is latent, not active. |
| F8 | websec_test/case_cli.py:134 | info | `syncing_hunter` is assigned and never used (line 135 inlines the check). Dead variable. |

## Verification notes
- probe1 (full migration): backups cases-v{1,2,3,4}-*.db all retained, all integrity ok, final uv=5, fk=[].
- probe_chain2/probe2: 3x bad-source runs all rc=1 with live DB at uv=5 (not "previous version");
  probe_uv confirms PRAGMA user_version IS transactional, so the leak is the CLI's commit sequencing, not sqlite.
- probe_t4: import then hunter-sync -> uv=5, both table sets, fk=[], integrity ok.
- probe4: 4 concurrent procs, all rc=0, 20 distinct pending proposals, integrity ok.
- probe5: missing case id rc=2; missing hunter db rc=1 (traceback); non-sqlite source rc=1;
  forged user_version=9 rc=2 (usage). Consistent-with-CLI question: mixed (F3).
- probe6: ro URI blocks UPDATE and INSERT; source file bytes unchanged after CLI sync.
- probe_aba2: A->B->A within one path: snapshots=2, absent event recorded at sync3,
  pending=1, no duplicate on retry. PASS.
- Repo tests: tests/test_case_hunter_import.py + tests/test_case_case.py 15/15 passed.

## Scores
- depth: 3 (migration/backups/retry/A-B-A all genuinely implemented and verified, but
  error-handling layer is shallow: uncaught exception, commit sequencing defeats rollback goal)
- functionality: 3 (criterion 2 of the contract — "failed migration leaves live DB at
  previous version" — is NOT met for the primary failure mode; criteria 1,3,4 met)
- code_quality: 3 (clean small modules, but dead code F5/F8, three inconsistent error
  presentations F3, validation laxness F6)

VERDICT: FAIL (functionality below threshold 4) — top findings F1, F2, F3, F4.