# T5 Evaluation — hunter source reconciliation (commit cb37ae6)

Evaluator: independent (three-agent harness). Probes in /tmp/t5_eval/ (probe1..probe11),
repo source unmodified. All 45 offline CI tests pass (verified).

## Acceptance criteria

| # | Criterion | Result |
|---|-----------|--------|
| 1 | One consistent source read transaction | **PASS** — probe1/probe11: concurrent writer thread (INSERT OR REPLACE + DELETE, 4KB payloads, WAL + rollback modes) during 5–10 sync rounds produced 0 torn reads, 0 corrupt raw_json, 0 sync errors. `mode=ro` + explicit BEGIN gives a real snapshot. |
| 2 | A→B→A history, duplicate logical keys | **PASS** — probe2/probe6: delete→sync→restore→sync records absent_events=1 on the B read, source_snapshot keeps both A reads (count=2 per key), source_state present returns to 1. Two distinct logical keys each counted once. |
| 3 | Missing source / unknown schema raise cleanly | **PARTIAL** — probe3/probe9g: both raise HunterSourceError, case DB unchanged, source never written (mtime + content verified, probe5c/8e). BUT see F1/F6: HunterSourceError is not in the CLI's caught-exception tuple, so the real CLI path dumps a Python traceback instead of the clean `case database: <error>` message used for every other failure. |
| 4 | Tests pass | **PASS** — 15/15 in the two T5 test files; 45/45 across the full offline CI set. |

## Findings

### F1 — HIGH: resolved-proposal resurrection crashes every subsequent sync (deadlock)
`websec_test/hunter_import.py:49-59` (UNIQUE constraint) + `:145-152` (queue gate).
`hunter_proposal` has `UNIQUE(source_instance, table_name, logical_key, content_hash)`
with no case_id and no status in the key. The queue gate checks only
`status='pending'` rows (`:146-150`), but the INSERT collides with the pre-existing
**resolved** row of the same content. Verified twice (probe4 7a/7b, probe8 8g,
probe9c): after any proposal is marked resolved, the next sync of unchanged source
raises `sqlite3.IntegrityError: UNIQUE constraint failed: hunter_proposal...`,
exit 1, and **every future sync of that source is permanently broken** until the
row is manually deleted. The module docstring (`:5-7`) and commit message claim
"retry never double-queues" — true only while nothing is ever resolved. There is
no code path in websec_test/ that resolves hunter_proposal rows (grep: only the
CHECK constraint references 'resolved'), so this is a latent trap for the first
consumer of the queue. Severity HIGH: it converts a normal lifecycle event into
a persistent hard failure.

### F2 — MEDIUM: logical-key delimiter collision
`websec_test/hunter_import.py:100` — `key = "|".join(str(data.get(col, "")) ...)`.
Source data is untrusted (site/cve_id come from scanned targets). Verified
(probe9a): source rows `('a','b|c','nginx')` and `('a|b','c','nginx')` both map
to logical key `a|b|c|nginx`; source_state collapses them to one row, so
presence/absence tracking for one of the two rows is silently wrong (an absence
of one marks the other absent and vice versa). Not SQL injection (all case-DB
writes are parameterized), but a correctness hole in the key scheme. Fix: hash
the key or use a collision-free encoding (e.g. json.dumps of the key tuple).

### F3 — MEDIUM: source_state is not case-scoped
`websec_test/hunter_import.py:41-48` — PK is (source_instance, table_name,
logical_key); no case_id column, unlike source_snapshot (`:34`) and
hunter_proposal (`:50`). probe9d: two case files sharing one source get the same
source_instance id; if one case DB ever holds two casefile rows syncing the same
source, their presence state mutably collides. Today the CLI uses one cases.db
for all cases, so two different cases in the same file syncing the same hunter.db
share source_state rows — a cross-case leak of presence semantics.

### F4 — LOW: unbounded source_snapshot growth
`websec_test/hunter_import.py:131-138` — every sync inserts one snapshot row per
source row regardless of content change (probe10: 20 syncs of an unchanged
source → 20 rows/key; probe1 1250 rows under a writer thread). No retention,
no dedup-by-content, no compaction. Fine for tests, a slow bleed in production.

### F5 — LOW: absent_events over-counts repeated absence
`websec_test/hunter_import.py:168-175` — the absent-marking loop counts every
tracked key not in the current read, including keys already present=0 from a
prior sync (state 0→0 re-counted as a new event each sync). Cosmetic only:
history itself is preserved in source_snapshot.

### F6 — LOW: CLI error surface inconsistency
`websec_test/case_cli.py:225` catches `(OSError, ValueError, LookupError,
sqlite3.Error)`; HunterSourceError (RuntimeError) escapes → raw traceback
(probe9b) instead of the clean `case database: ...` line every other failure
produces. Also probe8 8c: missing source via CLI exits 1 with traceback.

### F7 — INFO: assess_runs replace semantics handled correctly
DATABASE_DESIGN.md says assess_runs is delete-then-insert per run. Verified
(probe2 sync4, probe7c): after the source replaces all rows, old keys are marked
present=0 in source_state and their last snapshots are retained — exactly the
"Giữ bản sao đã đọc" behavior the design doc requires. No bug; noted as a
strength.

### F8 — INFO: read-only enforcement is real
`hunter_import.py:71` opens `mode=ro` via URI; probe5c/8e confirm source mtime
and content unchanged across syncs; a write attempt would raise `sqlite3
OperationalError: attempt to write a readonly database`. WAL-mode source works
(probe9e). Empty source works (probe9f). No accidental writes possible through
this module.

### F9 — INFO: SQL injection surface is contained
`hunter_import.py:87,96` interpolate table names via f-string, but table names
come only from the hardcoded SUPPORTED_TABLES keys (`:18-22`); user input never
reaches SQL text. All case-DB writes parameterized. probe5d: a source table
named with SQL metacharacters is irrelevant since only the three fixed names
are queried. No injection found.

## Scores

| Dimension | Score | Note |
|-----------|-------|------|
| depth | 3 | Correct core semantics (snapshot transaction, A→B→A, idempotent retry, read-only), but the proposal lifecycle deadlock (F1) and key collision (F2) show the state machine was not thought through past the happy path. |
| functionality | 3 | All 4 acceptance criteria technically met by the unit tests, but F1 makes the resolved→resync path a hard, permanent failure — functionality below the 4 threshold. |
| code_quality | 3 | Clean, typed, documented module; good parameterization. Docked for F1 (schema/queue design), F3 (missing case_id scoping), F6 (error surface), and tests that never exercise the resolved path. |

## Verdict

**FAIL** — functionality floor (4) unmet due to F1 (resolved-proposal resurrection
permanently bricks sync; verified through the real CLI). depth 3 meets floor,
code_quality 3 is one below its floor of 4. Generator feedback: fix the
hunter_proposal unique key / queue gate (F1), scope source_state by case_id (F3),
collision-free logical keys (F2), catch HunterSourceError in the CLI (F6), and
add a test for the resolve→resync lifecycle.
