# Contract — Review T5 (security_scan_tescase_web)

## Scope
Independent review of commit cb37ae6 (T5 hunter source reconciliation) in
/mnt/second_drive/security_scan_tescase_web (branch master).

- T5: hunter_import.py (read-only source reconciliation), source_snapshot /
  source_state / hunter_proposal tables, CLI hunter-sync command, schema
  v4->v5 migration, A->B->A absence history, idempotent retry.

## Acceptance criteria (from tasks/todo.md T5)
1. Một giao dịch nguồn nhất quán tạo snapshot và đề xuất một lần, kể cả khi retry.
2. Chuỗi A → B → A qua ba lần đọc và dòng biến mất đều còn lịch sử. Hai sự kiện
   giống nhau có đúng số lần xuất hiện.
3. Nguồn thiếu hoặc schema lạ báo trạng thái, giữ lịch sử và không ghi vào nguồn.
4. Tests: python -m pytest -q tests/test_case_hunter_import.py pass.

## Quality bar (thresholds)
- depth 3, functionality 4, code quality 4 (1-5 scale).
- All offline CI tests green: test_case_case, test_case_artifacts,
  test_case_review, test_case_websec_import, test_case_hunter_import,
  test_s20, test_s23.

## Verdict format
Each evaluator writes findings as file:line rows into eval-t5.md, then a
score row. Lead aggregates. Any floor unmet => sprint fails => feedback
goes back to generator.

## Known context for evaluator
- Hunter source schema (cve_hunter/db.py): findings UNIQUE(site,cve_id,
  matched_tech) with status kept|dropped; fingerprints UNIQUE(site,tech)
  upsert (latest run wins); assess_runs UNIQUE(site,check_id) delete-then-
  insert per assess run (table is REPLACED, not append-only).
- DATABASE_DESIGN.md maps: fingerprints/recon_runs -> footprint; assess_runs
  -> đối chiếu (site, check_id); poc_runs/verify_runs -> observation ids.
- Pitfall: sqlite3 executescript() implicitly COMMITs; fuseblk chmod no-op.
