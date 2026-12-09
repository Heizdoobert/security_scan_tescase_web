# Contract — Review T3/T4 (security_scan_tescase_web)

## Scope
Independent review of commits 2d019ce (T3) and 901673a (T4) in
/mnt/second_drive/security_scan_tescase_web (branch master).

- T3: review queue (proposal/review_token/decision tables), CLI review
  list/diff/accept/reject/history, stale-token rejection, head->draft reset.
- T4: websec_import.py (JSON report import), finding_raw/report_import
  tables, CLI import command, schema v3->v4 migration, idempotency.

## Acceptance criteria (from tasks/todo.md)
T3:
1. CLI hiện diff trước khi ghi head. Từ chối giữ nguyên head.
2. Hai phiên cùng xem một diff chỉ chấp nhận được một lần.
3. Chấp nhận thay đổi tạo revision mới, đưa bản đã duyệt về nháp.
4. Tests: python -m pytest -q tests/test_case_review.py pass.

T4:
1. Từng mục vào hàng chờ kèm nguồn, trường thiếu, trạng thái gốc.
2. JSON cũ thiếu thời gian/evidence vẫn nhập được, đánh dấu cần xem.
3. Tests: python -m pytest -q tests/test_case_websec_import.py pass.

## Quality bar (thresholds)
- depth 3, functionality 4, code quality 4 (1-5 scale).
- All offline CI tests green: test_case_case, test_case_artifacts,
  test_case_review, test_case_websec_import, test_s20, test_s23.

## Verdict format
Each evaluator writes findings as file:line rows into eval.md, then a
score row. Lead aggregates. Any floor unmet => sprint fails => feedback
goes back to generator.
