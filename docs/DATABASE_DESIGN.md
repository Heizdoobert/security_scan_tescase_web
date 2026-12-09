# WebSec Test — Thiết kế dữ liệu SQLite

Một DB riêng lưu lịch sử của websec-test trên máy cá nhân. Thiết kế logic dưới đây phục vụ [SRS.md](SRS.md) và [ARCHITECTURE.md](ARCHITECTURE.md). Mã định danh đối tượng bền vững qua chuyển máy. Thời gian lưu UTC. Phiên bản schema lưu trong PRAGMA user_version.

## Quan hệ chính

```mermaid
erDiagram
    CASEFILE ||--o{ REVISION : versions
    REVISION ||--o{ REVISION_FINDING : contains
    FINDING_VERSION ||--o{ REVISION_FINDING : appears_in
    FINDING_VERSION ||--o{ FINDING_EVIDENCE : cites
    ARTIFACT ||--o{ FINDING_EVIDENCE : supports
    ARTIFACT ||--|{ ARTIFACT_CHUNK : stores
    SOURCE_SNAPSHOT ||--o{ PROPOSAL : suggests
    CASEFILE o|--o{ PROPOSAL : reviews
    REVISION ||--o{ RELEASE : publishes
```

## Từ điển bảng đề xuất

| Bảng | Khóa và dữ liệu chính | Quy tắc |
|---|---|---|
| casefile | id PK, target_label, opened_at, head_revision_id FK, queue_generation | Chỉ mở theo thao tác người dùng. Tên miền có thể lặp giữa các hồ sơ. |
| revision | id PK, case_id FK, parent_id FK, restored_from_id FK, created_at, reason, footprint và kế hoạch kèm mã bằng chứng | Bất biến. Parent và bản phục hồi phải cùng hồ sơ. Duyệt footprint gắn đúng phiên bản footprint. |
| finding_version | id PK, case_id FK, finding_key, title, asset, observed_version, risk, impact, remediation, observation, disposition, rationale | finding_key giữ ổn định qua các lần sửa. Disposition gồm cần xem, xác nhận, sai có căn cứ, gộp. |
| revision_finding | revision_id FK, finding_version_id FK, finding_key | PK (revision_id, finding_key). Cùng hồ sơ. Lưu tập mục của phiên bản, tái dùng nội dung bất biến. |
| finding_evidence | finding_version_id FK, artifact_id FK, purpose, source_snapshot_id FK tùy chọn | Khóa gồm phiên bản mục, bằng chứng và mục đích. Phân biệt footprint, quan sát, kiểm tra lại, ghi chú, tài liệu công khai. |
| artifact | id PK, sha256, byte_count, kind, mime, observed_at, imported_at, origin, author, derived_from_id FK, redaction_status | Phân biệt bản gốc và dẫn xuất đã che. Hai quan sát có cùng byte vẫn giữ nguồn và thời gian riêng. |
| artifact_chunk | content_sha256, seq, bytes BLOB | PK (content_sha256, seq). Nhiều artifact dùng chung nội dung theo hash. Dữ liệu rỗng có một chunk rỗng. |
| source_snapshot | id PK, source_instance, table_name, logical_key, content_hash, raw_artifact_id FK, seen_at | Lưu bản gốc đã đọc, giữ nguyên giá trị rỗng. Chỉ mục theo nguồn, bảng, khóa và thời điểm. |
| source_state | source_instance, table_name, logical_key, last_snapshot_id FK, present | PK ba trường đầu. Duy trì trạng thái lần đọc thành công gần nhất để nhận cả chuỗi A → B → A. |
| proposal | id PK, case_id FK tùy chọn, source_snapshot_id FK tùy chọn, base_revision_id FK, change_json, status, created_at | pending, accepted, rejected hoặc superseded. Bao gồm đề xuất gộp, chỉnh sửa, khôi phục, nhập và gán mục tiêu. |
| decision | id PK, case_id FK, proposal_id FK tùy chọn, revision_id FK, action, reason, recorded_at, reviewed_generation | Chỉ thêm. Ghi duyệt footprint, duyệt toàn báo cáo, bác đề xuất, xác nhận sai và bàn giao. |
| release | id PK, revision_id FK, manifest_artifact_id FK, markdown_artifact_id FK, approved_at, delivered_at | Manifest liệt kê tất cả tệp đã che với tên tương đối và hash. Một lần xuất lại dùng đúng các byte đã duyệt. |

Bảng nối revision_artifact(revision_id, artifact_id, purpose) lưu bằng chứng cấp hồ sơ, kể cả footprint và kế hoạch. Ghi chú và bản lưu tài liệu tham khảo dùng artifact có trường nguồn, thời điểm và tác giả hoặc URL. Đề xuất gộp ghi rõ khóa các mục thành phần. Mỗi phiên bản lưu quan hệ thành viên để mở lại đúng từng mục trước và sau gộp.

## Ánh xạ từ Hunter

| Thành phần trong hunter.db | Ánh xạ và giới hạn |
|---|---|
| sites, findings | Chụp định danh nguồn và giá trị dòng. Khóa nghiệp vụ findings là (site, cve_id, matched_tech). kept là trạng thái nguồn, cần người dùng xác nhận ở hồ sơ đích. |
| fingerprints, recon_runs | Footprint gắn site, công nghệ, version, thời gian và evidence nếu có. Hiển thị rõ khi không gắn chắc chắn với cùng lần quan sát. |
| assess_runs | Đối chiếu (site, check_id) và nội dung. Bảng có thể bị thay thế sau lần đánh giá. Giữ bản sao đã đọc. |
| poc_runs, verify_runs | Lưu định danh quan sát và giá trị thật có trong nguồn. body_sha256 và body_bytes không đủ để dựng lại body gốc. Đánh dấu thiếu nếu kết luận cần nội dung body. |
| cves, cve_aliases, run_snapshots, agent_runs | Dùng làm tham chiếu lịch sử, định danh và ghi chú có nguồn. Giữ riêng kết quả từ mô hình với quan sát thực địa. |

Dùng source_instance đã xác nhận khi đổi máy. Với sự kiện thiếu khóa bền, so dấu vân tay nội dung và số bản trùng trong snapshot nguồn nhất quán. Không dùng rowid làm định danh xuyên lần thay DB. Khi nguồn mất dòng, lưu sự kiện vắng mặt và giữ bản cũ. Đổi schema không tương thích thì dừng nhập phần bị ảnh hưởng, hiển thị trạng thái và cho phép đọc lịch sử.

## Ràng buộc và giao dịch

- Bật foreign_keys cho mọi kết nối. Chỉ mục cho proposal(status, case_id, created_at), revision(case_id, created_at), finding_version(case_id, finding_key) và artifact(sha256). Kiểm tra quan hệ cùng hồ sơ ở khóa ngoại ghép hoặc giao dịch ràng buộc.
- Nhập theo luồng với chunk đề xuất 4 MiB. Ghi chunk vào vùng tạm có lease, kiểm tra kích thước và hash, rồi mới công bố artifact hoàn chỉnh. Các chunk tạm của lượt nhập lỗi được dọn sau khi lease hết hạn. Kiểm tra lại quota theo hồ sơ khi commit, tính cả dữ liệu gốc đã gán trong hàng chờ. Hàng chờ chưa gán cần kiểm tra dung lượng đĩa trước khi nhận. Giữ đủ dung lượng cho snapshot và WAL. [SQLite Limits](https://www.sqlite.org/limits.html)
- Đọc nguồn theo snapshot. Ở DB đích, ghi sự kiện thay đổi, raw, đề xuất, con trỏ nguồn và queue_generation trong một giao dịch. Chỉ đánh dấu dòng đã biến mất sau một lần đối chiếu đầy đủ thành công. Khi ghi bận, thử lại có giới hạn và báo độ trễ.
- Khi duyệt, khóa giao dịch ghi ngắn, kiểm tra head_revision_id và queue_generation còn đúng với diff đã xem. Chỉ sau đó mới thêm phiên bản, quyết định và cập nhật head. Khôi phục tạo revision mới tham chiếu restored_from_id. Nếu hủy hoặc xung đột, giữ nguyên head.
- Chỉ xuất khi mọi mục còn hiệu lực có đủ bằng chứng, mọi mục sai hoặc gộp có quyết định truy được, không còn đề xuất liên quan chưa giải quyết và bản che đã duyệt. Tệp tạm, DB lịch sử và ảnh gốc không xuất trong gói Blue Team. DB đầy đủ chỉ đi theo quy trình chuyển máy riêng.
- Trước migration tạo snapshot, kiểm tra user_version và thử nâng cấp trên bản sao. Khi phục hồi kiểm tra integrity_check, foreign_key_check, số chunk, độ dài, hash các artifact và manifest báo cáo. Kích hoạt sau khi khớp toàn bộ.
