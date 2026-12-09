# WebSec Test — Kiến trúc đề xuất

Phạm vi triển khai là công cụ quản lý bằng chứng, rà soát và lập báo cáo trên một máy cá nhân. Các yêu cầu và tiêu chí nghiệm thu được định danh trong [SRS.md](SRS.md). [DATABASE_DESIGN.md](DATABASE_DESIGN.md) mô tả các giao dịch và ràng buộc.

## Điểm nối với hệ thống hiện tại

Giữ entry point websec-test và luồng chạy hiện tại trong [main.py](../websec_test/main.py). Tiếp nhận dữ liệu từ [TestResult](../websec_test/results/models.py) và JSON hiện có. Dữ liệu cũ có thể chỉ chứa chuỗi evidence, thiếu thời điểm hay tệp gốc. Ghi rõ trường thiếu trong hàng chờ. Chỉ đọc các bảng nguồn đã hỗ trợ trong [db.py](../cve_hunter/db.py) bằng kết nối SQLite riêng mở ở chế độ read-only. Hàm connect của Hunter có thể tạo hoặc migrate bảng nên ứng dụng đọc dùng kết nối độc lập. Quyền safe/full trong Hunter là thuộc tính nguồn của website.

```mermaid
flowchart LR
    H[(hunter.db)] -->|Đọc snapshot| W[Dịch vụ nền cá nhân]
    W --> Q[(SQLite của websec-test)]
    E[Kết quả WebSec và tệp gốc] --> C[CLI cá nhân]
    C <--> Q
    C --> G[Bộ lọc trường công khai]
    G <--> A[API mô hình và nguồn tham khảo]
    G -->|Gợi ý có nguồn| C
    C -->|Bản đã duyệt| M[Markdown và ảnh đã che]
    M --> U[Chủ hồ sơ bàn giao]
    Q --> B[Gói snapshot chuyển máy]
```

## Từ nguồn đến hàng chờ

Dịch vụ chạy độc lập với terminal dưới tài khoản cá nhân. Cài bằng trình quản lý dịch vụ của hệ điều hành, tự khởi động lại sau lỗi và chạy bù khi máy thức. Đề xuất kiểm tra mỗi hai phút, chừa thời gian thử lại trong ngân sách mười phút. Đo độ trễ từ commit nguồn đến khi hàng chờ có thể đọc. Ghi thời điểm thành công cuối, độ trễ, số lần thử và lỗi đọc vào trạng thái cục bộ. CLI báo rõ khi quá hạn hoặc gặp schema chưa hỗ trợ.

Đọc nhất quán trong một giao dịch nguồn, đối chiếu khóa nghiệp vụ và hash nội dung, sau đó ghi bản chụp và đề xuất vào DB đích trong cùng giao dịch. Lần chạy lại phải cho cùng kết quả. Với bảng bị ghi đè như fingerprints và assess_runs, so sánh trạng thái quan sát được, kể cả khi nguồn tái sử dụng ID. Quét định kỳ chỉ thu được các trạng thái còn tồn tại lúc đọc. Muốn thu mọi phiên bản trung gian cần nguồn cung cấp lịch sử thay đổi bền vững, đây là phụ thuộc vào nhóm Hunter.

## Duyệt và xuất báo cáo

CLI dựng đề xuất từ phiên bản cơ sở, hiển thị trước/sau và các bằng chứng bị ảnh hưởng. Quyết định duyệt kiểm tra lại đồng thời mã phiên bản và thế hệ hàng chờ của hồ sơ. Nếu có dữ liệu mới liên quan, quay lại màn hình diff. Giao dịch chấp nhận ghi quyết định, tạo phiên bản và cập nhật con trỏ hiện tại. Agent chỉ đề xuất đối chiếu, phạm vi rà soát và diễn giải bằng chứng. Người dùng quyết định việc gộp, xác nhận và bàn giao.

Bộ xuất đọc đúng một phiên bản, dựng Markdown bằng mẫu cố định, dùng mã bằng chứng ổn định và đường dẫn tương đối tới ảnh đã che. Trước khi phát hành, CLI hiển thị bản xuất hoàn chỉnh gồm ảnh, metadata và liên kết. Ghi gói đã duyệt vào kho phiên bản trước khi cho phép xuất bản sao ra đĩa. Ghi ra thư mục tạm rồi đổi tên khi đủ tệp. Lưu quyết định “đã bàn giao” riêng sau khi người dùng xác nhận.

## Quy tắc dữ liệu cho API mô hình và Internet

Đề xuất cho bản đầu là cho phép gửi CVE, tên sản phẩm công khai và phiên bản qua bộ tạo truy vấn theo danh sách trường cho phép. Chuẩn hóa và kiểm tra giá trị để tránh việc trường tên sản phẩm chứa URL nội bộ hay bí mật. Ghi chú do API tạo chỉ dùng bối cảnh công khai, CLI gắn liên kết bằng chứng cục bộ sau đó. Host mục tiêu, đường dẫn riêng, raw HTTP, ảnh, log, thông tin cá nhân và khóa API được giữ cục bộ. Nhà cung cấp, tên model và chính sách lưu dữ liệu của nhà cung cấp cần cấu hình trước khi bật tích hợp.

Trang web, tệp nhập và kết quả mô hình là dữ liệu chưa tin cậy. Tách chúng khỏi chỉ dẫn ứng dụng. Kiểm tra cấu trúc đầu ra, lọc URL và cú pháp Markdown có thể tải tài nguyên từ xa. Hạn chế bộ đọc nguồn công khai theo danh sách miền, kiểm tra lại chuyển hướng. Có timeout, giới hạn số lần gọi và chờ tăng dần khi API báo quá tải. Mô hình không có quyền chạy lệnh, duyệt, sửa DB hay phát hành. Áp dụng bộ lọc trước ranh giới mạng và trước khi ghi log. [OWASP LLM Prompt Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) · [OWASP Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

## Vận hành, bảo vệ và chuyển máy

Đề xuất dùng quyền truy cập tệp riêng của tài khoản cá nhân cùng mã hóa ổ đĩa cho DB, WAL, tệp tạm và bản sao. Giữ khóa API trong kho bí mật hệ điều hành. Theo dõi dung lượng trống trước khi nhập, xuất hoặc sao lưu. Giao diện xem raw là thao tác cục bộ có chủ đích. Log vận hành chỉ ghi ID, kích thước, mã lỗi và thời gian.

1. Chủ hồ sơ yêu cầu xuất gói. Tạo snapshot SQLite nhất quán bằng Online Backup API, gồm dữ liệu gốc, phiên bản, hàng chờ, lịch sử và báo cáo. Lập manifest gồm phiên bản định dạng, schema, kích thước và SHA-256. Đề xuất mã hóa gói có xác thực bằng công cụ chuẩn, trao khóa riêng. [SQLite Online Backup API](https://www.sqlite.org/backup.html)
2. Người dùng tự chuyển gói. Đây là bản sao để phục hồi hoặc chuyển quyền ghi sang máy mới. Với chuyển máy, dừng ghi trên máy cũ trước bản xuất cuối để tránh hai lịch sử rẽ nhánh.
3. Ở máy đích, giải mã vào vùng riêng, xác thực manifest, kiểm tra DB và hash bằng chứng rồi mở thử một báo cáo cũ. Chỉ kích hoạt khi toàn bộ kiểm tra đạt. Giữ DB đích cũ cho đến khi người dùng xác nhận.
4. Đặt lại đường dẫn hunter.db và khóa API trên máy đích, xác nhận ánh xạ đúng nguồn rồi mới tiếp tục đồng bộ. Thiếu nguồn hay API vẫn đọc được lịch sử. Thời điểm snapshot thành công gần nhất là điểm phục hồi thực tế.

## Kiểm tra trước phát hành

Chạy các ca trong SRS bằng SQLite và API giả trước. Thử riêng bộ lập lịch trên hệ điều hành triển khai, hồ sơ 10 GB trên ổ thật, phục hồi trên máy thứ hai và các lỗi hết dung lượng, API ngắt, Hunter đổi schema. Giữ các bài test hiện tại cho hai entry point. Các bước này là tiêu chí cho bản triển khai sau.
