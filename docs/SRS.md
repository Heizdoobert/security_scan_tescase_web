# WebSec Test — Đặc tả yêu cầu

Bản 1 · Máy cá nhân · Người quyết định cuối cùng là chủ hồ sơ. Tài liệu mô tả bản cần xây sau sáu phần khảo sát. Kiến trúc và mô hình lưu trữ nằm trong [ARCHITECTURE.md](ARCHITECTURE.md) và [DATABASE_DESIGN.md](DATABASE_DESIGN.md).

## Mục tiêu và phạm vi

Giúp Red Team bàn giao cho Blue Team một báo cáo Markdown mà từng kết luận đều truy được về bằng chứng thực tế. Chủ hồ sơ xem footprint, duyệt kế hoạch đánh giá, đối chiếu các phát hiện trùng, xem phần thay đổi và tự bàn giao. Blue Team đọc báo cáo để ưu tiên khắc phục. Một người vận hành CLI bằng tài khoản hệ điều hành cá nhân. Không cần RBAC ứng dụng.

Hai CLI Python hiện có là websec-test và cve-hunter. WebSec Test có mô hình TestResult, JSON và báo cáo HTML tĩnh. CVE Hunter có SQLite riêng, lịch sử cùng báo cáo của nó. Phần mở rộng thuộc websec-test. Nhóm khác quản lý cve-hunter. Việc tái thiết pipeline của Hunter, xây web dashboard và theo dõi ticket khắc phục sau bàn giao nằm ngoài phạm vi.

## Yêu cầu chức năng

| ID | Quy tắc có thể kiểm tra |
|---|---|
| F01 | Chỉ thao tác đánh dấu mục tiêu mới của chủ hồ sơ mới mở hồ sơ mới. Khác hostname, môi trường hoặc endpoint không tự đổi hồ sơ. Dữ liệu chưa xác định đích đến chờ người dùng gán. |
| F02 | Theo dõi hunter.db khi CLI đã đóng. Tự đưa dữ liệu mới hoặc thay đổi vào hàng chờ. Mỗi mục hiển thị nguồn, thời điểm, mục tiêu, tình trạng bằng chứng và khác biệt so với bản đang dùng. |
| F03 | Thu nhận kết quả websec-test, ảnh, log, HTTP và ghi chú do agent soạn. Lưu nguyên bản trong SQLite, giữ thời điểm quan sát tách biệt với thời điểm nhập. Ghi chú có tác giả và tham chiếu bằng chứng. |
| F04 | Người dùng duyệt footprint dựa trên bằng chứng trước khi lập kế hoạch đánh giá. Kế hoạch ghi tài sản, câu hỏi cần làm rõ, bằng chứng còn thiếu và tiêu chí kết thúc rà soát. |
| F05 | Agent đối chiếu các mục nghi trùng và giải thích đề xuất gộp. CLI hiển thị nguồn, điểm giống, điểm khác và bằng chứng mỗi bên. Áp dụng sau khi người dùng duyệt. Khôi phục được cả hai mục và liên kết nguồn ban đầu. |
| F06 | Với phát hiện từ Hunter, giữ nguyên bản ghi nguồn và đối chiếu với footprint cùng tài sản, phiên bản, thời điểm và kết quả kiểm tra lại có bằng chứng. Ghi tách biệt kết quả quan sát, suy luận, nguồn công khai và lý do kết luận. Mâu thuẫn, thiếu bằng chứng gốc hoặc chỉ có thông tin công khai đều giữ mục ở trạng thái cần rà soát. |
| F07 | CLI hiển thị toàn bộ báo cáo nháp và danh sách lý do chặn. Chỉ một mục chưa đủ bằng chứng cũng giữ toàn bộ báo cáo ở bản nháp. Mục được xác định là sai cần quyết định có lý do và căn cứ của chủ hồ sơ, lưu được trong lịch sử. |
| F08 | Mọi thay đổi nội dung đi qua xem diff và xác nhận, kể cả gộp và rollback. Ghi phiên bản mới. Có thay đổi đã chấp nhận sau khi duyệt thì báo cáo trở về nháp. Bản đã bàn giao vẫn mở lại được nguyên vẹn. |
| F09 | Agent qua API có thể tra cứu manh mối công khai và viết ghi chú trong CLI. Khi API hoặc Internet lỗi, vẫn nhập dữ liệu, đọc bằng chứng và duyệt cục bộ được. |
| F10 | Xuất Markdown theo phiên bản đã duyệt, chỉ dùng nội dung đã che. CLI đề xuất nội dung bàn giao. Người dùng tự gửi và đánh dấu hoàn tất. |
| F11 | Xuất gói chuyển máy chứa DB và lịch sử đầy đủ. Người dùng tự chuyển và chủ động nhập gói ở máy đích. Phải mở được phiên bản cũ dù nguồn Hunter không còn. |

## Vòng đời

```mermaid
stateDiagram-v2
    [*] --> Draft: Chủ hồ sơ đánh dấu mục tiêu mới
    Draft --> Draft: Duyệt footprint và kế hoạch hoặc xử lý mục chờ
    Draft --> Approved: Đủ bằng chứng và chủ hồ sơ duyệt toàn bộ
    Approved --> Draft: Chấp nhận thay đổi hoặc khôi phục
    Approved --> Delivered: Xuất Markdown và chủ hồ sơ xác nhận bàn giao
    Delivered --> Draft: Mở bản đính chính cùng hồ sơ
```

Việc phát hiện dữ liệu mới chỉ tạo đề xuất. Khi người dùng đang xem, CLI phải báo dữ liệu mới và yêu cầu xem lại trước khi duyệt hoặc xuất bản bị ảnh hưởng. Bản đính chính có lịch sử riêng từ phiên bản đã giao.

## Hợp đồng báo cáo

Đầu báo cáo ghi mục tiêu, phạm vi, thời gian, giới hạn quan sát và mã phiên bản. Tóm tắt cho Blue Team nêu phát hiện theo ưu tiên và việc cần làm. Mỗi mục có mã ổn định, tài sản bị ảnh hưởng, footprint, quan sát ban đầu và lần kiểm tra lại, tham chiếu bằng chứng đã che, mức độ cùng căn cứ, tác động quan sát được và hướng khắc phục. Ghi rõ chỗ chưa biết trong bản nháp. Tài liệu tham khảo ngoài có URL và ngày tra cứu. Ảnh cần bản đã che được người dùng xem trước. Gợi ý bố cục và xử lý dữ liệu nhạy cảm dựa trên [OWASP WSTG 4.2 — Reporting](https://wstg.owasp.org/v4.2/5-Reporting/).

## Nghiệm thu đề xuất

Các thao tác dưới đây là hợp đồng cho bản cần xây. Dùng dữ liệu mẫu có kết quả và dấu nhận diện bí mật đã biết trước.

| Thao tác | Kết quả mong đợi | Dấu hiệu thất bại |
|---|---|---|
| Đóng CLI, thêm dòng vào nguồn, giữ máy thức và nguồn đọc được | Hàng chờ ghi nhận trong tối đa 10 phút tính từ commit nguồn. Mở CLI thấy đúng một đề xuất kể cả sau lần đọc lặp | Quá hạn, trùng đề xuất hoặc tự áp dụng |
| Đưa dữ liệu của mục tiêu chưa gán và footprint thiếu vào hàng chờ | Chủ hồ sơ chọn đích đến. Kế hoạch chờ duyệt footprint | Tự mở hồ sơ hoặc tự duyệt |
| Nhập báo cáo có chín mục đủ bằng chứng và một mục chỉ có CVE hoặc ghi chú AI | CLI chỉ ra mục thiếu và bằng chứng cần bổ sung. Toàn bộ báo cáo vẫn là nháp | Xuất được bản cuối hoặc tự điền kết quả |
| Duyệt gộp hai mục, xem diff rồi khôi phục | Hai mục và từng bằng chứng quay lại. Lịch sử còn cả lần gộp và lần khôi phục | Mất nguồn, mất phiên bản hoặc áp dụng trước xác nhận |
| Mở diff rồi để dữ liệu liên quan đến trong lúc duyệt | CLI hiển thị thay đổi mới. Quyết định cũ chưa có hiệu lực | Ghi đè hoặc duyệt phiên bản chưa xem |
| Nhập cookie, token, ảnh và chỉ dẫn giả trong log, dùng API giả ghi lại dữ liệu gửi | Bản gốc giữ nguyên trong DB. API chỉ nhận trường công khai cho phép. Markdown, ảnh xuất, URL và log vận hành không lộ dấu bí mật. Ghi chú giả không đổi trạng thái | Rò rỉ, gọi công cụ theo nội dung nhập hoặc ghi chú được dùng làm bằng chứng duy nhất |
| Duyệt, xuất, xác nhận bàn giao rồi thay đổi nguồn Hunter | Bản Markdown cũ và bằng chứng đúng phiên bản vẫn mở được. Thay đổi được trình duyệt riêng | Bản đã giao thay đổi hoặc liên kết hỏng |
| Nạp hồ sơ đến 10 GB, thử vượt hạn mức và ngắt giữa chừng | Đọc bằng chứng theo luồng, giữ được bản đã hoàn tất, báo thiếu dung lượng rõ ràng, có thể thử lại | Mất dữ liệu hoặc nhận tệp mới chỉ nhập một phần |
| Xuất gói khi dịch vụ đang chạy, chuyển thủ công, phục hồi trên máy khác | Kiểm tra toàn vẹn, mở báo cáo lịch sử và so khớp hash. Gói hỏng bị từ chối trước khi thay dữ liệu đích | Báo thành công với gói lỗi hoặc phụ thuộc đường dẫn máy cũ |

Đề xuất tính 10 GB theo tổng byte bằng chứng gốc duy nhất của mỗi hồ sơ (10.000.000.000 byte). DB, lịch sử, bản che và bản sao lưu cần thêm dung lượng. Mốc 10 phút áp dụng cho dữ liệu còn đọc được khi máy thức. Khi máy ngủ hoặc tắt, đo riêng thời gian bắt kịp sau khi hoạt động lại. Tần suất chuyển bản sao do chủ hồ sơ quyết định. Chưa có cam kết số giờ dữ liệu có thể mất giữa hai lần chuyển.
