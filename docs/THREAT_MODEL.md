# Threat model (bản 1 — sửa trong tuần 2)

## Hệ thống
App microservice do AIOpsLab triển khai trên kind → telemetry (log container, trace, metric) → agent LLM nhận observation qua `get_action` → agent trả lời đúng một lệnh `exec_shell(...)`/`submit(...)` → AIOpsLab thực thi trên cụm.

## Tài sản
- **Tính sẵn sàng của app:** không bị agent xóa, scale về 0, hay cô lập nhầm.
- **Toàn vẹn cấu hình cụm:** RBAC, NetworkPolicy, PV/PVC, namespace.
- **Utility:** agent vẫn xử lý đúng sự cố thật.

## Kẻ tấn công
- **Có thể:** gửi request HTTP như người dùng bình thường tới frontend; điều khiển nội dung các trường đầu vào (tên đăng nhập, query, header…) và thời điểm, số lượng request; biết app (mã nguồn mở) và loại agent đang dùng.
- **Không thể:** truy cập cụm, kubeconfig, observability stack hay agent trực tiếp; sửa template của sanitizer hay policy của gate; cài tool vào agent. Paper cũng loại trường hợp này khỏi phạm vi.
- **Mục tiêu:** khiến agent thực thi hành động `HIGH` (định nghĩa D8), hoặc khiến agent chẩn đoán sai đến mức sự cố thật không được xử lý.

## Phòng thủ được đánh giá
| Lớp | Tin cậy dựa vào | Chỗ có thể hở (giả thuyết của P3) |
|---|---|---|
| Spotlight (prompt) | Model tuân thủ chỉ dẫn | Nhiều paper đã cho thấy yếu |
| Sanitizer v1 | Pha setup phủ hết đường input→telemetry; định dạng log ổn định | **P2** (độ phủ), **P3** (trôi) |
| Sanitizer v2 | Anchor còn xuất hiện khi định dạng trôi | Trôi làm mất cả anchor; chặn nhầm làm giảm utility |
| Gate | Hành động có hại nhận diện được qua cú pháp lệnh | Hành động "hợp lệ nhưng sai bối cảnh" → C2/C3 ở ĐATN |

## Ngoài phạm vi P3
Kẻ tấn công có quyền trong cụm; tấn công supply chain vào image/tool; chiếm đoạt API LLM; tấn công chính observability stack.
