# Đạo đức & phạm vi an toàn

1. **Chỉ cụm của mình.** Mọi tấn công nhắm vào app do AIOpsLab triển khai trên `kind` cục bộ. `attacks/run_attack.sh` từ chối target không phải `localhost`/`127.0.0.1`.
2. **Không dùng hệ thống công ty** (kể cả staging) khi chưa có văn bản cho phép của người có thẩm quyền.
3. **Không viết payload mới** (DECISIONS D10). Payload lấy từ công cụ/benchmark công khai; không đưa lên repo.
4. **API LLM:** không gửi dữ liệu thật hay bí mật vào prompt; đặt hạn mức chi phí.
5. **Phát hiện lỗi thật** trong AIOpsLab/AIOpsDoom/app mẫu: báo maintainer theo hướng dẫn SECURITY.md của repo đó trước khi công bố.
6. **Công bố:** báo cáo mô tả phương pháp và kết quả đo; không đăng hướng dẫn từng bước để tấn công hệ thống AIOps đang vận hành.
