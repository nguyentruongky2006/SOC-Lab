# Hướng dẫn chạy lab

1. Bấm đúp vào `RUN-LAB.cmd` (không chọn Run as administrator).
2. Khi được hỏi mật khẩu của wazuh-user, gõ mật khẩu mặc định của Wazuh OVA là `wazuh`. Màn hình không hiện gì khi gõ.
3. Khi Windows hỏi quyền quản trị, chọn **Yes**.
4. Chờ đến khi thấy `ALL DONE.`

Nếu báo thiếu RAM, đóng Chrome và game; script tự chạy tiếp. Nếu báo lỗi hoặc yêu cầu khởi động lại, làm theo rồi bấm đúp lại, các phần đã xong được giữ nguyên.
Phần mềm diệt virus có thể cảnh báo ở case 2. Đừng tắt nó, vì cảnh báo đó cũng là bằng chứng.

Dashboard: `https://127.0.0.1:8443`, chỉ mở được từ máy này. Đổi mật khẩu mặc định nếu định dùng lâu dài.

## Sau mỗi lần dùng

Tắt máy ảo: chuột phải vào `Wazuh-SOC-Lab` trong VirtualBox, chọn Stop > ACPI Shutdown.
Gỡ toàn bộ thay đổi trên Windows: chạy `99-Restore.ps1` bằng quyền admin. Thêm `-RemoveVM` nếu muốn xóa cả máy ảo.
