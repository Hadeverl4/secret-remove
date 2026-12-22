# Secret Remove

Tool offline che secret và thông tin nhạy cảm trong source, `.env`, request/response API, log trước khi gửi cho AI.

## Dùng giao diện

Chạy `SecretRemove.exe` (Windows 10/11, dùng WebView2 có sẵn trong Windows), hoặc mở `index.html` bằng Chrome. Không cần cài gì.

- **Dán code / API**: dán vào, copy bản sạch.
- **Thư mục / file**: kéo thả project, xem trước, tải ZIP sạch. File gốc không bị sửa.
- **Khôi phục từ AI**: dán code AI trả về để đổi placeholder thành giá trị thật.

### Thông tin công ty

Mở **Tùy chọn**, nhập tên công ty, sản phẩm, đối tác, nhân viên (mỗi dòng một tên). Tool nhận mọi cách viết: có dấu, không dấu, viết liền, `SaoViet`, `sao_viet`, tên viết tắt, domain, package, tên thư mục.

- **Lưu hồ sơ / Nạp hồ sơ**: lưu danh sách ra `ho-so-cong-ty.json` để cả công ty dùng chung. File này chứa tên nội bộ, đừng gửi cho AI.
- **Mức tối đa**: che thêm mọi comment, URL, UUID và chuỗi ngắn có chữ lẫn số.
- **Kiểm tra cuối**: quét lại bản sạch, gợi ý tên có thể là nội bộ và liệt kê những đoạn cần người đọc.

### Luật riêng

Trong **Tùy chọn** còn có ba ô luật riêng, mỗi dòng một luật:

| Ô | Ví dụ | Kết quả |
|---|---|---|
| Từ hoặc mẫu cần che | `AcmePay`, `KH*`, `/HD-\d{6}/` | Che chính đoạn chữ khớp |
| Tên biến cần che giá trị | `ma_khach_hang` | Che `KH001` trong `maKhachHang = "KH001"` |
| Không bao giờ che | `demo123`, `test_*` | Bỏ qua giá trị khớp toàn bộ |

Các loại dễ che nhầm mặc định tắt: comment, UUID, mọi URL, chế độ nghiêm ngặt và mọi chuỗi chữ. Bật khi cần kín hơn.

## Dùng dòng lệnh (cần Node.js 20+)

```
node cli.js C:\du-an -o C:\du-an-sach --hide "TenCongTy,KH*" --key "ma_khach_hang"
node cli.js C:\du-an -o C:\du-an-sach --profile ho-so-cong-ty.json --max
node cli.js C:\du-an --check
node cli.js --help
```

## Cho AI làm việc trực tiếp, có cách ly

Cần Node.js 20+ và Docker Desktop đang chạy. Cách dễ nhất là tab **Làm việc với AI** trong `SecretRemove.exe`: tạo vùng sạch, mở AI, xem thay đổi, ghi về source. Hoặc dùng dòng lệnh như dưới đây. AI chỉ thấy bản đã lọc; source gốc, bảng khôi phục và ổ đĩa của bạn không được đưa vào container.

```
node ai/ai.js open C:\du-an C:\ai\du-an-1 --profile ho-so-cong-ty.json
node ai/ai.js run C:\ai\du-an-1 claude
node ai/ai.js status C:\ai\du-an-1
node ai/ai.js apply C:\ai\du-an-1 --yes
```

| AI | Cách dùng | Mức cách ly |
|---|---|---|
| Claude Code, Codex CLI | `run <vùng-sạch> claude` hoặc `codex` | Cả AI nằm trong container |
| App chat có hỗ trợ MCP | `mcp <vùng-sạch>`, dán cấu hình vào app | Kín nếu app không có công cụ đọc file nào khác |
| Cursor, VS Code | `run <vùng-sạch> editor`, rồi gắn trình soạn thảo vào container | Phụ thuộc trình soạn thảo; phải mở host của nó trong `ai/allowed-hosts.txt` |
| Chat trên web | Dán bản sạch hoặc tải ZIP từ `SecretRemove.exe` | AI chỉ thấy những gì bạn đưa |

Lần đầu cần đăng nhập trong container (được nhớ cho các lần sau). Lần chạy đầu cũng tải và build image khoảng 1,6 GB.

```
node ai/ai.js run C:\ai\du-an-1 claude                       (rồi gõ /login)
node ai/ai.js run C:\ai\du-an-1 codex login --device-auth
```

Tắt hẳn khi không dùng: `docker rm -f secret-remove-proxy`.

Bắt buộc để cách ly có tác dụng:

- **MCP không tự chặn các công cụ khác.** Claude Code, Codex hay Cursor chạy thẳng trên Windows vẫn đọc được source gốc dù đã gắn MCP này. Hãy chạy chúng trong container.
- Không để AI chạy `open`, `apply`, `refresh`, và không mở source gốc trong cửa sổ có AI.
- Đọc diff trước khi `apply`, và trước khi chạy code AI viết. Code đó chạy trên máy bạn với secret thật.
- Không dán log hay lỗi từ bản chạy thật cho AI khi chưa lọc.
- Đặt vùng sạch ở đường dẫn trung tính, vì AI thấy được đường dẫn đó.

`apply` tự chặn: AI dùng secret ở chỗ mới, placeholder lạ, symlink, đường dẫn ra ngoài, ghi vào `.git`, đè lên file đã đổi hoặc file bị giấu. Bản cũ được lưu trong `~/.secret-remove/backups`. Thư mục `~/.secret-remove` chứa secret thật, đừng chia sẻ.

Container chỉ gọi được các host trong `ai/allowed-hosts.txt`. Khi dùng exe, sửa file này ở `~/.secret-remove/app/ai/allowed-hosts.txt`.

## Giới hạn

- Nhận diện theo mẫu và theo ngữ cảnh nên không thể bảo đảm bắt được 100%. Hãy xem lại bản sạch trước khi gửi.
- Không nhận ra thuật toán hay logic nghiệp vụ bí mật, secret được ghép từ nhiều biến, hoặc chữ trong ảnh.
- File khóa, file nhị phân, `.git`, `node_modules`, `dist`, `build`... và file trên 5 MB bị loại khỏi bản xuất.
- Secret từng bị lộ ra ngoài thì phải đổi mới, che lại là không đủ.

Kiểm thử: `node --test`

## Tự build file exe

Cần Rust và Visual Studio Build Tools (C++). Lần đầu cần mạng để tải thư viện; thêm `-Offline` nếu đã có sẵn trong máy.

```
powershell -ExecutionPolicy Bypass -File build-exe.ps1
```

Giao diện được nhúng vào exe, nên sửa `index.html`, `app.js`, `ai-tab.js`, `engine.js` hoặc thư mục `ai` xong phải build lại.
