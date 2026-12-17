# Thư mục khóa & tài khoản demo (`data/demo_keys/`)

Thư mục này lưu trữ các tệp khóa bí mật và tài khoản demo được sinh **động tại thời điểm chạy** (runtime) bằng CSPRNG (`secrets` và `os.urandom`).

## Quy tắc an toàn bắt buộc
1. **Không hard-code khóa bí mật** trong mã nguồn Python hoặc đẩy khóa thật lên Git.
2. Mọi tệp `*.json` (ngoại trừ `*.example.json`), `*.key`, `*.pem`, `*.secret` trong thư mục này đều đã được cấu hình bỏ qua trong `.gitignore`.
3. Mỗi thành viên sau khi clone repository chạy lệnh sau để tự sinh bộ khóa cục bộ:

```bash
python -m src.key_generator --force
```

## Các tệp được sinh tự động
- `demo_accounts.json`: Danh sách tài khoản (`alice`, `bob`, `charlie`) gồm mật khẩu demo sinh ngẫu nhiên, salt 128-bit, mã băm PBKDF2-HMAC-SHA256 và khóa đối xứng chia sẻ 256-bit (`shared_key_hex`) dùng cho các giao thức V1, V2, V3.
- `kerberos_keys.json`: Bộ khóa bí mật 256-bit cho AS, TGS, Application Server và khóa dài hạn của từng Client trong mô phỏng luồng vé Kerberos.

Xem cấu trúc mẫu tại `demo_accounts.example.json` và `kerberos_keys.example.json`.
