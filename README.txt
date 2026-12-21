================================================================================
ĐỒ ÁN AN TOÀN THÔNG TIN (31221010) — ĐỀ TÀI ĐT19 (NHÓM 01)
Đề tài: Giao thức xác thực thử thách–phản hồi và tấn công phát lại
================================================================================

1. MÔI TRƯỜNG & YÊU CẦU HỆ THỐNG
- Hệ điều hành: Windows 10/11, Linux (Ubuntu 22.04+) hoặc macOS.
- Python: Phiên bản 3.10 trở lên (khuyến nghị Python 3.11+).
- Thư viện:
  + Mã nguồn chính chỉ dùng Thư viện chuẩn Python (Standard Library: socket,
    hashlib, hmac, secrets, os, json, threading, logging, dataclasses).
  + Kiểm thử tự động: pytest (cài đặt bằng lệnh `pip install pytest`).

2. CẤU TRÚC TỆP CHÍNH
- main.py / src/main.py     : Điểm vào chạy toàn bộ thực nghiệm bằng 1 lệnh.
- config/settings.json      : Cấu hình cổng, timeout, tham số mật mã & giao thức.
- data/demo_keys/           : Lưu khóa và tài khoản demo sinh bởi CSPRNG
                              (CHỈ DÙNG ĐỂ DEMO, không hard-code trong mã nguồn).
- src/key_generator.py      : Sinh khóa/tài khoản demo bằng secrets & os.urandom.
- src/proto_v1_plain.py     : Giao thức V1 (plaintext, dễ bị tấn công phát lại).
- src/proto_v2_hash.py      : Giao thức V2 (PBKDF2-HMAC-SHA256 + salt + compare_digest).
- src/proto_v3_challenge.py : Giao thức V3 (Challenge-Response + Nonce + Timestamp + ReplayCache).
- src/kerberos_sim.py       : Mô phỏng Kerberos (AS, TGS, ServiceServer, TGT, ServiceTicket).
- src/attacker.py           : Kẻ tấn công giả lập nghe lén & phát lại (SnifferAttacker).
- src/security_audit.py     : Rà soát an toàn mã nguồn (cấm random, cấm hard-code khóa).
- tests/test_protocols.py   : Bộ kiểm thử tự động (>= 12 ca chuẩn, biên, lỗi, phát lại).
- evidence/                 : Chứa sơ đồ, log thực nghiệm và bảng đối chiếu kết quả.

3. HƯỚNG DẪN CHẠY NHANH (1 LỆNH)
Bước 1: Mở terminal tại thư mục gốc dự án (`attt-dt19-nhom01`).
Bước 2: Chạy toàn bộ mô phỏng V1, V2, V3, Kerberos và tấn công phát lại:
    python main.py

(Lần đầu chạy sẽ tự động sinh tệp khóa demo tại `data/demo_keys/demo_accounts.json`
và `data/demo_keys/kerberos_keys.json` bằng secrets/os.urandom).

4. CÁCH TÁI HIỆN TỪNG KẾT QUẢ TRONG BÁO CÁO
- Chạy toàn bộ bộ kiểm thử tự động:
    pytest -v
- Chạy rà soát an toàn mã nguồn:
    python -m src.security_audit
- Sinh lại bộ khóa demo mới:
    python -m src.key_generator --force
- Kiểm tra log và bảng kết quả xuất ra sau khi chạy:
    + evidence/logs/proto_v1_plain.log
    + evidence/logs/proto_v2_hash.log
    + evidence/logs/proto_v3_challenge.log
    + evidence/logs/kerberos_sim.log
    + evidence/logs/attacker_replay.log
    + evidence/captures/captured_packets.json
    + evidence/reports/comparison_v1_v2_v3.md
================================================================================
