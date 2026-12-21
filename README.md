# attt-dt19-nhom01

Đồ án cuối kỳ An toàn Thông tin (31221010) - ĐT19: **Giao thức xác thực thử thách–phản hồi và tấn công phát lại** (Nhóm 01)

---

## 1. Cấu trúc thư mục chuẩn

```text
attt-dt19-nhom01/
├── config/
│   └── settings.json                # Cấu hình chung (mạng, mật mã, tham số V1/V2/V3/Kerberos)
├── data/
│   └── demo_keys/                   # Khóa & tài khoản demo sinh động bằng CSPRNG (được .gitignore)
│       ├── README.md
│       ├── demo_accounts.example.json
│       └── kerberos_keys.example.json
├── evidence/
│   ├── diagrams/                    # Mô hình mối đe dọa, ví dụ tính tay & sơ đồ tuần tự (Mermaid + PNG)
│   │   ├── threat_model.md
│   │   ├── worked_examples_small_params.md
│   │   ├── sequence_diagrams.md
│   │   ├── generate_diagrams.py
│   │   ├── threat_model_dolev_yao.png
│   │   ├── v1_sequence_replay.png
│   │   ├── v2_sequence_challenge_response.png
│   │   ├── v3_sequence_mutual_hardened.png
│   │   └── kerberos_ticket_flow.png
│   ├── logs/                        # Nhật ký thực nghiệm giao thức
│   ├── captures/                    # Gói tin bắt được khi thử nghiệm
│   └── reports/
│       ├── comparison_v1_v2_v3.md   # Bảng đối chiếu kết quả thực nghiệm V1/V2/V3 & Kerberos
│       └── security_audit_report.md # Báo cáo rà soát an toàn mã nguồn (W2-08)
├── src/
│   ├── __init__.py
│   ├── attacker.py                  # Mô hình kẻ tấn công nghe lén & phát lại (SnifferAttacker)
│   ├── config_loader.py             # Nạp và xác thực config/settings.json
│   ├── kerberos_sim.py              # Mô phỏng Kerberos (AS, TGS, ServiceServer, TGT, ServiceTicket)
│   ├── key_generator.py             # Sinh khóa/tài khoản demo bằng secrets & os.urandom
│   ├── main.py                      # Điểm vào tích hợp chạy toàn bộ kịch bản thực nghiệm
│   ├── proto_v1_plain.py            # Giao thức V1 (Plaintext - dễ bị tấn công phát lại)
│   ├── proto_v2_hash.py             # Giao thức V2 (PBKDF2-HMAC-SHA256 + salt + compare_digest)
│   ├── proto_v3_challenge.py        # Giao thức V3 (Challenge-Response + Nonce + Timestamp + ReplayCache)
│   └── security_audit.py            # Công cụ kiểm toán an toàn mã nguồn (AST-based)
├── tests/
│   ├── __init__.py
│   ├── test_config_and_keys.py
│   ├── test_proto_v1_plain.py
│   ├── test_protocols.py            # 14 ca kiểm thử tự động (chuẩn, biên, lỗi, phát lại)
│   └── test_security_audit.py
├── .gitignore
├── main.py                          # Lệnh chạy nhanh từ thư mục gốc (`python main.py`)
├── README.md
└── README.txt                       # Hướng dẫn nộp bài & tái hiện kết quả theo chuẩn ĐT19
```

---

## 2. Hướng dẫn khởi chạy nhanh (Python 3.10+)

### 2.1. Chạy toàn bộ mô phỏng bằng 1 lệnh
```bash
python main.py
```
Lệnh tự động sinh khóa demo (nếu chưa có) bằng `secrets`/`os.urandom`, chạy tuần tự V1, V2, V3 (kèm tấn công nghe lén/phát lại `SnifferAttacker`) và mô phỏng Kerberos, rồi in bảng đối chiếu kết quả.

### 2.2. Sinh lại khóa và tài khoản demo an toàn (không hard-code)
```bash
python -m src.key_generator --force
```
Lệnh sẽ sinh `data/demo_keys/demo_accounts.json` và `data/demo_keys/kerberos_keys.json` bằng `secrets` và `os.urandom` (các tệp khóa thật tự động được `.gitignore` loại trừ khỏi Git).

### 2.3. Chạy toàn bộ bộ kiểm thử tự động (24 ca)
```bash
pip install pytest
python -m pytest tests/ -v
```

### 2.4. Chạy rà soát an toàn mã nguồn (Task W2-08)
```bash
python -m src.security_audit --write-report
```
Kiểm tra toàn bộ mã nguồn: cấm `random`/`numpy.random`, cấm hard-code khóa bí mật, bắt buộc docstring & tên tác giả đầu mỗi tệp, kiểm tra an toàn `data/demo_keys/`.

### 2.5. Tái tạo bộ sơ đồ tuần tự PNG (Task W1-02)
```bash
python evidence/diagrams/generate_diagrams.py
```
