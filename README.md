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
│       └── security_audit_report.md # Báo cáo rà soát an toàn mã nguồn (W2-08)
├── src/
│   ├── __init__.py
│   ├── config_loader.py             # Nạp và xác thực config/settings.json
│   ├── key_generator.py             # Sinh khóa/tài khoản demo bằng secrets & os.urandom
│   └── security_audit.py            # Công cụ kiểm toán an toàn mã nguồn (AST-based)
├── tests/
│   ├── __init__.py
│   ├── test_config_and_keys.py
│   └── test_security_audit.py
├── .gitignore
└── README.md
```

---

## 2. Hướng dẫn khởi chạy nhanh

### 2.1. Sinh khóa và tài khoản demo an toàn (không hard-code)
```bash
python -m src.key_generator --force
```
Lệnh sẽ sinh `data/demo_keys/demo_accounts.json` và `data/demo_keys/kerberos_keys.json` bằng `secrets` và `os.urandom` (các tệp khóa thật tự động được `.gitignore` loại trừ khỏi Git).

### 2.2. Chạy kiểm thử đơn vị
```bash
python -m unittest discover -s tests -v
```

### 2.3. Chạy rà soát an toàn mã nguồn (Task W2-08)
```bash
python -m src.security_audit --write-report
```
Kiểm tra toàn bộ mã nguồn: cấm `random`/`numpy.random`, cấm hard-code khóa bí mật, bắt buộc docstring & tên tác giả đầu mỗi tệp, kiểm tra an toàn `data/demo_keys/`.

### 2.4. Tái tạo bộ sơ đồ tuần tự PNG (Task W1-02)
```bash
python evidence/diagrams/generate_diagrams.py
```
