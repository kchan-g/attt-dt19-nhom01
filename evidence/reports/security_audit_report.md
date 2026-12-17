# Báo cáo Rà soát An toàn Mã nguồn (Security Audit Report) — Task W2-08

- **Đồ án**: An toàn Thông tin (31221010) — ĐT19: Giao thức xác thực thử thách–phản hồi và tấn công phát lại
- **Người phụ trách chính**: Tuan (Nhóm 01)
- **Người phối hợp / Review**: Cả nhóm
- **Thời điểm kiểm toán (UTC)**: `2026-12-17T08:27:50.416258+00:00`
- **Trạng thái tổng thể**: **PASS (ĐẠT TOÀN BỘ TIÊU CHÍ)**

---

## 1. Bộ tiêu chí kiểm tra tự động (`src/security_audit.py`)

| Mã quy tắc | Nội dung kiểm tra | Phương pháp |
| :--- | :--- | :--- |
| `NO_INSECURE_RANDOM` | Cấm dùng `random` / `numpy.random` (bắt buộc CSPRNG `secrets`/`os.urandom`) | Phân tích cây cú pháp AST (`Import`, `ImportFrom`, `Call`) |
| `NO_HARDCODED_SECRETS` | Cấm hard-code khóa bí mật, mật khẩu, PEM private key trong mã nguồn | Phân tích AST (`Assign`, `AnnAssign`) + nhận diện hex/PEM |
| `MODULE_DOCSTRING_REQUIRED` | Mọi tệp `.py` phải có module docstring đầu tệp | `ast.get_docstring(tree)` |
| `AUTHOR_HEADER_REQUIRED` | Mọi tệp `.py` phải có tên tác giả (`Author:` / `Tác giả:` / `__author__`) | Kiểm tra header 35 dòng đầu & `__author__` |
| `DEMO_KEYS_*` | Bảo vệ `data/demo_keys/` trong `.gitignore`, kiểm tra entropy >= 128-bit & CSPRNG | Kiểm tra `.gitignore` & JSON schema |

---

## 2. Danh sách tệp mã nguồn đã rà soát

Tổng số tệp Python đã phân tích: **8**

| STT | Tệp mã nguồn | Kết quả |
| :---: | :--- | :---: |
| 1 | `src/__init__.py` | ✅ PASS |
| 2 | `src/config_loader.py` | ✅ PASS |
| 3 | `src/key_generator.py` | ✅ PASS |
| 4 | `src/security_audit.py` | ✅ PASS |
| 5 | `tests/__init__.py` | ✅ PASS |
| 6 | `tests/test_config_and_keys.py` | ✅ PASS |
| 7 | `tests/test_security_audit.py` | ✅ PASS |
| 8 | `evidence/diagrams/generate_diagrams.py` | ✅ PASS |

---

## 3. Kiểm tra an toàn thư mục khóa demo (`data/demo_keys/` & `.gitignore`)

- [PASS] `.gitignore` đã loại trừ các tệp khóa sinh động `data/demo_keys/*.json` và `*.key`.
- [PASS] Tệp mẫu `data/demo_keys/demo_accounts.example.json` chỉ chứa placeholder an toàn.
- [PASS] Tệp mẫu `data/demo_keys/kerberos_keys.example.json` chỉ chứa placeholder an toàn.
- [PASS] `data/demo_keys/demo_accounts.json` đạt chuẩn CSPRNG (secrets + os.urandom) với 9 khóa/salt >= 128-bit.
- [PASS] `data/demo_keys/kerberos_keys.json` đạt chuẩn CSPRNG (secrets + os.urandom) với 6 khóa/salt >= 128-bit.

---

## 4. Chi tiết phát hiện (Findings)

Không phát hiện bất kỳ vi phạm an toàn mã nguồn nào (`0 ERROR`, `0 WARNING`).

---

## 5. Hướng dẫn tái chạy kiểm toán khi các thành viên merge nhánh mới

```bash
python -m src.security_audit --write-report
```

Lệnh trả về mã thoát `0` khi đạt toàn bộ tiêu chí và `1` nếu phát hiện vi phạm (phù hợp tích hợp CI/Review PR).
