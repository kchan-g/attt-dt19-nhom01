# Bảng đối chiếu kết quả thực nghiệm V1, V2, V3 và Kerberos (ĐT19 - Nhóm 01)

> **Tác giả tổng hợp:** Trang (Nhóm 01 - ĐT19) — Tác vụ W2-07  
> **Lưu ý:** Toàn bộ thử nghiệm thực hiện trên môi trường lab cục bộ (`127.0.0.1`) với khóa sinh bằng CSPRNG (`secrets` + `os.urandom`), CHỈ DÙNG ĐỂ DEMO.

## 1. So sánh đặc tính bảo mật & kết quả tấn công nghe lén / phát lại

| Tiêu chí đánh giá | V1 (Plaintext) | V2 (PBKDF2-HMAC-SHA256 + Salt) | V3 (Challenge-Response + Nonce + TS) | Kerberos v5 (AS / TGS / Service) |
| :--- | :---: | :---: | :---: | :---: |
| **Truyền mật khẩu rõ trên mạng** | **Có (Lộ hoàn toàn)** | Không (chỉ gửi digest) | Không (chỉ gửi HMAC) | Không (chỉ dùng vé & Authenticator) |
| **Lưu trữ an toàn phía Server** | Hash đối chiếu | PBKDF2-HMAC-SHA256 + Salt | Shared key + `hmac.compare_digest` | KDC tách biệt khóa AS/TGS/Service |
| **Dùng Nonce tươi mới (`secrets`)** | Không | Không | **Có (128-bit `secrets.token_bytes`)** | Có (Authenticator + khóa phiên) |
| **Kiểm tra cửa sổ Timestamp** | Không | Không | **Có (`±30s`)** | **Có (`±300s` + hạn vé TGT/ST)** |
| **Bộ nhớ đệm chống Replay (`ReplayCache`)** | Không | Không | **Có (TTL 60s)** | Kiểm tra hạn vé & Authenticator |
| **Xác thực lẫn nhau (`Mutual Auth`)** | Không | Không | **Có (`C->S` và `S->C`)** | **Có (`AP_REQ` / `AP_REP`)** |
| **Kết quả khi `SnifferAttacker` phát lại** | **BỊ TẤN CÔNG (Pass giả mạo)** | **Bản băm tĩnh vẫn phát lại được** | **BỊ CHẶN 100% (`REPLAY_DETECTED`)** | **TỪ CHỐI VÉ HẾT HẠN / SAI KHÓA** |

## 2. Tệp minh chứng thực nghiệm đi kèm

* `evidence/logs/proto_v1_plain.log`: Nhật ký đăng nhập V1 (kể cả phiên bị phát lại).
* `evidence/logs/proto_v2_hash.log`: Nhật ký xác minh PBKDF2 + `hmac.compare_digest`.
* `evidence/logs/proto_v3_challenge.log`: Nhật ký cấp challenge, xác thực lẫn nhau và chặn `V3_REPLAY_BLOCKED`.
* `evidence/logs/kerberos_sim.log`: Nhật ký cấp `TGT`, `ServiceTicket` và từ chối vé hết hạn.
* `evidence/logs/attacker_replay.log`: Nhật ký nghe lén (`SNIFF`) và phát lại (`REPLAY`) của `SnifferAttacker`.
* `evidence/captures/captured_packets.json`: Dữ liệu các gói tin bắt được trên kênh truyền giả lập.
