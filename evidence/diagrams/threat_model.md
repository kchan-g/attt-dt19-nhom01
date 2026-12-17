# Mô hình Mối đe dọa (Threat Model) — ĐT19

- **Đồ án**: An toàn Thông tin (31221010) — ĐT19: Giao thức xác thực thử thách–phản hồi và tấn công phát lại
- **Nhóm**: Nhóm 01
- **Người phụ trách chính**: Tuan (Task `W1-02`)
- **Người phối hợp / Review**: Hoai, Nhuan

---

## 1. Phạm vi hệ thống và Tài sản cần bảo vệ (Assets)

Hệ thống mô phỏng 3 phiên bản giao thức xác thực thử thách–phản hồi (Challenge-Response) tiến hóa từ cơ bản đến tăng cường (**V1**, **V2**, **V3**) và luồng cấp phát vé **Kerberos v5** rút gọn (AS → TGS → Application Server).

| Mã tài sản | Tên tài sản | Yêu cầu an toàn (CIA / Auth) | Hậu quả nếu bị xâm phạm |
| :--- | :--- | :--- | :--- |
| **A1** | Khóa bí mật chia sẻ dài hạn ($K_{C,S}$, $K_C$, $K_{TGS}$, $K_V$) | Tính bí mật tuyệt đối (Confidentiality) | Kẻ tấn công giả mạo hoàn toàn Client, Server hoặc KDC |
| **A2** | Khóa phiên động ($K_{session}$, $K_{c,tgs}$, $K_{c,v}$) | Tính bí mật & tính tươi mới (Freshness) | Giải mã/giả mạo lưu lượng trong phiên hiện tại |
| **A3** | Thông điệp xác thực (Challenge, Response, Ticket, Authenticator) | Tính toàn vẹn & chống phát lại (Integrity, Anti-Replay) | Xâm nhập trái phép mà không cần biết khóa bí mật |
| **A4** | Trạng thái phiên & Bộ nhớ đệm chống phát lại (Nonce Cache / Replay Cache) | Tính sẵn sàng & tính đúng đắn (Availability, Integrity) | Bỏ lọt gói tin phát lại hoặc gây từ chối dịch vụ (DoS) |
| **A5** | Đồng bộ thời gian (Clock Sync giữa Client, KDC, Server) | Độ lệch giới hạn trong $\pm \Delta t$ | Đánh lừa cửa sổ Timestamp hoặc làm từ chối người dùng hợp lệ |

---

## 2. Giả định tin cậy và Biên giới tin cậy (Trust Boundaries)

```text
+--------------------+     Kênh mạng KHÔNG tin cậy     +--------------------+
|   Client (Alice)   | <=============================> |   Server / KDC     |
|  [Vùng tin cậy]    |     (Dolev-Yao Adversary:       |   [Vùng tin cậy]   |
|  Lưu K_c an toàn   |      Mallory / Eve kiểm soát)   |  Lưu K_s, Cache    |
+--------------------+                                 +--------------------+
```

1. **Biên giới tin cậy (Trust Boundary)**: Ranh giới nằm giữa các tiến trình đầu cuối (`Client`, `Server`, `AS`, `TGS`) và kênh truyền mạng (`127.0.0.1` / TCP socket). Mọi dữ liệu đi qua kênh mạng đều bị xem là **không đáng tin cậy**.
2. **Giả định mật mã chuẩn**: Các nguyên thủy mật mã tiêu chuẩn như `HMAC-SHA256`, `PBKDF2-HMAC-SHA256`, `AES-GCM` (nếu dùng mã hóa đối xứng thực tế) và bộ sinh số ngẫu nhiên an toàn mật mã CSPRNG (`secrets` / `os.urandom`) không thể bị phá vỡ bằng vét cạn trong thời gian đa thức.
3. **Giả định thiết bị đầu cuối**: Máy khách và máy chủ không bị chiếm quyền đọc bộ nhớ trực tiếp (ngoài phạm vi malware endpoint); khóa bí mật được nạp từ `data/demo_keys/` sinh bằng CSPRNG và không hard-code trong mã nguồn.

---

## 3. Mô hình kẻ tấn công (Adversary Model — Dolev-Yao)

Kẻ tấn công mạng chủ động **Mallory** (và kẻ nghe lén thụ động **Eve**) tuân theo mô hình chuẩn **Dolev-Yao**:

- **Nghe lén (Eavesdrop)**: Ghi lại toàn bộ gói tin (plaintext, ciphertext, nonce, HMAC, ticket, timestamp) truyền trên đường mạng.
- **Chặn và giữ lại (Intercept / Delay)**: Chặn gói tin, giữ lại để gửi chậm hoặc hủy bỏ gói tin.
- **Phát lại (Replay)**: Gửi lại nguyên vẹn một thông điệp xác thực hoặc một phần thông điệp đã thu thập từ phiên trước (hoặc ngay trong cùng cửa sổ thời gian).
- **Sửa đổi và giả mạo (Tamper / Inject)**: Thay đổi trường `ID`, `Nonce`, `Timestamp`, hoặc ghép mảnh từ nhiều phiên khác nhau.
- **Phản xạ & Phiên song song (Reflection / Parallel Session)**: Mở đồng thời một phiên thứ hai ngược chiều để biến chính nạn nhân thành "oracle" ký/tính MAC hộ kẻ tấn công.
- **Giới hạn**: Mallory **không biết** các khóa bí mật dài hạn ($K$, $K_{TGS}$, $K_V$) và **không thể** đảo ngược hàm băm SHA-256 hay đoán trước đầu ra của `secrets`/`os.urandom`.

---

## 4. Phân tích mối đe dọa theo khung STRIDE

| Chữ cái | Loại mối đe dọa | Kịch bản cụ thể trên ĐT19 | Biện pháp giảm thiểu trong thiết kế |
| :--- | :--- | :--- | :--- |
| **S** — Spoofing | Giả mạo danh tính | Mallory phát lại gói tin đăng nhập V1 của Alice để giả danh Alice; hoặc giả làm Server trong V2 (xác thực 1 chiều). | **V2**: Thêm Nonce 128-bit từ Server. **V3**: Xác thực lẫn nhau (Mutual Auth) bằng cặp $(N_C, N_S)$ và khóa $K$. **Kerberos**: Vé `Ticket` + `Authenticator` + `KRB_AP_REP`. |
| **T** — Tampering | Sửa đổi thông điệp | Mallory sửa trường `ID_c`, `Timestamp` hoặc tráo đổi hướng thông điệp giữa Client và Server. | Tính `HMAC-SHA256` bao phủ **toàn bộ** trường: `Dir \|\| ID_src \|\| ID_dst \|\| N_1 \|\| N_2 \|\| T` và kiểm tra bằng `hmac.compare_digest` (constant-time). |
| **R** — Repudiation | Chối bỏ hành vi | Không có nhật ký kiểm toán xác thực thất bại / phát hiện phát lại. | Ghi log có cấu trúc trong `evidence/logs/` gồm mã phiên, nguyên nhân từ chối (`REPLAY_DETECTED`, `EXPIRED_TIMESTAMP`, `INVALID_MAC`). |
| **I** — Information Disclosure | Lộ lọt thông tin nhạy cảm | Lộ mật khẩu rõ trên mạng; hard-code khóa bí mật trong mã nguồn hoặc commit khóa lên Git. | Không truyền khóa/mật khẩu rõ; sinh khóa bằng `secrets`/`os.urandom`; bỏ qua khóa trong `.gitignore`; kiểm tra tự động bằng `src/security_audit.py`. |
| **D** — Denial of Service | Từ chối dịch vụ | Kẻ tấn công gửi ồ ạt yêu cầu xin Nonce làm tràn bảng `Nonce Cache` / `Replay Cache`. | Giới hạn kích thước gói (`max_message_bytes`), áp dụng TTL tự động dọn dẹp cache (`nonce_ttl_seconds = 30s`, `replay_cache_ttl_seconds = 60s/300s`). |
| **E** — Elevation of Privilege | Leo thang đặc quyền | Kẻ tấn công tái sử dụng `Authenticator` của Alice để gọi dịch vụ trên `APP_SERVER_01` với quyền của Alice. | Trong **V3** và **Kerberos**: kết hợp kiểm tra cửa sổ thời gian `\|T_now - T\| <= Δt` **và** lưu dấu vết vào `Replay Cache` theo khóa `(ID_c, N_c, N_s)` hoặc `(ID_c, T)`. |

---

## 5. Phân tích chi tiết các kịch bản tấn công trên V1, V2, V3 và Kerberos

### 5.1. Tấn công phát lại (Replay Attack)
- **V1**: Dễ tổn thương hoàn toàn. Thông điệp `ID_c || H(Password)` hoặc `ID_c || HMAC(K, ID_c)` là bất biến theo thời gian. Mallory chỉ cần bắt 1 lần và phát lại vô hạn lần.
- **V2**: Chống được phát lại giữa các phiên khác nhau vì Server cấp `N_s` ngẫu nhiên 128-bit cho mỗi lần thử thách và xóa `N_s` ngay sau khi xác minh (one-time challenge).
- **V3**: Chống phát lại hai chiều nhờ kết hợp đồng thời 3 lớp phòng thủ: (1) Nonce 2 chiều $(N_C, N_S)$ sinh từ `secrets`, (2) Dấu thời gian $T_C, T_S$ kiểm tra độ trễ $\Delta t \le 30\text{s}$, và (3) `Replay Cache` từ chối mọi cặp nonce/thông điệp trùng lặp trong vòng đời TTL.
- **Kerberos**: Chống phát lại `Ticket + Authenticator` nhờ kiểm tra `|T_now - T_auth| <= Δt` (mặc định 300s) **kết hợp** `Replay Cache` tại TGS và Server V lưu bộ `(ID_c, T_auth)`. Nếu chỉ kiểm tra Timestamp mà không có Replay Cache, kẻ tấn công vẫn có thể phát lại gói tin trong vòng 300 giây!

### 5.2. Tấn công phản xạ (Reflection Attack) & Phiên song song (Parallel Session)
- **Nguy cơ ở V2**: Nếu mở rộng V2 sang xác thực 2 chiều một cách ngây thơ bằng cùng công thức đối xứng `HMAC(K, N)` mà không gắn nhãn vai trò/hướng truyền, Mallory có thể nhận thử thách $N_S$ từ Server, mở phiên thứ hai giả làm Client gửi chính $N_S$ cho Server (hoặc phản xạ lại thông điệp) để lấy đáp án hợp lệ.
- **Cách V3 khắc phục**: Gắn tường minh thẻ hướng truyền (`"C->S"` vs `"S->C"`), cặp định danh có thứ tự `(ID_c, ID_s)` vs `(ID_s, ID_c)` và thứ tự cặp nonce `(N_c, N_s)` vs `(N_s, N_c)` vào đầu vào của `HMAC-SHA256`. Nhờ đó, một thẻ MAC theo chiều `C->S` không bao giờ hợp lệ ở chiều `S->C`.

### 5.3. Tấn công giả mạo máy chủ (Server Spoofing / MITM)
- **V1 & V2**: Client không xác thực được Server (chỉ có xác thực 1 chiều Client → Server). Mallory có thể đóng giả Server gửi thử thách giả.
- **V3**: Server buộc phải chứng minh sở hữu $K$ bằng cách gửi `Tag_S = HMAC(K, "S->C" || ID_s || ID_c || N_s || N_c || T_s)`.
- **Kerberos**: Ở bước 6 (`KRB_AP_REP`), Server V giải mã `Authenticator_c2` lấy $T_5$ và trả về $E_{K_{c,v}}(T_5 + 1)$, chứng minh Server V thật sự nắm giữ $K_V$ để giải mã được `Ticket_v` và lấy $K_{c,v}$.

### 5.4. Tấn công đoán số ngẫu nhiên (Predictable PRNG)
- Nếu mã nguồn dùng mô-đun `random` (Mersenne Twister — không an toàn mật mã), kẻ tấn công quan sát một số đầu ra có thể khôi phục trạng thái nội bộ và đoán trước `Nonce` hoặc khóa phiên.
- **Phòng thủ**: Bắt buộc sử dụng `secrets` hoặc `os.urandom` và kiểm soát bằng công cụ rà soát mã nguồn `src/security_audit.py` (Task `W2-08`).

---

## 6. Bảng tổng hợp so sánh mức độ an toàn

| Tiêu chí / Mối đe dọa | V1 (Static) | V2 (Nonce 1 chiều) | V3 (Mutual Hardened) | Kerberos v5 (Ticket Flow) |
| :--- | :---: | :---: | :---: | :---: |
| Chống Replay ngoài phiên | ❌ Yếu | ✅ Tốt | ✅ Rất tốt | ✅ Rất tốt |
| Chống Replay trong cửa sổ thời gian | ❌ Yếu | ✅ (Nonce 1 lần) | ✅ (Nonce + Cache) | ✅ (Timestamp + Replay Cache) |
| Chống Server Spoofing (Xác thực lẫn nhau) | ❌ Không | ❌ Không (1 chiều) | ✅ Có | ✅ Có (với `KRB_AP_REP`) |
| Chống Reflection / Parallel Session | ❌ Yếu | ⚠️ Cần ràng buộc | ✅ Có (Direction Tag) | ✅ Có (Cấu trúc gói phân tách) |
| Chống sửa đổi thông điệp (Integrity) | ⚠️ Tùy cài đặt | ✅ HMAC-SHA256 | ✅ HMAC-SHA256 toàn phần | ✅ Mã hóa xác thực / Checksum |
| Sinh khóa phiên (Session Key) | ❌ Không | ❌ Không | ✅ Có ($K_{session}$) | ✅ Có ($K_{c,tgs}, K_{c,v}$) |
| Khả năng mở rộng đa dịch vụ (SSO) | ❌ Kém ($O(N \cdot M)$ khóa) | ❌ Kém | ❌ Kém (cần khóa cặp) | ✅ Tốt (KDC tập trung $O(N+M)$) |
| Phụ thuộc đồng bộ đồng hồ | Không | Không | Có ($\Delta t = 30\text{s}$) | Có ($\Delta t = 300\text{s}$) |
