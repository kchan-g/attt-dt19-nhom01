# Ví dụ Tính tay với Tham số Nhỏ (Small-Parameter Worked Examples) — ĐT19

- **Đồ án**: An toàn Thông tin (31221010) — ĐT19: Giao thức xác thực thử thách–phản hồi và tấn công phát lại
- **Nhóm**: Nhóm 01
- **Người phụ trách chính**: Tuan (Task `W1-02`)
- **Người phối hợp / Review**: Hoai, Nhuan

> **Lưu ý học thuật**: Các hàm băm, hàm MAC và phép mã hóa trong tài liệu này sử dụng **tham số số nguyên nhỏ (modulo 97 và XOR 8-bit)** để sinh viên và giảng viên có thể tính kiểm chứng trực tiếp bằng tay từng bước. Trong cài đặt thực tế (`src/`), hệ thống **bắt buộc** dùng `HMAC-SHA256`, `PBKDF2-HMAC-SHA256` và số ngẫu nhiên 128/256-bit từ `secrets`/`os.urandom`.

---

## 1. Quy ước tham số nhỏ chung

| Ký hiệu | Ý nghĩa | Giá trị tham số nhỏ |
| :--- | :--- | :--- |
| $ID_C$ | Định danh Client (Alice) | $5$ |
| $ID_S$ | Định danh Server | $9$ |
| $K$ | Khóa bí mật chia sẻ giữa Alice và Server | $23$ |
| $H_{mini}(x)$ | Hàm băm đồ chơi minh họa V1 | $(7x + 13) \bmod 97$ |
| $\text{MAC}_{mini}(K, m)$ | Hàm MAC đồ chơi minh họa V2, V3 | $(K \cdot m + 17) \bmod 97$ |
| $E_k(x)$ | Phép mã hóa đối xứng đồ chơi minh họa Kerberos | $x \oplus k$ (XOR theo từng số 8-bit) |

---

## 2. Ví dụ 1 — Phiên bản V1 (Xác thực tĩnh & Tấn công phát lại thành công)

### 2.1. Thiết lập
- Mật khẩu số của Alice: $P = 42$.
- Server lưu sẵn giá trị băm hợp lệ của Alice:
  $$H_{mini}(42) = (7 \times 42 + 13) \bmod 97 = (294 + 13) \bmod 97 = 307 \bmod 97$$
  Ta có $97 \times 3 = 291$, suy ra $307 - 291 = \mathbf{16}$.
  Vậy Server lưu bảng tài khoản: `(ID_C = 5, Hash = 16)`.

### 2.2. Phiên 1 — Đăng nhập hợp lệ của Alice (và Eve nghe lén)
1. Alice tính $h = H_{mini}(42) = 16$ và gửi thông điệp:
   $$M_1 = (ID_C = 5,\; h = 16)$$
2. **Eve nghe lén** kênh mạng và ghi lại nguyên văn gói tin $M_1 = (5, 16)$.
3. Server tra cứu $ID_C = 5$, so sánh $16 \stackrel{?}{=} 16$ → **ĐÚNG** → Trả về `AUTH_OK`.

### 2.3. Phiên 2 — Eve thực hiện Replay Attack (KHÔNG cần biết $P = 42$)
1. Một lúc sau, Eve phát lại y nguyên gói tin đã bắt được:
   $$M_{replay} = (ID_C = 5,\; h = 16)$$
2. Server không có Nonce hay Timestamp để kiểm tra tính tươi mới; Server chỉ so sánh $16 \stackrel{?}{=} 16$ → **ĐÚNG** → Trả về `AUTH_OK`!
3. **Kết luận**: V1 bị phá vỡ hoàn toàn bởi Replay Attack dù mật khẩu $P = 42$ chưa từng bị lộ dưới dạng rõ.

---

## 3. Ví dụ 2 — Phiên bản V2 (Challenge-Response 1 chiều dùng Nonce)

### 3.1. Công thức giao thức V2 (tham số nhỏ)
- Server sinh thử thách ngẫu nhiên $N_S$ dùng một lần.
- Thông điệp đầu vào hàm MAC: $m = ID_C + 10 \cdot N_S$.
- Phản hồi của Client: $R = \text{MAC}_{mini}(K, m) = (K \cdot m + 17) \bmod 97$.

### 3.2. Phiên 1 — Xác thực hợp lệ của Alice
1. **Alice → Server**: Gửi yêu cầu đăng nhập `HELLO(ID_C = 5)`.
2. **Server → Alice**: Sinh Nonce phiên 1: $N_{S1} = 19$, lưu $N_{S1}$ vào bộ nhớ tạm đang chờ (pending), rồi gửi `CHALLENGE(N_S1 = 19)`.
3. **Alice tính phản hồi**:
   - $m_1 = ID_C + 10 \cdot N_{S1} = 5 + 10 \times 19 = 195$.
   - $R_1 = (23 \times 195 + 17) \bmod 97 = (4485 + 17) \bmod 97 = 4502 \bmod 97$.
   - Tính chia lấy dư: $97 \times 46 = 4462$, suy ra $4502 - 4462 = \mathbf{40}$.
   - Alice gửi `RESPONSE(ID_C = 5, R_1 = 40)`.
4. **Eve nghe lén**: Ghi lại cặp `(N_S1 = 19, R_1 = 40)`.
5. **Server xác minh**:
   - Tính lại $R_1^* = \text{MAC}_{mini}(23, 195) = 40$.
   - Kiểm tra $R_1 = 40 \stackrel{?}{=} 40$ → **ĐÚNG** → Xóa $N_{S1} = 19$ khỏi bảng pending → Trả về `AUTH_OK`.

### 3.3. Phiên 2 — Eve thử Replay Attack với $R_1 = 40$
1. **Eve → Server**: Giả danh Alice gửi `HELLO(ID_C = 5)`.
2. **Server → Eve**: Sinh Nonce mới $N_{S2} = 42$ (khác $19$) và gửi `CHALLENGE(N_S2 = 42)`.
3. **Eve phát lại**: Vì không có khóa $K = 23$, Eve gửi lại phản hồi cũ `RESPONSE(ID_C = 5, R_1 = 40)`.
4. **Server xác minh**:
   - $m_2 = 5 + 10 \times 42 = 425$.
   - $R_2^* = (23 \times 425 + 17) \bmod 97 = (9775 + 17) \bmod 97 = 9792 \bmod 97$.
   - Tính chia lấy dư: $97 \times 100 = 9700$, suy ra $9792 - 9700 = \mathbf{92}$.
   - So sánh $R_1 = 40 \ne R_2^* = 92$ → **SAI** → Server trả về `AUTH_FAIL (INVALID_RESPONSE)`.
5. **Nhận xét giới hạn của V2**: Replay Attack đã bị chặn, nhưng Alice vẫn **chưa xác thực được Server** (nếu Mallory giả làm Server gửi $N_S$ bất kỳ, Alice vẫn tính phản hồi $R$ gửi đi).

---

## 4. Ví dụ 3 — Phiên bản V3 (Mutual Challenge-Response + Timestamp + Direction Binding)

### 4.1. Công thức giao thức V3 (tham số nhỏ)
- Khóa chia sẻ $K = 23$, $ID_C = 5$, $ID_S = 9$, cửa sổ lệch đồng hồ tối đa $\Delta t = 5$.
- Thẻ hướng truyền: $\text{Dir}_{C\to S} = 1$, $\text{Dir}_{S\to C} = 2$.
- Hàm gom trường đầu vào:
  $$M(\text{dir}, a, b, n_1, n_2, t) = 1\cdot\text{dir} + 3\cdot a + 5\cdot b + 7\cdot n_1 + 11\cdot n_2 + 13\cdot t$$
- Thẻ xác thực:
  $$\text{Tag} = \text{MAC}_{mini}(K, M) = (23 \cdot M + 17) \bmod 97$$
- Khóa phiên dẫn xuất sau khi xác thực 2 chiều thành công:
  $$K_{sess} = \big(K \cdot (N_C + N_S) + 29\big) \bmod 97$$

### 4.2. Luồng xác thực thành công
1. **Bước 1 (Alice → Server)**: Alice sinh $N_C = 12$, gửi `INIT(ID_C = 5, N_C = 12)`.
2. **Bước 2 (Server → Alice)**: Server sinh $N_S = 31$, ghi thời điểm $T_S = 102$ (giả sử bước 3 diễn ra ở $T_C = 100$ khi đồng hồ Client hơi chậm hơn 2 giây, hoặc trong luồng chuẩn Server gửi trước $N_S = 31$):
   - Để khớp luồng 3 thông điệp chuẩn (Client Auth trước, Server Auth sau):
     - **Msg 1 (C → S)**: `INIT(ID_C = 5, N_C = 12)`
     - **Msg 2 (S → C)**: `CHALLENGE(ID_S = 9, N_S = 31)`
     - **Msg 3 (C → S)**: Client lấy mốc thời gian $T_C = 100$, tính $M_C$ và $\text{Tag}_C$:
       $$M_C = 1(1) + 3(5) + 5(9) + 7(12) + 11(31) + 13(100)$$
       $$M_C = 1 + 15 + 45 + 84 + 341 + 1300 = \mathbf{1786}$$
       $$\text{Tag}_C = (23 \times 1786 + 17) \bmod 97 = (41078 + 17) \bmod 97 = 41095 \bmod 97$$
       Kiểm tra: $97 \times 423 = 41031$, suy ra $41095 - 41031 = \mathbf{64}$.
       Alice gửi `AUTH_C(ID_C = 5, N_C = 12, N_S = 31, T_C = 100, Tag_C = 64)`.
3. **Server kiểm tra Msg 3** (tại thời điểm đồng hồ Server $T_{now} = 101$):
   - Kiểm tra Timestamp: $|101 - 100| = 1 \le \Delta t = 5$ → **Hợp lệ**.
   - Kiểm tra Replay Cache: bộ `(ID_C=5, N_C=12, N_S=31)` chưa tồn tại → **Hợp lệ** → Lưu vào Replay Cache.
   - Tính lại $\text{Tag}_C^* = 64 = \text{Tag}_C$ → **Client được xác thực!**
4. **Msg 4 (Server → Alice — Xác thực Server)**: Server lấy $T_S = 102$, dùng $\text{Dir}_{S\to C} = 2$, đảo thứ tự định danh `(ID_S=9, ID_C=5)` và đảo thứ tự nonce `(N_S=31, N_C=12)`:
   $$M_S = 1(2) + 3(9) + 5(5) + 7(31) + 11(12) + 13(102)$$
   $$M_S = 2 + 27 + 25 + 217 + 132 + 1326 = \mathbf{1729}$$
   $$\text{Tag}_S = (23 \times 1729 + 17) \bmod 97 = (39767 + 17) \bmod 97 = 39784 \bmod 97$$
   Kiểm tra: $97 \times 410 = 39770$, suy ra $39784 - 39770 = \mathbf{14}$.
   Server gửi `AUTH_S(ID_S = 9, N_S = 31, N_C = 12, T_S = 102, Tag_S = 14)`.
5. **Alice kiểm tra Msg 4** (tại $T_{now} = 102$):
   - $|102 - 102| = 0 \le 5$ và $\text{Tag}_S^* = 14 = \text{Tag}_S$ → **Server được xác thực (Mutual Auth thành công)!**
6. **Cả hai bên cùng dẫn xuất khóa phiên $K_{sess}$**:
   $$K_{sess} = \big(23 \times (12 + 31) + 29\big) \bmod 97 = (23 \times 43 + 29) \bmod 97 = 1018 \bmod 97$$
   Kiểm tra: $97 \times 10 = 970$, suy ra $1018 - 970 = \mathbf{48}$.

### 4.3. Kiểm chứng 3 ca tấn công trên V3 (tính tay)
1. **Ca A — Replay Attack trong cùng cửa sổ thời gian** ($T_{now} = 103$, vẫn thỏa $|103 - 100| = 3 \le 5$):
   - Mallory gửi lại nguyên gói `AUTH_C(5, 12, 31, 100, Tag_C = 64)`.
   - Server kiểm tra Replay Cache thấy khóa `(5, 12, 31)` đã được ghi nhận → **TỪ CHỐI (`REPLAY_DETECTED`)**.
   - Nếu Mallory phát lại trễ hơn ở $T_{now} = 110$: $|110 - 100| = 10 > 5$ → **TỪ CHỐI (`EXPIRED_TIMESTAMP`)**.
2. **Ca B — Reflection Attack** (Mallory phản xạ `Tag_C = 64` làm câu trả lời chiều `S -> C` tại $T = 100$):
   - Giá trị `Tag` kỳ vọng theo chiều `S -> C` tại $T = 100$:
     $$M_{ref} = 1(2) + 3(9) + 5(5) + 7(31) + 11(12) + 13(100) = 1703$$
     $$\text{Tag}_{ref}^* = (23 \times 1703 + 17) \bmod 97 = 39186 \bmod 97 = \mathbf{95} \quad (97 \times 403 = 39091,\; 39186 - 39091 = 95)$$
   - So sánh $\text{Tag}_C = 64 \ne 95$ → **TỪ CHỐI (`INVALID_MAC`)**.
3. **Ca C — Tampering Attack** (Mallory sửa $T_C$ từ $100 \to 101$ để kéo dài thời hạn gói tin):
   - Server tính $M_{tamp} = 1786 + 13(1) = 1799$.
   - $\text{Tag}_{tamp}^* = (23 \times 1799 + 17) \bmod 97 = 41394 \bmod 97 = \mathbf{72}$ ($97 \times 426 = 41322,\; 41394 - 41322 = 72$).
   - So sánh $\text{Tag}_C = 64 \ne 72$ → **TỪ CHỐI (`INVALID_MAC`)**.

---

## 5. Ví dụ 4 — Luồng vé Kerberos v5 với Tham số Nhỏ

### 5.1. Thiết lập khóa và định danh
- Định danh: $ID_C = 5$ (Alice), $AD_C = 10$ (địa chỉ mạng rút gọn), $ID_{tgs} = 2$, $ID_V = 9$ (App Server).
- Khóa dài hạn (8-bit):
  - $K_C = 15$ (`00001111`) — chia sẻ giữa Alice và AS
  - $K_{tgs} = 27$ (`00011011`) — chia sẻ giữa AS và TGS
  - $K_V = 43$ (`00101011`) — chia sẻ giữa TGS và Server V
- Khóa phiên động sinh bởi KDC:
  - AS sinh $K_{c,tgs} = 18$ (`00010010`)
  - TGS sinh $K_{c,v} = 34$ (`00100010`)
- Phép mã hóa đồ chơi: $E_k([x_1, x_2, \dots]) = [x_1 \oplus k,\; x_2 \oplus k,\; \dots]$; phép giải mã $D_k(y) = y \oplus k$.
- Cửa sổ lệch đồng hồ: $\Delta t = 5$.

### 5.2. Giai đoạn 1 — AS Exchange (Xin vé TGT)
- **Msg 1 (`KRB_AS_REQ`, Alice → AS)**:
  Gửi rõ: `(ID_C = 5, ID_tgs = 2, T_1 = 100, N_1 = 77)`.
- **AS xử lý**:
  1. Tạo khóa phiên $K_{c,tgs} = 18$, $T_2 = 101$, $\text{Life}_2 = 60$.
  2. Mã hóa $\text{Ticket}_{tgs}$ bằng $K_{tgs} = 27$:
     - Bản rõ: $[K_{c,tgs}, ID_C, AD_C, ID_{tgs}, T_2, \text{Life}_2] = [18, 5, 10, 2, 101, 60]$.
     - XOR từng phần tử với $27$:
       - $18 \oplus 27 = 9$, $5 \oplus 27 = 30$, $10 \oplus 27 = 17$, $2 \oplus 27 = 25$, $101 \oplus 27 = 126$, $60 \oplus 27 = 39$.
     - Kết quả: $\text{Ticket}_{tgs} = \mathbf{[9, 30, 17, 25, 126, 39]}$.
  3. Mã hóa phần phản hồi cho Alice bằng $K_C = 15$:
     - Bản rõ: $[K_{c,tgs}, ID_{tgs}, T_2, \text{Life}_2, N_1] = [18, 2, 101, 60, 77]$.
     - XOR từng phần tử với $15$:
       - $18 \oplus 15 = 29$, $2 \oplus 15 = 13$, $101 \oplus 15 = 106$, $60 \oplus 15 = 51$, $77 \oplus 15 = 66$.
     - Kết quả: $C_{AS} = \mathbf{[29, 13, 106, 51, 66]}$.
- **Msg 2 (`KRB_AS_REP`, AS → Alice)**: Gửi $(C_{AS}, \text{Ticket}_{tgs})$.
- **Alice giải mã**: Dùng $K_C = 15$ giải mã $C_{AS} \oplus 15 = [18, 2, 101, 60, 77]$, khớp $N_1 = 77$ và thu được $K_{c,tgs} = 18$ (Alice không thể giải mã $\text{Ticket}_{tgs}$ vì không biết $K_{tgs}$).

### 5.3. Giai đoạn 2 — TGS Exchange (Đổi TGT lấy Service Ticket)
- **Alice tạo `Authenticator_c1`** tại $T_3 = 105$ bằng $K_{c,tgs} = 18$:
  - Bản rõ: $[ID_C, AD_C, T_3] = [5, 10, 105]$.
  - XOR với $18$: $5 \oplus 18 = 23,\; 10 \oplus 18 = 24,\; 105 \oplus 18 = 123$.
  - Kết quả: $\text{Auth}_{c1} = \mathbf{[23, 24, 123]}$.
- **Msg 3 (`KRB_TGS_REQ`, Alice → TGS)**: Gửi `(ID_V = 9, Ticket_tgs = [9, 30, 17, 25, 126, 39], Auth_c1 = [23, 24, 123])`.
- **TGS xác minh** (tại $T_{now} = 106$):
  1. Giải mã $\text{Ticket}_{tgs} \oplus 27 = [18, 5, 10, 2, 101, 60]$ → lấy $K_{c,tgs} = 18$, kiểm tra hạn vé $101 + 60 = 161 \ge 106$ (còn hạn).
  2. Giải mã $\text{Auth}_{c1} \oplus 18 = [5, 10, 105]$ → kiểm tra $ID_C = 5$ và $AD_C = 10$ khớp vé, $|106 - 105| = 1 \le 5$, và `(5, 105)` chưa có trong Replay Cache của TGS → ghi `(5, 105)` vào cache.
  3. Sinh $K_{c,v} = 34$, $T_4 = 106$, $\text{Life}_4 = 30$:
     - $\text{Ticket}_V = [34, 5, 10, 9, 106, 30] \oplus 43 = \mathbf{[9, 46, 33, 34, 65, 53]}$.
     - $C_{TGS} = [34, 9, 106, 30] \oplus 18 = \mathbf{[48, 27, 120, 12]}$.
- **Msg 4 (`KRB_TGS_REP`, TGS → Alice)**: Gửi $(C_{TGS}, \text{Ticket}_V)$.
- **Alice giải mã**: $C_{TGS} \oplus 18 = [34, 9, 106, 30]$ → thu được khóa phiên dịch vụ $K_{c,v} = 34$.

### 5.4. Giai đoạn 3 — Client/Server Exchange (Truy cập Server V & Chống phát lại)
- **Alice tạo `Authenticator_c2`** tại $T_5 = 110$ bằng $K_{c,v} = 34$:
  - Bản rõ: $[ID_C, AD_C, T_5] = [5, 10, 110]$.
  - XOR với $34$: $5 \oplus 34 = 39,\; 10 \oplus 34 = 40,\; 110 \oplus 34 = 76$.
  - Kết quả: $\text{Auth}_{c2} = \mathbf{[39, 40, 76]}$.
- **Msg 5 (`KRB_AP_REQ`, Alice → Server V)**: Gửi `(Ticket_V = [9, 46, 33, 34, 65, 53], Auth_c2 = [39, 40, 76])`.
- **Server V xác minh** (tại $T_{now} = 111$):
  1. Giải mã $\text{Ticket}_V \oplus 43 = [34, 5, 10, 9, 106, 30]$ → lấy $K_{c,v} = 34$, kiểm tra hạn vé $106 + 30 = 136 \ge 111$ → Hợp lệ.
  2. Giải mã $\text{Auth}_{c2} \oplus 34 = [5, 10, 110]$ → khớp $ID_C = 5, AD_C = 10$, kiểm tra $|111 - 110| = 1 \le 5$ → Hợp lệ.
  3. Kiểm tra Replay Cache của Server V: `(ID_C=5, T_5=110)` chưa từng thấy → Lưu `(5, 110)` vào cache.
- **Msg 6 (`KRB_AP_REP`, Server V → Alice — Xác thực lẫn nhau)**:
  - Server V tính $T_5 + 1 = 111$, mã hóa bằng $K_{c,v} = 34$: $111 \oplus 34 = \mathbf{77}$.
  - Alice giải mã $77 \oplus 34 = 111 = T_5 + 1$ → Xác nhận đúng là Server V thật!
- **Kiểm chứng Replay Attack trên `KRB_AP_REQ`**:
  - Giả sử ở $T_{now} = 112$ (vẫn trong cửa sổ $\Delta t = 5$), Eve phát lại y nguyên Msg 5 `([9, 46, 33, 34, 65, 53], [39, 40, 76])`.
  - Server V giải mã thấy `(ID_C=5, T_5=110)` **đã tồn tại** trong Replay Cache → lập tức từ chối (`KRB_AP_ERR_REPEAT`)!
  - Nếu Eve phát lại ở $T_{now} = 120$: $|120 - 110| = 10 > 5$ → từ chối ngay bởi bộ kiểm tra độ lệch thời gian (`KRB_AP_ERR_SKEW`).
