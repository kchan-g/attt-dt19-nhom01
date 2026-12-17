# Sơ đồ Tuần tự Thông điệp (Sequence Diagrams) — ĐT19

- **Đồ án**: An toàn Thông tin (31221010) — ĐT19: Giao thức xác thực thử thách–phản hồi và tấn công phát lại
- **Nhóm**: Nhóm 01
- **Người phụ trách chính**: Tuan (Task `W1-02`)
- **Người phối hợp / Review**: Hoai, Nhuan

Tài liệu này cung cấp đầy đủ sơ đồ tuần tự dạng **Mermaid** (hiển thị trực tiếp trên GitHub/Markdown) cùng các tệp ảnh **PNG độ phân giải cao** nằm cùng thư mục `evidence/diagrams/` để chèn trực tiếp vào báo cáo Word/Slide:
- `threat_model_dolev_yao.png`
- `v1_sequence_replay.png`
- `v2_sequence_challenge_response.png`
- `v3_sequence_mutual_hardened.png`
- `kerberos_ticket_flow.png`

---

## 1. Kiến trúc Mô hình Mối đe dọa (Dolev-Yao Adversary)

```mermaid
flowchart LR
    C["Client (Alice)<br/>Khóa K / K_c<br/>CSPRNG: secrets"]
    M["Kẻ tấn công Dolev-Yao<br/>(Eve / Mallory)<br/>Nghe lén · Chặn · Sửa · Phát lại · Phản xạ"]
    S["Server / KDC (AS, TGS, App)<br/>Khóa K, K_tgs, K_v<br/>Nonce Cache & Replay Cache"]

    C <-->|"Kênh mạng không tin cậy"| M
    M <-->|"Kênh mạng không tin cậy"| S
```

![Threat Model Dolev-Yao](./threat_model_dolev_yao.png)

---

## 2. Phiên bản V1 — Xác thực Tĩnh & Tấn công Phát lại (Vulnerable)

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Client (Alice)
    actor Mallory as Attacker (Eve/Mallory)
    participant Server as Auth Server (V1)

    rect rgb(235, 248, 255)
        Note over Alice,Server: Phiên 1 — Đăng nhập hợp lệ của Alice
        Alice->>Server: LOGIN(ID_c, H(Password))
        Note over Mallory: Nghe lén & ghi lại nguyên vẹn<br/>gói tin (ID_c, H(Password))
        Server->>Server: So sánh H(Password) == StoredHash[ID_c]
        Server-->>Alice: AUTH_OK (Đăng nhập thành công)
    end

    rect rgb(255, 238, 238)
        Note over Mallory,Server: Phiên 2 — Tấn công Phát lại (Replay Attack)
        Mallory->>Server: REPLAY: LOGIN(ID_c, H(Password))
        Server->>Server: Không kiểm tra Nonce / Timestamp<br/>So sánh H(Password) == StoredHash[ID_c] -> KHỚP!
        Server-->>Mallory: AUTH_OK (TẤN CÔNG THÀNH CÔNG!)
    end
```

![V1 Sequence Diagram](./v1_sequence_replay.png)

---

## 3. Phiên bản V2 — Challenge-Response 1 chiều dùng Nonce (Chống Replay cơ bản)

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Client (Alice)
    actor Mallory as Attacker (Eve/Mallory)
    participant Server as Auth Server (V2)

    rect rgb(235, 250, 240)
        Note over Alice,Server: Phiên 1 — Xác thực Challenge-Response hợp lệ
        Alice->>Server: HELLO(ID_c)
        Server->>Server: Sinh N_s1 = secrets.token_bytes(16)<br/>Lưu N_s1 vào pending_challenges (TTL=30s)
        Server-->>Alice: CHALLENGE(N_s1)
        Alice->>Alice: R_1 = HMAC-SHA256(K, ID_c || N_s1)
        Alice->>Server: RESPONSE(ID_c, R_1)
        Note over Mallory: Nghe lén & lưu lại (N_s1, R_1)
        Server->>Server: Kiểm tra HMAC bằng compare_digest<br/>Xóa N_s1 (dùng 1 lần)
        Server-->>Alice: AUTH_OK
    end

    rect rgb(255, 243, 230)
        Note over Mallory,Server: Phiên 2 — Mallory thử Phát lại R_1 -> BỊ CHẶN
        Mallory->>Server: HELLO(ID_c)
        Server->>Server: Sinh Nonce mới N_s2 != N_s1
        Server-->>Mallory: CHALLENGE(N_s2)
        Mallory->>Server: REPLAY: RESPONSE(ID_c, R_1)
        Server->>Server: R_2* = HMAC-SHA256(K, ID_c || N_s2)<br/>R_1 != R_2* -> TỪ CHỐI!
        Server-->>Mallory: AUTH_FAIL (INVALID_RESPONSE)
    end
```

> **Giới hạn còn lại của V2**: Chỉ xác thực một chiều (Client → Server). Alice chưa xác thực được danh tính của Server và chưa có khóa phiên động.

![V2 Sequence Diagram](./v2_sequence_challenge_response.png)

---

## 4. Phiên bản V3 — Mutual Challenge-Response tăng cường (Nonce 2 chiều + Timestamp + Replay Cache + Direction Tag)

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Client (Alice)
    actor Mallory as Attacker (Mallory)
    participant Server as Auth Server (V3)

    rect rgb(232, 248, 240)
        Note over Alice,Server: Phiên hợp lệ — Xác thực lẫn nhau & Sinh khóa phiên
        Alice->>Alice: Sinh N_c = secrets.token_bytes(16)
        Alice->>Server: INIT(ID_c, N_c)
        Server->>Server: Sinh N_s = secrets.token_bytes(16)
        Server-->>Alice: CHALLENGE(ID_s, N_s)
        Alice->>Alice: Lấy T_c, tính Tag_C = HMAC(K, "C->S" || ID_c || ID_s || N_c || N_s || T_c)
        Alice->>Server: AUTH_C(ID_c, N_c, N_s, T_c, Tag_C)
        Server->>Server: 1. Kiểm tra |T_now - T_c| <= 30s<br/>2. Kiểm tra (ID_c, N_c, N_s) chưa có trong Replay Cache<br/>3. Xác minh Tag_C (compare_digest) & ghi Replay Cache
        Server->>Server: Lấy T_s, tính Tag_S = HMAC(K, "S->C" || ID_s || ID_c || N_s || N_c || T_s)
        Server-->>Alice: AUTH_S(ID_s, N_s, N_c, T_s, Tag_S)
        Alice->>Alice: Kiểm tra |T_now - T_s| <= 30s & Tag_S<br/>Dẫn xuất K_session = HMAC(K, "SESSION" || N_c || N_s)
        Note over Alice,Server: Xác thực 2 chiều thành công — Cùng sở hữu K_session
    end

    rect rgb(255, 238, 238)
        Note over Mallory,Server: Kiểm thử tấn công trên V3 (Replay / Reflection / Tamper)
        Mallory->>Server: REPLAY AUTH_C(ID_c, N_c, N_s, T_c, Tag_C)
        Server-->>Mallory: AUTH_FAIL (REPLAY_DETECTED / EXPIRED_TIMESTAMP)
        Mallory->>Alice: REFLECT Tag_C làm Tag_S
        Alice-->>Mallory: ABORT (INVALID_MAC do "C->S" != "S->C")
    end
```

![V3 Sequence Diagram](./v3_sequence_mutual_hardened.png)

---

## 5. Luồng cấp phát vé Kerberos v5 (AS → TGS → Application Server)

```mermaid
sequenceDiagram
    autonumber
    actor Client as Client (Alice)
    participant AS as Auth Server (AS)
    participant TGS as Ticket Granting Server (TGS)
    participant App as App Server (V)

    rect rgb(235, 245, 255)
        Note over Client,AS: Giai đoạn 1 — AS Exchange (Xin vé TGT)
        Client->>AS: (1) KRB_AS_REQ: ID_c || ID_tgs || T_1 || N_1
        AS->>AS: Sinh K_{c,tgs} bằng CSPRNG<br/>Tạo Ticket_tgs = E_{K_tgs}(K_{c,tgs} || ID_c || AD_c || ID_tgs || T_2 || Life_2)
        AS-->>Client: (2) KRB_AS_REP: E_{K_c}(K_{c,tgs} || ID_tgs || T_2 || Life_2 || N_1) || Ticket_tgs
        Client->>Client: Giải mã bằng K_c -> lấy K_{c,tgs} & kiểm tra N_1
    end

    rect rgb(243, 238, 255)
        Note over Client,TGS: Giai đoạn 2 — TGS Exchange (Đổi TGT lấy Service Ticket)
        Client->>Client: Tạo Auth_c1 = E_{K_{c,tgs}}(ID_c || AD_c || T_3)
        Client->>TGS: (3) KRB_TGS_REQ: ID_v || Ticket_tgs || Auth_c1
        TGS->>TGS: Giải mã Ticket_tgs (K_tgs) & Auth_c1 (K_{c,tgs})<br/>Kiểm tra hạn vé, |T_now - T_3| <= 300s & Replay Cache
        TGS->>TGS: Sinh K_{c,v}, tạo Ticket_v = E_{K_v}(K_{c,v} || ID_c || AD_c || ID_v || T_4 || Life_4)
        TGS-->>Client: (4) KRB_TGS_REP: E_{K_{c,tgs}}(K_{c,v} || ID_v || T_4 || Life_4) || Ticket_v
        Client->>Client: Giải mã bằng K_{c,tgs} -> lấy K_{c,v}
    end

    rect rgb(232, 250, 240)
        Note over Client,App: Giai đoạn 3 — Client/Server Exchange (Truy cập dịch vụ)
        Client->>Client: Tạo Auth_c2 = E_{K_{c,v}}(ID_c || AD_c || T_5)
        Client->>App: (5) KRB_AP_REQ: Ticket_v || Auth_c2
        App->>App: Giải mã Ticket_v (K_v) & Auth_c2 (K_{c,v})<br/>Kiểm tra hạn vé, |T_now - T_5| <= 300s & Replay Cache (ID_c, T_5)
        App-->>Client: (6) KRB_AP_REP: E_{K_{c,v}}(T_5 + 1) [Xác thực Server]
        Client->>Client: Giải mã kiểm tra T_5 + 1 -> Xác thực 2 chiều hoàn tất!
    end
```

![Kerberos Ticket Flow](./kerberos_ticket_flow.png)
