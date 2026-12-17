"""Script sinh bộ sơ đồ tuần tự và sơ đồ mô hình mối đe dọa dạng PNG độ phân giải cao.

Tạo 5 sơ đồ chuẩn báo cáo trong evidence/diagrams/:
1. threat_model_dolev_yao.png
2. v1_sequence_replay.png
3. v2_sequence_challenge_response.png
4. v3_sequence_mutual_hardened.png
5. kerberos_ticket_flow.png

Author: Tuan (Nhóm 01 - ĐT19)
Task: W1-02 - Thiết kế Lý thuyết & Sơ đồ
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

__author__ = "Tuan"

OUTPUT_DIR = Path(__file__).resolve().parent

plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Arial", "Segoe UI"]
plt.rcParams["axes.unicode_minus"] = False


def _draw_sequence_diagram(
    title: str,
    subtitle: str,
    actors: list[tuple[str, str]],
    phases: list[dict[str, Any]],
    output_path: Path,
    figsize: tuple[float, float] = (13.0, 8.5),
) -> None:
    """Vẽ sơ đồ tuần tự thông điệp chất lượng cao bằng matplotlib.

    Args:
        title: Tiêu đề chính của sơ đồ.
        subtitle: Dòng phụ chú mô tả mục tiêu sơ đồ.
        actors: Danh sách cặp (tên thực thể, mã màu nền hộp).
        phases: Danh sách các giai đoạn (mỗi giai đoạn gồm tiêu đề, màu nền và danh sách bước).
        output_path: Đường dẫn xuất ảnh PNG.
        figsize: Kích thước hình theo inch (width, height).
    """
    total_rows = 0
    for phase in phases:
        total_rows += 1.15 + len(phase["steps"]) * 1.15 + 0.35

    fig, ax = plt.subplots(figsize=figsize, dpi=200)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")

    num_actors = len(actors)
    x_positions = [1.55 + i * (9.9 / max(num_actors - 1, 1)) for i in range(num_actors)]
    top_y = total_rows + 1.8

    ax.set_xlim(0.0, 13.0)
    ax.set_ylim(-0.6, top_y + 1.45)
    ax.axis("off")

    # Tiêu đề
    ax.text(6.5, top_y + 1.05, title, ha="center", va="center", fontsize=15, fontweight="bold", color="#1B2A4A")
    ax.text(6.5, top_y + 0.52, subtitle, ha="center", va="center", fontsize=10, color="#4A5568")

    # Đường đời (lifelines) và hộp Actor trên/dưới
    box_w = 2.45 if num_actors <= 3 else 2.25
    box_h = 0.72
    actor_y_top = top_y - 0.25
    actor_y_bot = -0.15

    for idx, (label, color) in enumerate(actors):
        x = x_positions[idx]
        ax.plot([x, x], [actor_y_bot + box_h / 2, actor_y_top - box_h / 2], linestyle="--", color="#94A3B8", linewidth=1.2, zorder=1)
        for y_box in (actor_y_top, actor_y_bot):
            rect = FancyBboxPatch(
                (x - box_w / 2, y_box - box_h / 2),
                box_w,
                box_h,
                boxstyle="round,pad=0.06,rounding_size=0.14",
                facecolor=color,
                edgecolor="#1E293B",
                linewidth=1.3,
                zorder=4,
            )
            ax.add_patch(rect)
            ax.text(x, y_box, label, ha="center", va="center", fontsize=9.8, fontweight="bold", color="#FFFFFF", zorder=5)

    # Vẽ từng giai đoạn & thông điệp
    cur_y = actor_y_top - 0.85
    for phase in phases:
        steps = phase["steps"]
        phase_height = 0.65 + len(steps) * 1.15
        phase_bottom = cur_y - phase_height

        # Khung nền phase
        bg_rect = FancyBboxPatch(
            (0.28, phase_bottom),
            12.44,
            phase_height,
            boxstyle="round,pad=0.04,rounding_size=0.12",
            facecolor=phase["bg"],
            edgecolor=phase["border"],
            linewidth=1.2,
            zorder=0,
        )
        ax.add_patch(bg_rect)

        # Nhãn phase
        ax.text(
            0.52,
            cur_y - 0.30,
            phase["title"],
            ha="left",
            va="center",
            fontsize=9.8,
            fontweight="bold",
            color=phase["title_color"],
            zorder=2,
        )

        step_y = cur_y - 0.92
        for step in steps:
            kind = step.get("kind", "msg")
            if kind == "note":
                actor_idx = step["actor"]
                nw = step.get("width", 4.1)
                cx = max(0.55 + nw / 2.0, min(12.45 - nw / 2.0, x_positions[actor_idx]))
                nh = 0.72
                note_box = FancyBboxPatch(
                    (cx - nw / 2, step_y - nh / 2),
                    nw,
                    nh,
                    boxstyle="round,pad=0.05,rounding_size=0.10",
                    facecolor=step.get("bg", "#FFFBEB"),
                    edgecolor=step.get("border", "#D97706"),
                    linewidth=1.1,
                    zorder=4,
                )
                ax.add_patch(note_box)
                ax.text(cx, step_y, step["text"], ha="center", va="center", fontsize=8.3, color="#1F2937", zorder=5)
            else:
                src = x_positions[step["from"]]
                dst = x_positions[step["to"]]
                color = step.get("color", "#1E40AF")
                linestyle = "--" if step.get("dashed", False) else "-"

                if src == dst:
                    # Tự xử lý (self-call)
                    loop_w = 0.95
                    ax.plot([src, src + loop_w, src + loop_w, src + 0.08], [step_y + 0.16, step_y + 0.16, step_y - 0.20, step_y - 0.20], color=color, linewidth=1.6, zorder=3)
                    arrow = FancyArrowPatch((src + 0.25, step_y - 0.20), (src, step_y - 0.20), arrowstyle="-|>", mutation_scale=13, color=color, linewidth=1.6, zorder=3)
                    ax.add_patch(arrow)
                    ax.text(src + loop_w + 0.14, step_y - 0.02, step["text"], ha="left", va="center", fontsize=8.5, color="#111827", fontweight="normal", zorder=5)
                else:
                    arrow = FancyArrowPatch(
                        (src, step_y),
                        (dst, step_y),
                        arrowstyle="-|>",
                        mutation_scale=15,
                        color=color,
                        linewidth=1.8,
                        linestyle=linestyle,
                        zorder=3,
                    )
                    ax.add_patch(arrow)
                    mid_x = (src + dst) / 2.0
                    ax.text(
                        mid_x,
                        step_y + 0.20,
                        step["text"],
                        ha="center",
                        va="bottom",
                        fontsize=8.6,
                        fontweight="bold" if step.get("bold", False) else "normal",
                        color=color,
                        bbox={"boxstyle": "round,pad=0.16", "facecolor": "#FFFFFF", "edgecolor": "none", "alpha": 0.88},
                        zorder=5,
                    )
            step_y -= 1.15

        cur_y = phase_bottom - 0.35

    fig.tight_layout(pad=0.4)
    fig.savefig(output_path, dpi=200, bbox_inches="tight")
    plt.close(fig)


def generate_threat_model_diagram(output_path: Path) -> None:
    """Vẽ sơ đồ kiến trúc Mô hình Mối đe dọa Dolev-Yao."""
    fig, ax = plt.subplots(figsize=(13.5, 6.6), dpi=200)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 13.5)
    ax.set_ylim(0, 6.7)
    ax.axis("off")

    ax.text(6.75, 6.32, "MÔ HÌNH MỐI ĐE DỌA (DOLEV-YAO ADVERSARY MODEL) — ĐT19", ha="center", va="center", fontsize=14, fontweight="bold", color="#1B2A4A")
    ax.text(6.75, 5.88, "Biên giới tin cậy (Trust Boundaries), tài sản mật mã và năng lực kẻ tấn công trên kênh mạng", ha="center", va="center", fontsize=9.8, color="#4A5568")

    # Vùng tin cậy Client
    client_zone = FancyBboxPatch((0.30, 1.55), 3.45, 3.85, boxstyle="round,pad=0.06,rounding_size=0.18", facecolor="#EFF6FF", edgecolor="#2563EB", linewidth=1.6, linestyle="--")
    ax.add_patch(client_zone)
    ax.text(2.025, 5.15, "VÙNG TIN CẬY CLIENT", ha="center", va="center", fontsize=9.2, fontweight="bold", color="#1D4ED8")

    client_box = FancyBboxPatch((0.52, 2.15), 3.01, 2.65, boxstyle="round,pad=0.06,rounding_size=0.15", facecolor="#1D4ED8", edgecolor="#1E293B", linewidth=1.4)
    ax.add_patch(client_box)
    ax.text(2.025, 4.35, "Client (Alice)", ha="center", va="center", fontsize=11.0, fontweight="bold", color="#FFFFFF")
    ax.text(2.025, 3.22, "• Lưu khóa bí mật K / K_c\n• Sinh Nonce (secrets)\n• Tính HMAC-SHA256\n• Kiểm tra Timestamp & Tag_S", ha="center", va="center", fontsize=8.4, color="#E0E7FF", linespacing=1.55)

    # Vùng không tin cậy + Kẻ tấn công ở giữa
    untrust_zone = FancyBboxPatch((4.25, 1.55), 5.00, 3.85, boxstyle="round,pad=0.06,rounding_size=0.18", facecolor="#FEF2F2", edgecolor="#DC2626", linewidth=1.6)
    ax.add_patch(untrust_zone)
    ax.text(6.75, 5.15, "KÊNH MẠNG KHÔNG TIN CẬY (MITM)", ha="center", va="center", fontsize=9.2, fontweight="bold", color="#B91C1C")

    attacker_box = FancyBboxPatch((4.52, 1.85), 4.46, 2.95, boxstyle="round,pad=0.06,rounding_size=0.15", facecolor="#DC2626", edgecolor="#7F1D1D", linewidth=1.4)
    ax.add_patch(attacker_box)
    ax.text(6.75, 4.38, "Kẻ tấn công Dolev-Yao (Eve / Mallory)", ha="center", va="center", fontsize=9.8, fontweight="bold", color="#FFFFFF")
    ax.text(
        6.75,
        3.02,
        "1. Nghe lén (Sniffing) mọi gói tin\n"
        "2. Phát lại (Replay Attack) gói cũ\n"
        "3. Phản xạ / Phiên song song (Reflection)\n"
        "4. Chặn, sửa đổi, giả mạo Server (MITM)\n"
        "✖ Giới hạn: Không biết K, không phá SHA-256",
        ha="center",
        va="center",
        fontsize=8.3,
        color="#FEE2E2",
        linespacing=1.48,
    )

    # Vùng tin cậy Server / KDC
    server_zone = FancyBboxPatch((9.75, 1.55), 3.45, 3.85, boxstyle="round,pad=0.06,rounding_size=0.18", facecolor="#ECFDF5", edgecolor="#059669", linewidth=1.6, linestyle="--")
    ax.add_patch(server_zone)
    ax.text(11.475, 5.15, "VÙNG TIN CẬY SERVER / KDC", ha="center", va="center", fontsize=9.2, fontweight="bold", color="#047857")

    server_box = FancyBboxPatch((9.97, 2.15), 3.01, 2.65, boxstyle="round,pad=0.06,rounding_size=0.15", facecolor="#047857", edgecolor="#1E293B", linewidth=1.4)
    ax.add_patch(server_box)
    ax.text(11.475, 4.35, "Server / KDC (AS, TGS)", ha="center", va="center", fontsize=10.3, fontweight="bold", color="#FFFFFF")
    ax.text(11.475, 3.22, "• Lưu K, K_tgs, K_v (demo_keys)\n• Nonce Cache (dùng 1 lần)\n• Replay Cache (TTL 60-300s)\n• Cấp Ticket & K_session", ha="center", va="center", fontsize=8.3, color="#D1FAE5", linespacing=1.55)

    # Mũi tên hai chiều qua kẻ tấn công
    arr1 = FancyArrowPatch((3.58, 3.45), (4.46, 3.45), arrowstyle="<|-|>", mutation_scale=15, color="#334155", linewidth=2.0)
    arr2 = FancyArrowPatch((9.04, 3.45), (9.92, 3.45), arrowstyle="<|-|>", mutation_scale=15, color="#334155", linewidth=2.0)
    ax.add_patch(arr1)
    ax.add_patch(arr2)

    # Thanh phòng thủ phía dưới (chia 2 dòng gọn trong khung)
    defense_box = FancyBboxPatch((0.30, 0.25), 12.90, 0.98, boxstyle="round,pad=0.05,rounding_size=0.12", facecolor="#F8FAFC", edgecolor="#64748B", linewidth=1.2)
    ax.add_patch(defense_box)
    ax.text(
        6.75,
        0.74,
        "Cơ chế phòng thủ tăng cường (V3 & Kerberos):\n"
        "CSPRNG (secrets/os.urandom)  +  Nonce 2 chiều (128-bit)  +  Timestamp (±Δt)  +  Replay Cache  +  Direction Binding (\"C->S\"/\"S->C\")  +  HMAC-SHA256",
        ha="center",
        va="center",
        fontsize=8.6,
        fontweight="bold",
        color="#0F172A",
        linespacing=1.55,
    )

    fig.tight_layout(pad=0.35)
    fig.savefig(output_path, dpi=200, bbox_inches="tight")
    plt.close(fig)


def generate_all_diagrams() -> list[Path]:
    """Sinh toàn bộ 5 sơ đồ PNG vào thư mục evidence/diagrams/."""
    generated: list[Path] = []

    # 1. Threat Model
    tm_path = OUTPUT_DIR / "threat_model_dolev_yao.png"
    generate_threat_model_diagram(tm_path)
    generated.append(tm_path)

    # 2. V1 Sequence Diagram
    v1_path = OUTPUT_DIR / "v1_sequence_replay.png"
    _draw_sequence_diagram(
        title="SƠ ĐỒ TUẦN TỰ PHIÊN BẢN V1 — XÁC THỰC TĨNH & TẤN CÔNG PHÁT LẠI",
        subtitle="Không có Nonce/Timestamp -> Kẻ tấn công nghe lén và phát lại thông điệp thành công",
        actors=[
            ("Client (Alice)", "#1D4ED8"),
            ("Attacker (Eve/Mallory)", "#DC2626"),
            ("Auth Server (V1)", "#047857"),
        ],
        phases=[
            {
                "title": "PHIÊN 1: ĐĂNG NHẬP HỢP LỆ CỦA ALICE (EVE NGHE LÉN)",
                "bg": "#EFF6FF",
                "border": "#93C5FD",
                "title_color": "#1E40AF",
                "steps": [
                    {"from": 0, "to": 2, "text": "(1) LOGIN(ID_c, H(Password))", "color": "#1D4ED8", "bold": True},
                    {"kind": "note", "actor": 1, "text": "Eve nghe lén kênh mạng\nLưu lại nguyên vẹn (ID_c, H(Password))", "width": 4.2},
                    {"from": 2, "to": 0, "text": "(2) AUTH_OK — So khớp StoredHash[ID_c] thành công", "color": "#047857", "dashed": True},
                ],
            },
            {
                "title": "PHIÊN 2: TẤN CÔNG PHÁT LẠI (REPLAY ATTACK) — THÀNH CÔNG!",
                "bg": "#FEF2F2",
                "border": "#FCA5A5",
                "title_color": "#B91C1C",
                "steps": [
                    {"from": 1, "to": 2, "text": "(3) REPLAY: LOGIN(ID_c, H(Password))", "color": "#DC2626", "bold": True},
                    {"kind": "note", "actor": 2, "text": "V1 không kiểm tra Nonce/Timestamp\nH(Password) vẫn khớp bảng lưu trữ!", "width": 3.7, "bg": "#FEE2E2", "border": "#DC2626"},
                    {"from": 2, "to": 1, "text": "(4) AUTH_OK — Server chấp nhận kẻ giả mạo!", "color": "#DC2626", "dashed": True, "bold": True},
                ],
            },
        ],
        output_path=v1_path,
        figsize=(13.0, 8.2),
    )
    generated.append(v1_path)

    # 3. V2 Sequence Diagram
    v2_path = OUTPUT_DIR / "v2_sequence_challenge_response.png"
    _draw_sequence_diagram(
        title="SƠ ĐỒ TUẦN TỰ PHIÊN BẢN V2 — CHALLENGE-RESPONSE 1 CHIỀU DÙNG NONCE",
        subtitle="Chống Replay Attack nhờ Nonce 128-bit dùng 1 lần (secrets), nhưng chưa xác thực Server",
        actors=[
            ("Client (Alice)", "#1D4ED8"),
            ("Attacker (Eve/Mallory)", "#DC2626"),
            ("Auth Server (V2)", "#047857"),
        ],
        phases=[
            {
                "title": "PHIÊN 1: XÁC THỰC THỬ THÁCH–PHẢN HỒI HỢP LỆ",
                "bg": "#ECFDF5",
                "border": "#6EE7B7",
                "title_color": "#065F46",
                "steps": [
                    {"from": 0, "to": 2, "text": "(1) HELLO(ID_c)", "color": "#1D4ED8"},
                    {"from": 2, "to": 0, "text": "(2) CHALLENGE(N_s1)  [N_s1 = secrets.token_bytes(16)]", "color": "#047857", "dashed": True},
                    {"from": 0, "to": 2, "text": "(3) RESPONSE(ID_c, R_1 = HMAC-SHA256(K, ID_c || N_s1))", "color": "#1D4ED8", "bold": True},
                    {"kind": "note", "actor": 1, "text": "Eve bắt được cặp (N_s1, R_1) nhưng không có khóa K", "width": 4.5},
                    {"from": 2, "to": 0, "text": "(4) AUTH_OK (Xác minh compare_digest & hủy N_s1 ngay lập tức)", "color": "#047857", "dashed": True},
                ],
            },
            {
                "title": "PHIÊN 2: EVE PHÁT LẠI R_1 -> BỊ CHẶN HOÀN TOÀN",
                "bg": "#FFF7ED",
                "border": "#FDBA74",
                "title_color": "#9A3412",
                "steps": [
                    {"from": 1, "to": 2, "text": "(5) HELLO(ID_c)", "color": "#DC2626"},
                    {"from": 2, "to": 1, "text": "(6) CHALLENGE(N_s2)  [N_s2 mới != N_s1]", "color": "#047857", "dashed": True},
                    {"from": 1, "to": 2, "text": "(7) REPLAY: RESPONSE(ID_c, R_1)", "color": "#DC2626", "bold": True},
                    {"from": 2, "to": 1, "text": "(8) AUTH_FAIL (R_1 != HMAC(K, ID_c || N_s2))", "color": "#B91C1C", "dashed": True, "bold": True},
                ],
            },
        ],
        output_path=v2_path,
        figsize=(13.0, 10.2),
    )
    generated.append(v2_path)

    # 4. V3 Sequence Diagram
    v3_path = OUTPUT_DIR / "v3_sequence_mutual_hardened.png"
    _draw_sequence_diagram(
        title="SƠ ĐỒ TUẦN TỰ PHIÊN BẢN V3 — MUTUAL CHALLENGE-RESPONSE TĂNG CƯỜNG",
        subtitle="Nonce 2 chiều + Timestamp (±30s) + Replay Cache + Direction Tag (\"C->S\"/\"S->C\") + Session Key",
        actors=[
            ("Client (Alice)", "#1D4ED8"),
            ("Attacker (Mallory)", "#DC2626"),
            ("Auth Server (V3)", "#047857"),
        ],
        phases=[
            {
                "title": "PHIÊN HỢP LỆ: XÁC THỰC LẪN NHAU (MUTUAL AUTH) & DẪN XUẤT KHÓA PHIÊN",
                "bg": "#ECFDF5",
                "border": "#6EE7B7",
                "title_color": "#065F46",
                "steps": [
                    {"from": 0, "to": 2, "text": "(1) INIT(ID_c, N_c)  [N_c = 128-bit CSPRNG]", "color": "#1D4ED8"},
                    {"from": 2, "to": 0, "text": "(2) CHALLENGE(ID_s, N_s)  [N_s = 128-bit CSPRNG]", "color": "#047857", "dashed": True},
                    {"from": 0, "to": 2, "text": "(3) AUTH_C(ID_c, N_c, N_s, T_c, Tag_C = HMAC(K, \"C->S\"||ID_c||ID_s||N_c||N_s||T_c))", "color": "#1D4ED8", "bold": True},
                    {"kind": "note", "actor": 2, "text": "Kiểm tra |T_now - T_c| <= 30s, Replay Cache & Tag_C\nGhi (ID_c, N_c, N_s) vào Replay Cache", "width": 4.3, "bg": "#ECFDF5", "border": "#059669"},
                    {"from": 2, "to": 0, "text": "(4) AUTH_S(ID_s, N_s, N_c, T_s, Tag_S = HMAC(K, \"S->C\"||ID_s||ID_c||N_s||N_c||T_s))", "color": "#047857", "dashed": True, "bold": True},
                    {"kind": "note", "actor": 0, "text": "Xác minh Tag_S & T_s -> Cả hai tính K_sess = HMAC(K, \"SESSION\"||N_c||N_s)", "width": 5.3, "bg": "#EFF6FF", "border": "#2563EB"},
                ],
            },
            {
                "title": "PHÒNG THỦ CHỦ ĐỘNG TRƯỚC REPLAY & REFLECTION ATTACK",
                "bg": "#FEF2F2",
                "border": "#FCA5A5",
                "title_color": "#B91C1C",
                "steps": [
                    {"from": 1, "to": 2, "text": "(5) REPLAY AUTH_C(ID_c, N_c, N_s, T_c, Tag_C)", "color": "#DC2626", "bold": True},
                    {"from": 2, "to": 1, "text": "(6) REJECT: REPLAY_DETECTED / EXPIRED_TIMESTAMP", "color": "#B91C1C", "dashed": True},
                    {"from": 1, "to": 0, "text": "(7) REFLECT Tag_C làm Tag_S -> ABORT (\"C->S\" != \"S->C\")", "color": "#DC2626"},
                ],
            },
        ],
        output_path=v3_path,
        figsize=(13.5, 11.2),
    )
    generated.append(v3_path)

    # 5. Kerberos Ticket Flow
    krb_path = OUTPUT_DIR / "kerberos_ticket_flow.png"
    _draw_sequence_diagram(
        title="SƠ ĐỒ TUẦN TỰ LUỒNG VÉ KERBEROS v5 (AS -> TGS -> APP SERVER)",
        subtitle="Xác thực tập trung qua KDC với TGT, Service Ticket, Authenticator, Timestamp (±300s) & Replay Cache",
        actors=[
            ("Client (Alice)", "#1D4ED8"),
            ("Auth Server (AS)", "#7C3AED"),
            ("TGS Server", "#0284C7"),
            ("App Server (V)", "#047857"),
        ],
        phases=[
            {
                "title": "GIAI ĐOẠN 1 — AS EXCHANGE (XIN VÉ TGT & KHÓA PHIÊN K_{c,tgs})",
                "bg": "#EFF6FF",
                "border": "#93C5FD",
                "title_color": "#1E40AF",
                "steps": [
                    {"from": 0, "to": 1, "text": "(1) KRB_AS_REQ: ID_c || ID_tgs || T_1 || N_1", "color": "#1D4ED8", "bold": True},
                    {"from": 1, "to": 0, "text": "(2) KRB_AS_REP: E_{K_c}(K_{c,tgs}||ID_tgs||T_2||Life_2||N_1) || Ticket_tgs", "color": "#7C3AED", "dashed": True},
                ],
            },
            {
                "title": "GIAI ĐOẠN 2 — TGS EXCHANGE (ĐỔI TGT LẤY SERVICE TICKET & K_{c,v})",
                "bg": "#F5F3FF",
                "border": "#C4B5FD",
                "title_color": "#5B21B6",
                "steps": [
                    {"from": 0, "to": 2, "text": "(3) KRB_TGS_REQ: ID_v || Ticket_tgs || Auth_c1 = E_{K_{c,tgs}}(ID_c||AD_c||T_3)", "color": "#1D4ED8", "bold": True},
                    {"kind": "note", "actor": 2, "text": "TGS giải mã Ticket_tgs (K_tgs) & Auth_c1\nKiểm tra hạn vé, |T_now - T_3| <= 300s & Replay Cache", "width": 4.4, "bg": "#F5F3FF", "border": "#7C3AED"},
                    {"from": 2, "to": 0, "text": "(4) KRB_TGS_REP: E_{K_{c,tgs}}(K_{c,v}||ID_v||T_4||Life_4) || Ticket_v", "color": "#0284C7", "dashed": True},
                ],
            },
            {
                "title": "GIAI ĐOẠN 3 — CLIENT/SERVER EXCHANGE (TRUY CẬP DỊCH VỤ & CHỐNG PHÁT LẠI)",
                "bg": "#ECFDF5",
                "border": "#6EE7B7",
                "title_color": "#065F46",
                "steps": [
                    {"from": 0, "to": 3, "text": "(5) KRB_AP_REQ: Ticket_v || Auth_c2 = E_{K_{c,v}}(ID_c||AD_c||T_5)", "color": "#1D4ED8", "bold": True},
                    {"kind": "note", "actor": 3, "text": "Server V giải mã Ticket_v (K_v) & Auth_c2 (K_{c,v})\nKiểm tra |T_now - T_5| <= 300s & lưu (ID_c, T_5) vào Replay Cache", "width": 4.6, "bg": "#ECFDF5", "border": "#059669"},
                    {"from": 3, "to": 0, "text": "(6) KRB_AP_REP: E_{K_{c,v}}(T_5 + 1)  [Xác thực ngược Server V]", "color": "#047857", "dashed": True, "bold": True},
                ],
            },
        ],
        output_path=krb_path,
        figsize=(14.0, 11.2),
    )
    generated.append(krb_path)

    return generated


def main() -> None:
    """Điểm vào CLI sinh toàn bộ sơ đồ PNG."""
    paths = generate_all_diagrams()
    print("[OK] Đã sinh thành công 5 sơ đồ PNG:")
    for item in paths:
        print(f"  - {item}")


if __name__ == "__main__":
    main()
