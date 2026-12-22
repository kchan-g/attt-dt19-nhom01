"""Điểm vào tích hợp toàn bộ luồng chạy 1 lệnh cho đồ án ĐT19 (`python main.py`).

Module tích hợp đầy đủ:
- W2-05: Chạy tuần tự 4 kịch bản thực nghiệm (V1 + Replay, V2 + Replay, V3 + Replay,
  Kerberos AS->TGS->Service + hết hạn vé), dùng `SnifferAttacker` nghe lén và phát lại
  gói tin trên V1, V2, V3.
- W3-01: Giao diện CLI rõ ràng, hiển thị nhật ký từng bước tấn công–phòng thủ và bảng
  đối chiếu kết quả gọn gàng, xử lý ngoại lệ an toàn.

Lưu ý:
    Toàn bộ tài khoản và khóa nạp từ `data/demo_keys/` CHỈ DÙNG ĐỂ DEMO cục bộ.

Author: Hung (Nhóm 01 - ĐT19)
Tasks: W2-05, W3-01
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from dataclasses import replace
from typing import Any

from src.attacker import SnifferAttacker
from src.config_loader import load_settings
from src.key_generator import generate_all_demo_keys

__author__ = "Hung"

LINE_WIDTH = 78


def _shorten(value: str, head: int = 12) -> str:
    """Rút gọn chuỗi hex/mật khẩu khi hiển thị minh họa trên CLI."""
    if len(value) <= head:
        return value
    return f"{value[:head]}..."


def _log_step(verbose: bool, text: str) -> None:
    """In dòng mô tả từng bước thực nghiệm khi bật chế độ chi tiết."""
    if verbose:
        print(text)


def _run_v1_experiment(
    attacker: SnifferAttacker,
    accounts: dict[str, dict[str, Any]],
    verbose: bool = True,
) -> dict[str, Any]:
    """Chạy thực nghiệm V1 (Plaintext) + tấn công nghe lén/phát lại."""
    from src.proto_v1_plain import (
        V1PlainAuthClient,
        V1PlainAuthServer,
        build_login_packet,
        load_v1_config,
    )

    cfg = load_v1_config()
    alice = accounts["alice"]
    demo_pw = str(alice["demo_password_runtime"])
    server_cfg = replace(cfg, port=0)

    _log_step(verbose, "\n[1/4] V1 — XÁC THỰC PLAINTEXT (MỐC ĐỐI CHỨNG DỄ BỊ TẤN CÔNG)")
    _log_step(verbose, "-" * LINE_WIDTH)

    with V1PlainAuthServer(config=server_cfg, accounts=accounts, port=0) as srv:
        client = V1PlainAuthClient(config=server_cfg, host=cfg.host, port=srv.bound_port)
        normal = client.authenticate("alice", demo_pw)
        _log_step(
            verbose,
            f"  1. Client gửi LOGIN(user='alice', credential='{demo_pw}' [RÕ])"
            f" -> status={normal.status}",
        )

        sniffed_pkt = build_login_packet("alice", demo_pw)
        attacker.intercept(sniffed_pkt, protocol="V1-PLAIN")
        _log_step(
            verbose,
            f"  2. SnifferAttacker nghe lén được mật khẩu rõ: '{demo_pw}'",
        )

        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)
        replay_ok = bool(replay_res.get("success", False) or replay_res.get("status") == "AUTH_OK")
        _log_step(
            verbose,
            f"  3. SnifferAttacker phát lại gói LOGIN -> status={replay_res.get('status')}"
            f" ({'PHÁT LẠI THÀNH CÔNG - LỖ HỔNG!' if replay_ok else 'BỊ CHẶN'})",
        )

    return {
        "protocol": "V1 (Plaintext)",
        "normal_auth": normal.success,
        "password_exposed": True,
        "replay_blocked": not replay_ok,
        "note": "Lộ mật khẩu rõ & bị replay",
    }


def _run_v2_experiment(
    attacker: SnifferAttacker,
    accounts: dict[str, dict[str, Any]],
    verbose: bool = True,
) -> dict[str, Any]:
    """Chạy thực nghiệm V2 (PBKDF2-HMAC-SHA256 + Salt) + tấn công nghe lén/phát lại."""
    from src.proto_v2_hash import (
        V2HashAuthClient,
        V2HashAuthServer,
        build_login_packet,
        hash_password_with_salt,
        load_v2_config,
    )

    cfg = load_v2_config()
    alice = accounts["alice"]
    demo_pw = str(alice["demo_password_runtime"])
    salt_hex = str(alice["password_salt_hex"])
    server_cfg = replace(cfg, port=0)

    _log_step(verbose, "\n[2/4] V2 — BĂM MẬT KHẨU PBKDF2-HMAC-SHA256 + SALT")
    _log_step(verbose, "-" * LINE_WIDTH)

    with V2HashAuthServer(config=server_cfg, accounts=accounts) as srv:
        client = V2HashAuthClient(
            host=cfg.host,
            port=srv.bound_port,
            timeout=cfg.socket_timeout_seconds,
            iterations=cfg.pbkdf2_iterations,
        )
        normal = client.authenticate("alice", demo_pw, salt_hex)
        digest = hash_password_with_salt(demo_pw, salt_hex, cfg.pbkdf2_iterations)
        _log_step(
            verbose,
            f"  1. Client băm mật khẩu ({cfg.pbkdf2_iterations} vòng) -> digest={_shorten(digest)}"
            f" | success={normal.success}",
        )

        sniffed_pkt = build_login_packet("alice", digest)
        attacker.intercept(sniffed_pkt, protocol="V2-HASH")
        _log_step(
            verbose,
            f"  2. SnifferAttacker bắt gói LOGIN_HASH (không thấy mật khẩu rõ, chỉ thấy digest)",
        )

        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)
        replay_ok = bool(replay_res.get("success", False))
        _log_step(
            verbose,
            f"  3. SnifferAttacker phát lại bản băm tĩnh -> success={replay_ok}"
            f" ({'VẪN PHÁT LẠI ĐƯỢC DO THIẾU NONCE' if replay_ok else 'BỊ CHẶN'})",
        )

    return {
        "protocol": "V2 (Hash+Salt)",
        "normal_auth": normal.success,
        "password_exposed": False,
        "replay_blocked": not replay_ok,
        "note": "Giấu mật khẩu, vẫn bị replay",
    }


def _run_v3_experiment(
    attacker: SnifferAttacker,
    accounts: dict[str, dict[str, Any]],
    verbose: bool = True,
) -> dict[str, Any]:
    """Chạy thực nghiệm V3 (Challenge-Response + Nonce + Timestamp + ReplayCache) + phát lại."""
    from src.proto_v3_challenge import (
        V3ChallengeAuthClient,
        V3ChallengeAuthServer,
        compute_challenge_mac,
        generate_nonce,
        load_v3_config,
    )

    cfg = load_v3_config()
    alice = accounts["alice"]
    shared_key = bytes.fromhex(str(alice["shared_key_hex"]))
    server_cfg = replace(cfg, port=0)

    _log_step(verbose, "\n[3/4] V3 — THỬ THÁCH–PHẢN HỒI (NONCE + TIMESTAMP + REPLAY CACHE)")
    _log_step(verbose, "-" * LINE_WIDTH)

    with V3ChallengeAuthServer(config=server_cfg, accounts=accounts) as srv:
        client = V3ChallengeAuthClient(host=cfg.host, port=srv.bound_port, timeout=cfg.socket_timeout_seconds)
        normal = client.authenticate("alice", shared_key)
        server_mac = (normal.details or {}).get("server_mac", "")
        _log_step(
            verbose,
            f"  1. Bắt tay Challenge-Response 2 chiều -> success={normal.success}"
            f" | server_mac={_shorten(str(server_mac))} | session_key={_shorten(normal.session_key_hex)}",
        )

        # Tạo 1 phiên hợp lệ bị nghe lén rồi phát lại chính gói tin đó
        nonce_s = generate_nonce(cfg.nonce_bytes)
        ts = time.time()
        mac = compute_challenge_mac(shared_key, "alice", nonce_s, ts, cfg.direction_tag_c2s)
        valid_resp_pkt = {
            "protocol": "V3-CHALLENGE",
            "action": "AUTH_RESP",
            "user_id": "alice",
            "nonce": nonce_s,
            "timestamp": ts,
            "mac": mac,
        }
        first_res = client.send_raw_packet(valid_resp_pkt)
        attacker.intercept(valid_resp_pkt, protocol="V3-CHALLENGE")
        _log_step(
            verbose,
            f"  2. SnifferAttacker bắt gói hợp lệ: nonce={_shorten(nonce_s)}, ts={int(ts)},"
            f" mac={_shorten(mac)} (lần 1 success={first_res.get('success')})",
        )

        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)
        replay_reason = (replay_res.get("details") or {}).get("reason", "BLOCKED")
        _log_step(
            verbose,
            f"  3. SnifferAttacker phát lại ngay -> success={replay_res.get('success')}"
            f" | reason={replay_reason} (CHẶN PHÁT LẠI 100%!)",
        )

        # Minh họa thêm kiểm tra quá hạn timestamp
        expired_ts = ts - (cfg.max_clock_skew_seconds + 15)
        expired_nonce = generate_nonce(cfg.nonce_bytes)
        expired_mac = compute_challenge_mac(shared_key, "alice", expired_nonce, expired_ts, cfg.direction_tag_c2s)
        expired_res = client.send_raw_packet(
            {
                "protocol": "V3-CHALLENGE",
                "action": "AUTH_RESP",
                "user_id": "alice",
                "nonce": expired_nonce,
                "timestamp": expired_ts,
                "mac": expired_mac,
            }
        )
        expired_reason = (expired_res.get("details") or {}).get("reason", "REJECTED")
        _log_step(
            verbose,
            f"  4. Gói tin quá hạn (±{cfg.max_clock_skew_seconds}s) -> success={expired_res.get('success')}"
            f" | reason={expired_reason}",
        )

    return {
        "protocol": "V3 (Nonce+TS)",
        "normal_auth": normal.success and bool(first_res.get("success", False)),
        "password_exposed": False,
        "replay_blocked": not bool(replay_res.get("success", False)),
        "note": "Chặn 100% (ReplayCache + TS)",
    }


def _run_kerberos_experiment(verbose: bool = True) -> dict[str, Any]:
    """Chạy mô phỏng luồng vé Kerberos (hợp lệ & hết hạn vé)."""
    from src.kerberos_sim import (
        AuthenticationServer,
        ServiceServer,
        TicketGrantingServer,
        create_authenticator,
        load_kerberos_config,
        load_kerberos_keys,
    )

    _log_step(verbose, "\n[4/4] KERBEROS V5 — MÔ PHỎNG LUỒNG VÉ (AS -> TGS -> SERVICE SERVER)")
    _log_step(verbose, "-" * LINE_WIDTH)

    cfg = load_kerberos_config()
    keys_payload = load_kerberos_keys(cfg.kerberos_keys_file)
    kdc = keys_payload["kdc_services"]
    client_keys = {uid: bytes.fromhex(info["long_term_key_hex"]) for uid, info in keys_payload["client_keys"].items()}
    tgs_secret = bytes.fromhex(kdc["tgs"]["tgs_secret_key_hex"])
    app_secret = bytes.fromhex(kdc["app_server"]["service_secret_key_hex"])

    as_srv = AuthenticationServer(config=cfg, client_keys=client_keys, tgs_secret_key=tgs_secret)
    tgs_srv = TicketGrantingServer(
        config=cfg,
        tgs_secret_key=tgs_secret,
        service_keys={cfg.app_server_id: app_secret},
    )
    app_srv = ServiceServer(service_id=cfg.app_server_id, service_secret_key=app_secret, config=cfg)

    now = time.time()
    as_rep = as_srv.process_as_req("alice", now=now)
    _log_step(
        verbose,
        f"  1. AS_REQ  -> AS cấp TGT (lifetime={cfg.tgt_lifetime_seconds}s)"
        f" & K_c_tgs={_shorten(as_rep['session_key_c_tgs_hex'])} | ok={as_rep['success']}",
    )

    auth_tgs = create_authenticator("alice", as_rep["session_key_c_tgs_hex"], timestamp=now)
    tgs_rep = tgs_srv.process_tgs_req(as_rep["tgt"], auth_tgs, cfg.app_server_id, now=now)
    _log_step(
        verbose,
        f"  2. TGS_REQ -> TGS cấp ServiceTicket ({cfg.app_server_id},"
        f" lifetime={cfg.service_ticket_lifetime_seconds}s) & K_c_v={_shorten(tgs_rep['session_key_c_v_hex'])}"
        f" | ok={tgs_rep['success']}",
    )

    auth_ap = create_authenticator("alice", tgs_rep["session_key_c_v_hex"], timestamp=now)
    ap_rep = app_srv.process_ap_req(tgs_rep["service_ticket"], auth_ap, now=now)
    _log_step(
        verbose,
        f"  3. AP_REQ  -> ServiceServer xác thực vé hợp lệ & trả AP_REP | ok={ap_rep['success']}",
    )

    expired_now = now + cfg.service_ticket_lifetime_seconds + 30
    auth_exp = create_authenticator("alice", tgs_rep["session_key_c_v_hex"], timestamp=expired_now)
    exp_rep = app_srv.process_ap_req(tgs_rep["service_ticket"], auth_exp, now=expired_now)
    _log_step(
        verbose,
        f"  4. Kiểm tra vé hết hạn (+{cfg.service_ticket_lifetime_seconds + 30}s)"
        f" -> ok={exp_rep['success']} | {exp_rep['message']}",
    )

    return {
        "protocol": "Kerberos (Sim)",
        "normal_auth": bool(ap_rep.get("success", False)),
        "password_exposed": False,
        "replay_blocked": not bool(exp_rep.get("success", True)),
        "note": "Cấp vé & từ chối vé quá hạn",
    }


def run_all_experiments(verbose: bool = True) -> list[dict[str, Any]]:
    """Chạy toàn bộ thực nghiệm V1, V2, V3 và Kerberos, trả về bảng kết quả."""
    load_settings()
    generate_all_demo_keys()

    from src.proto_v2_hash import load_demo_accounts

    accounts = load_demo_accounts()
    attacker = SnifferAttacker()

    if verbose:
        print("=" * LINE_WIDTH)
        print("ĐỒ ÁN ĐT19 - NHÓM 01 | MÔ PHỎNG XÁC THỰC & TẤN CÔNG PHÁT LẠI (DEMO LAB)")
        print("=" * LINE_WIDTH)

    results: list[dict[str, Any]] = []
    for name, runner in (
        ("V1", lambda: _run_v1_experiment(attacker, accounts, verbose=verbose)),
        ("V2", lambda: _run_v2_experiment(attacker, accounts, verbose=verbose)),
        ("V3", lambda: _run_v3_experiment(attacker, accounts, verbose=verbose)),
        ("Kerberos", lambda: _run_kerberos_experiment(verbose=verbose)),
    ):
        try:
            results.append(runner())
        except Exception as exc:
            results.append(
                {
                    "protocol": name,
                    "normal_auth": False,
                    "password_exposed": False,
                    "replay_blocked": False,
                    "note": f"Lỗi: {exc}",
                }
            )
    return results


def _print_summary_table(results: list[dict[str, Any]]) -> None:
    """In bảng đối chiếu kết quả V1/V2/V3/Kerberos gọn vừa khung terminal 80 cột."""
    print()
    print("=" * LINE_WIDTH)
    print("BẢNG ĐỐI CHIẾU KẾT QUẢ THỰC NGHIỆM (CHỈ DÙNG ĐỂ DEMO)")
    print("=" * LINE_WIDTH)
    print(f"{'Giao thức':<16} | {'Login':<5} | {'Lộ MK':<5} | {'Chặn Replay':<13} | {'Nhận xét'}")
    print("-" * LINE_WIDTH)
    for row in results:
        auth_txt = "PASS" if row["normal_auth"] else "FAIL"
        exp_txt = "CÓ" if row["password_exposed"] else "KHÔNG"
        rep_txt = "CÓ (AN TOÀN)" if row["replay_blocked"] else "KHÔNG (LỖI)"
        print(f"{row['protocol']:<16} | {auth_txt:<5} | {exp_txt:<5} | {rep_txt:<13} | {row['note']}")
    print("=" * LINE_WIDTH)
    print("Minh chứng đã xuất: evidence/logs/*.log & evidence/captures/captured_packets.json")


def _launch_in_new_window(quiet: bool = False) -> int:
    """Mở một cửa sổ terminal riêng để chạy và giữ kết quả demo trên màn hình."""
    child_args = [sys.executable, "-m", "src.main"]
    if quiet:
        child_args.append("--quiet")

    if os.name == "nt":
        cmd_line = subprocess.list2cmdline(child_args)
        creation_flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
        subprocess.Popen(
            [
                "cmd.exe",
                "/k",
                f"title DT19 - Nhom 01 Demo && chcp 65001 >nul && set PYTHONIOENCODING=utf-8 && {cmd_line}",
            ],
            creationflags=creation_flags,
        )
        print("[OK] Đã mở cửa sổ terminal riêng để chạy demo ĐT19.")
        return 0

    print("[INFO] --new-window hỗ trợ tự động trên Windows; đang chạy trực tiếp trên terminal hiện tại.")
    results = run_all_experiments(verbose=not quiet)
    _print_summary_table(results)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Điểm vào CLI chính của đồ án."""
    parser = argparse.ArgumentParser(
        description="Chạy toàn bộ mô phỏng giao thức xác thực V1, V2, V3, Kerberos và tấn công phát lại."
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Chỉ in bảng tổng hợp cuối cùng (ẩn nhật ký chi tiết từng bước).",
    )
    parser.add_argument(
        "--new-window",
        action="store_true",
        help="Mở một cửa sổ terminal riêng (Windows) để chạy và giữ kết quả demo.",
    )
    args = parser.parse_args(argv)
    try:
        if args.new_window:
            return _launch_in_new_window(quiet=args.quiet)
        results = run_all_experiments(verbose=not args.quiet)
        _print_summary_table(results)
        return 0
    except Exception as exc:
        print(f"[ERROR] Không thể chạy thực nghiệm: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
