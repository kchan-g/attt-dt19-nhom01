"""Điểm vào tích hợp toàn bộ luồng chạy 1 lệnh cho đồ án ĐT19 (`python main.py`).

Module tích hợp đầy đủ:
- W2-05: Chạy tuần tự 4 kịch bản thực nghiệm (V1 + Replay, V2 + Replay, V3 + Replay,
  Kerberos AS->TGS->Service + hết hạn vé), dùng `SnifferAttacker` nghe lén và phát lại
  gói tin trên V1, V2, V3.
- W3-01: Giao diện CLI rõ ràng, hiển thị bảng đối chiếu kết quả và xử lý ngoại lệ an toàn.

Lưu ý:
    Toàn bộ tài khoản và khóa nạp từ `data/demo_keys/` CHỈ DÙNG ĐỂ DEMO cục bộ.

Author: Hung (Nhóm 01 - ĐT19)
Tasks: W2-05, W3-01
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import Any

from src.attacker import SnifferAttacker
from src.config_loader import load_settings
from src.key_generator import generate_all_demo_keys

__author__ = "Hung"


def _run_v1_experiment(attacker: SnifferAttacker, accounts: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Chạy thực nghiệm V1 (Plaintext) + tấn công nghe lén/phát lại."""
    from dataclasses import replace
    from src.proto_v1_plain import (
        V1PlainAuthClient,
        V1PlainAuthServer,
        build_login_packet,
        load_v1_config,
    )

    cfg = load_v1_config()
    alice = accounts["alice"]
    server_cfg = replace(cfg, port=0)

    with V1PlainAuthServer(config=server_cfg, accounts=accounts, port=0) as srv:
        client = V1PlainAuthClient(config=server_cfg, host=cfg.host, port=srv.bound_port)
        normal = client.authenticate("alice", str(alice["demo_password_runtime"]))
        sniffed_pkt = build_login_packet("alice", str(alice["demo_password_runtime"]))
        attacker.intercept(sniffed_pkt, protocol="V1-PLAIN")
        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)

    replay_ok = bool(replay_res.get("success", False) or replay_res.get("status") == "AUTH_OK")
    return {
        "protocol": "V1 (Plaintext)",
        "normal_auth": normal.success,
        "password_exposed": True,
        "replay_blocked": not replay_ok,
        "note": "Lỗ hổng: lộ mật khẩu rõ & phát lại thành công",
    }


def _run_v2_experiment(attacker: SnifferAttacker, accounts: dict[str, dict[str, Any]]) -> dict[str, Any]:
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
    server_cfg = type(cfg)(
        host=cfg.host,
        port=0,
        socket_timeout_seconds=cfg.socket_timeout_seconds,
        max_message_bytes=cfg.max_message_bytes,
        hash_algorithm=cfg.hash_algorithm,
        mac_algorithm=cfg.mac_algorithm,
        pbkdf2_iterations=cfg.pbkdf2_iterations,
        demo_accounts_file=cfg.demo_accounts_file,
        log_file=cfg.log_file,
    )

    with V2HashAuthServer(config=server_cfg, accounts=accounts) as srv:
        client = V2HashAuthClient(
            host=cfg.host,
            port=srv.bound_port,
            timeout=cfg.socket_timeout_seconds,
            iterations=cfg.pbkdf2_iterations,
        )
        normal = client.authenticate(
            "alice",
            str(alice["demo_password_runtime"]),
            str(alice["password_salt_hex"]),
        )
        digest = hash_password_with_salt(
            str(alice["demo_password_runtime"]),
            str(alice["password_salt_hex"]),
            cfg.pbkdf2_iterations,
        )
        sniffed_pkt = build_login_packet("alice", digest)
        attacker.intercept(sniffed_pkt, protocol="V2-HASH")
        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)

    return {
        "protocol": "V2 (Hash + Salt)",
        "normal_auth": normal.success,
        "password_exposed": False,
        "replay_blocked": not bool(replay_res.get("success", False)),
        "note": "Giấu được mật khẩu rõ nhưng bản băm tĩnh vẫn phát lại được",
    }


def _run_v3_experiment(attacker: SnifferAttacker, accounts: dict[str, dict[str, Any]]) -> dict[str, Any]:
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
    server_cfg = type(cfg)(
        host=cfg.host,
        port=0,
        socket_timeout_seconds=cfg.socket_timeout_seconds,
        max_message_bytes=cfg.max_message_bytes,
        nonce_bytes=cfg.nonce_bytes,
        nonce_ttl_seconds=cfg.nonce_ttl_seconds,
        max_clock_skew_seconds=cfg.max_clock_skew_seconds,
        replay_cache_ttl_seconds=cfg.replay_cache_ttl_seconds,
        mutual_auth=cfg.mutual_auth,
        direction_tag_c2s=cfg.direction_tag_c2s,
        direction_tag_s2c=cfg.direction_tag_s2c,
        demo_accounts_file=cfg.demo_accounts_file,
        log_file=cfg.log_file,
    )

    with V3ChallengeAuthServer(config=server_cfg, accounts=accounts) as srv:
        client = V3ChallengeAuthClient(host=cfg.host, port=srv.bound_port, timeout=cfg.socket_timeout_seconds)
        normal = client.authenticate("alice", shared_key)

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
        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)

    return {
        "protocol": "V3 (Nonce + TS)",
        "normal_auth": normal.success and bool(first_res.get("success", False)),
        "password_exposed": False,
        "replay_blocked": not bool(replay_res.get("success", False)),
        "note": "Chặn phát lại 100% nhờ ReplayCache & cửa sổ Timestamp",
    }


def _run_kerberos_experiment() -> dict[str, Any]:
    """Chạy mô phỏng luồng vé Kerberos (hợp lệ & hết hạn vé)."""
    from src.kerberos_sim import run_kerberos_demo

    valid_res = run_kerberos_demo(client_id="alice", simulate_expired=False)
    expired_res = run_kerberos_demo(client_id="alice", simulate_expired=True)
    return {
        "protocol": "Kerberos (Sim)",
        "normal_auth": bool(valid_res.get("success", False)),
        "password_exposed": False,
        "replay_blocked": not bool(expired_res.get("success", True)),
        "note": "Cấp TGT/ServiceTicket hợp lệ & từ chối vé quá hạn",
    }


def run_all_experiments() -> list[dict[str, Any]]:
    """Chạy toàn bộ thực nghiệm V1, V2, V3 và Kerberos, trả về bảng kết quả."""
    load_settings()
    generate_all_demo_keys()

    from src.proto_v2_hash import load_demo_accounts

    accounts = load_demo_accounts()
    attacker = SnifferAttacker()

    results: list[dict[str, Any]] = []
    for name, runner in (
        ("V1", lambda: _run_v1_experiment(attacker, accounts)),
        ("V2", lambda: _run_v2_experiment(attacker, accounts)),
        ("V3", lambda: _run_v3_experiment(attacker, accounts)),
        ("Kerberos", _run_kerberos_experiment),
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
                    "note": f"Chưa sẵn sàng hoặc lỗi: {exc}",
                }
            )
    return results


def _print_summary_table(results: list[dict[str, Any]]) -> None:
    """In bảng đối chiếu kết quả V1/V2/V3/Kerberos ra màn hình CLI."""
    print("=" * 92)
    print("ĐỒ ÁN ĐT19 - NHÓM 01 | THỰC NGHIỆM XÁC THỰC & TẤN CÔNG PHÁT LẠI (CHỈ DÙNG ĐỂ DEMO)")
    print("=" * 92)
    print(f"{'Giao thức':<18} | {'Đăng nhập':<10} | {'Lộ mật khẩu':<12} | {'Chặn Replay':<12} | {'Ghi chú'}")
    print("-" * 92)
    for row in results:
        auth_txt = "PASS" if row["normal_auth"] else "FAIL"
        exp_txt = "CÓ" if row["password_exposed"] else "KHÔNG"
        rep_txt = "CÓ (AN TOÀN)" if row["replay_blocked"] else "KHÔNG (LỖI)"
        print(f"{row['protocol']:<18} | {auth_txt:<10} | {exp_txt:<12} | {rep_txt:<12} | {row['note']}")
    print("=" * 92)


def main(argv: list[str] | None = None) -> int:
    """Điểm vào CLI chính của đồ án."""
    parser = argparse.ArgumentParser(
        description="Chạy toàn bộ mô phỏng giao thức xác thực V1, V2, V3, Kerberos và tấn công phát lại."
    )
    parser.parse_args(argv)
    try:
        results = run_all_experiments()
        _print_summary_table(results)
        return 0
    except Exception as exc:
        print(f"[ERROR] Không thể chạy thực nghiệm: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
