"""Bộ kiểm thử tự động (14 ca chuẩn, biên, lỗi, tấn công phát lại) cho đồ án ĐT19.

Bao phủ các yêu cầu kỹ thuật của W1-08 & W2-06:
- Kiểm thử giao thức V1 (Plaintext), V2 (PBKDF2-HMAC-SHA256 + Salt),
  V3 (Challenge-Response + Nonce + Timestamp + ReplayCache + Direction Binding),
  Kerberos (AS, TGS, ServiceServer) và kẻ tấn công nghe lén/phát lại (`SnifferAttacker`).
- Sử dụng khóa sinh động bằng CSPRNG (`generate_all_demo_keys`) trong `tmp_path`,
  tuyệt đối không hard-code khóa bí mật hay mật khẩu.

Author: Trang (Nhóm 01 - ĐT19)
Tasks: W1-08, W2-06
"""

from __future__ import annotations

import json
import secrets
import time
from pathlib import Path
from typing import Any

import pytest

from src.attacker import SnifferAttacker
from src.config_loader import load_settings
from src.kerberos_sim import (
    AuthenticationServer,
    ServiceServer,
    TicketGrantingServer,
    create_authenticator,
    load_kerberos_config,
    load_kerberos_keys,
)
from src.key_generator import generate_all_demo_keys
from src.proto_v1_plain import (
    V1PlainAuthClient,
    V1PlainAuthServer,
    V1ProtocolConfig,
    build_login_packet as build_v1_packet,
)
from src.proto_v2_hash import (
    V2HashAuthClient,
    V2HashAuthServer,
    V2ProtocolConfig,
    build_login_packet as build_v2_packet,
    hash_password_with_salt,
)
from src.proto_v3_challenge import (
    V3ChallengeAuthClient,
    V3ChallengeAuthServer,
    V3ProtocolConfig,
    compute_challenge_mac,
    generate_nonce,
)

__author__ = "Trang"


@pytest.fixture()
def demo_env(tmp_path: Path) -> dict[str, Any]:
    """Sinh bộ khóa & tài khoản demo tạm thời bằng CSPRNG cho mỗi ca kiểm thử."""
    keys_dir = tmp_path / "demo_keys"
    logs_dir = tmp_path / "logs"
    captures_dir = tmp_path / "captures"
    logs_dir.mkdir(parents=True, exist_ok=True)
    captures_dir.mkdir(parents=True, exist_ok=True)

    generated = generate_all_demo_keys(output_dir=keys_dir, overwrite=True)
    accounts_data = json.loads(generated["demo_accounts"].read_text(encoding="utf-8"))
    krb_data = load_kerberos_keys(generated["kerberos_keys"])
    settings = load_settings()

    return {
        "settings": settings,
        "accounts_file": generated["demo_accounts"],
        "kerberos_file": generated["kerberos_keys"],
        "accounts": accounts_data["accounts"],
        "krb_data": krb_data,
        "logs_dir": logs_dir,
        "captures_dir": captures_dir,
    }


def _v1_cfg(env: dict[str, Any]) -> V1ProtocolConfig:
    net = env["settings"]["network"]
    return V1ProtocolConfig(
        host=str(net["host"]),
        port=0,
        socket_timeout_seconds=float(net["socket_timeout_seconds"]),
        max_message_bytes=int(net["max_message_bytes"]),
        demo_accounts_file=env["accounts_file"],
        log_file=env["logs_dir"] / "proto_v1_plain.log",
    )


def _v2_cfg(env: dict[str, Any]) -> V2ProtocolConfig:
    net = env["settings"]["network"]
    crypto = env["settings"]["crypto"]
    return V2ProtocolConfig(
        host=str(net["host"]),
        port=0,
        socket_timeout_seconds=float(net["socket_timeout_seconds"]),
        max_message_bytes=int(net["max_message_bytes"]),
        hash_algorithm=str(crypto["hash_algorithm"]),
        mac_algorithm=str(crypto["mac_algorithm"]),
        pbkdf2_iterations=int(crypto["pbkdf2_iterations"]),
        demo_accounts_file=env["accounts_file"],
        log_file=env["logs_dir"] / "proto_v2_hash.log",
    )


def _v3_cfg(env: dict[str, Any]) -> V3ProtocolConfig:
    net = env["settings"]["network"]
    v3 = env["settings"]["protocols"]["v3"]
    tags = v3["direction_tags"]
    return V3ProtocolConfig(
        host=str(net["host"]),
        port=0,
        socket_timeout_seconds=float(net["socket_timeout_seconds"]),
        max_message_bytes=int(net["max_message_bytes"]),
        nonce_bytes=int(v3["nonce_bytes"]),
        nonce_ttl_seconds=int(v3["nonce_ttl_seconds"]),
        max_clock_skew_seconds=int(v3["max_clock_skew_seconds"]),
        replay_cache_ttl_seconds=int(v3["replay_cache_ttl_seconds"]),
        mutual_auth=bool(v3["mutual_auth"]),
        direction_tag_c2s=str(tags["client_to_server"]),
        direction_tag_s2c=str(tags["server_to_client"]),
        demo_accounts_file=env["accounts_file"],
        log_file=env["logs_dir"] / "proto_v3_challenge.log",
    )


def test_v1_valid_login_standard(demo_env: dict[str, Any]) -> None:
    """TC-01 (Chuẩn): Đăng nhập hợp lệ trên giao thức V1 plaintext."""
    accounts = demo_env["accounts"]
    alice = accounts["alice"]
    cfg = _v1_cfg(demo_env)

    with V1PlainAuthServer(config=cfg, accounts=accounts) as srv:
        client = V1PlainAuthClient(host=cfg.host, port=srv.bound_port, timeout=cfg.socket_timeout_seconds)
        result = client.authenticate("alice", str(alice["demo_password_runtime"]))

    assert result.success is True
    assert result.user_id == "alice"
    assert cfg.log_file.exists()


def test_v2_valid_hash_login_standard(demo_env: dict[str, Any]) -> None:
    """TC-02 (Chuẩn): Đăng nhập hợp lệ trên V2 (băm PBKDF2-HMAC-SHA256 kèm salt)."""
    accounts = demo_env["accounts"]
    alice = accounts["alice"]
    cfg = _v2_cfg(demo_env)

    with V2HashAuthServer(config=cfg, accounts=accounts) as srv:
        client = V2HashAuthClient(
            host=cfg.host,
            port=srv.bound_port,
            timeout=cfg.socket_timeout_seconds,
            iterations=cfg.pbkdf2_iterations,
        )
        result = client.authenticate(
            "alice",
            str(alice["demo_password_runtime"]),
            str(alice["password_salt_hex"]),
        )

    assert result.success is True
    assert result.user_id == "alice"
    assert cfg.log_file.exists()


def test_v3_valid_mutual_challenge_response(demo_env: dict[str, Any]) -> None:
    """TC-03 (Chuẩn): Xác thực lẫn nhau V3 với nonce tươi mới, timestamp hợp lệ & khóa phiên."""
    accounts = demo_env["accounts"]
    alice = accounts["alice"]
    shared_key = bytes.fromhex(str(alice["shared_key_hex"]))
    cfg = _v3_cfg(demo_env)

    with V3ChallengeAuthServer(config=cfg, accounts=accounts) as srv:
        client = V3ChallengeAuthClient(host=cfg.host, port=srv.bound_port, timeout=cfg.socket_timeout_seconds)
        result = client.authenticate("alice", shared_key)

    assert result.success is True
    assert len(result.session_key_hex) == 64
    assert result.details is not None
    assert "server_mac" in result.details


def test_kerberos_full_ticket_flow_standard(demo_env: dict[str, Any]) -> None:
    """TC-04 (Chuẩn): Luồng cấp TGT (AS) -> ServiceTicket (TGS) -> AP_REP (ServiceServer)."""
    cfg = load_kerberos_config()
    krb = demo_env["krb_data"]
    client_keys = {uid: bytes.fromhex(v["long_term_key_hex"]) for uid, v in krb["client_keys"].items()}
    tgs_secret = bytes.fromhex(krb["kdc_services"]["tgs"]["tgs_secret_key_hex"])
    app_secret = bytes.fromhex(krb["kdc_services"]["app_server"]["service_secret_key_hex"])

    as_srv = AuthenticationServer(config=cfg, client_keys=client_keys, tgs_secret_key=tgs_secret)
    tgs_srv = TicketGrantingServer(
        config=cfg,
        tgs_secret_key=tgs_secret,
        service_keys={cfg.app_server_id: app_secret},
    )
    app_srv = ServiceServer(service_id=cfg.app_server_id, service_secret_key=app_secret, config=cfg)

    now = time.time()
    as_rep = as_srv.process_as_req("alice", now=now)
    assert as_rep["success"] is True

    auth_tgs = create_authenticator("alice", as_rep["session_key_c_tgs_hex"], timestamp=now)
    tgs_rep = tgs_srv.process_tgs_req(as_rep["tgt"], auth_tgs, cfg.app_server_id, now=now)
    assert tgs_rep["success"] is True

    auth_ap = create_authenticator("alice", tgs_rep["session_key_c_v_hex"], timestamp=now)
    ap_rep = app_srv.process_ap_req(tgs_rep["service_ticket"], auth_ap, now=now)
    assert ap_rep["success"] is True
    assert ap_rep["ap_rep"] is not None


def test_v3_timestamp_boundary_within_skew(demo_env: dict[str, Any]) -> None:
    """TC-05 (Biên): Timestamp lệch đúng bằng `max_clock_skew_seconds - 1` vẫn hợp lệ."""
    accounts = demo_env["accounts"]
    alice = accounts["alice"]
    shared_key = bytes.fromhex(str(alice["shared_key_hex"]))
    cfg = _v3_cfg(demo_env)
    srv = V3ChallengeAuthServer(config=cfg, accounts=accounts)

    now = time.time()
    boundary_ts = now - (cfg.max_clock_skew_seconds - 1)
    nonce = generate_nonce(cfg.nonce_bytes)
    mac = compute_challenge_mac(shared_key, "alice", nonce, boundary_ts, cfg.direction_tag_c2s)

    res = srv.authenticate_payload(
        {"user_id": "alice", "nonce": nonce, "timestamp": boundary_ts, "mac": mac},
        now=now,
    )
    assert res["success"] is True


def test_wrong_password_or_shared_key_rejected(demo_env: dict[str, Any]) -> None:
    """TC-06 (Lỗi): Sai mật khẩu / sai khóa chia sẻ trên V1, V2, V3 đều bị từ chối an toàn."""
    accounts = demo_env["accounts"]
    alice = accounts["alice"]
    wrong_secret = secrets.token_urlsafe(12)
    wrong_key = secrets.token_bytes(32)

    v1_srv = V1PlainAuthServer(config=_v1_cfg(demo_env), accounts=accounts)
    v2_srv = V2HashAuthServer(config=_v2_cfg(demo_env), accounts=accounts)
    v3_srv = V3ChallengeAuthServer(config=_v3_cfg(demo_env), accounts=accounts)

    assert v1_srv.authenticate_payload(build_v1_packet("alice", wrong_secret))["success"] is False
    wrong_digest = hash_password_with_salt(wrong_secret, str(alice["password_salt_hex"]))
    assert v2_srv.authenticate_payload(build_v2_packet("alice", wrong_digest))["success"] is False

    now = time.time()
    nonce = generate_nonce(16)
    bad_mac = compute_challenge_mac(wrong_key, "alice", nonce, now, "C->S")
    assert v3_srv.authenticate_payload(
        {"user_id": "alice", "nonce": nonce, "timestamp": now, "mac": bad_mac},
        now=now,
    )["success"] is False


def test_empty_or_malformed_input_handled_safely(demo_env: dict[str, Any]) -> None:
    """TC-07 (Lỗi): Đầu vào rỗng hoặc gói tin thiếu trường trên V1, V2, V3 không làm sập Server."""
    accounts = demo_env["accounts"]
    v1_srv = V1PlainAuthServer(config=_v1_cfg(demo_env), accounts=accounts)
    v2_srv = V2HashAuthServer(config=_v2_cfg(demo_env), accounts=accounts)
    v3_srv = V3ChallengeAuthServer(config=_v3_cfg(demo_env), accounts=accounts)

    for bad_pkt in ({}, {"user_id": ""}, {"user_id": "alice", "credential": ""}):
        assert v1_srv.authenticate_payload(bad_pkt)["success"] is False
        assert v2_srv.authenticate_payload(bad_pkt)["success"] is False
        assert v3_srv.authenticate_payload(bad_pkt)["success"] is False


def test_v3_expired_timestamp_rejected(demo_env: dict[str, Any]) -> None:
    """TC-08 (Lỗi): Gói tin V3 có timestamp quá hạn `max_clock_skew_seconds` bị từ chối."""
    accounts = demo_env["accounts"]
    shared_key = bytes.fromhex(str(accounts["alice"]["shared_key_hex"]))
    cfg = _v3_cfg(demo_env)
    srv = V3ChallengeAuthServer(config=cfg, accounts=accounts)

    now = time.time()
    expired_ts = now - (cfg.max_clock_skew_seconds + 15)
    nonce = generate_nonce(cfg.nonce_bytes)
    mac = compute_challenge_mac(shared_key, "alice", nonce, expired_ts, cfg.direction_tag_c2s)

    res = srv.authenticate_payload(
        {"user_id": "alice", "nonce": nonce, "timestamp": expired_ts, "mac": mac},
        now=now,
    )
    assert res["success"] is False
    assert res["details"]["reason"] == "EXPIRED_TIMESTAMP"


def test_v3_repeated_nonce_rejected_by_cache(demo_env: dict[str, Any]) -> None:
    """TC-09 (Phòng thủ): Gửi lặp lại cùng một nonce trong cửa sổ TTL bị `ReplayCache` chặn."""
    accounts = demo_env["accounts"]
    shared_key = bytes.fromhex(str(accounts["alice"]["shared_key_hex"]))
    cfg = _v3_cfg(demo_env)
    srv = V3ChallengeAuthServer(config=cfg, accounts=accounts)

    now = time.time()
    nonce = generate_nonce(cfg.nonce_bytes)
    mac = compute_challenge_mac(shared_key, "alice", nonce, now, cfg.direction_tag_c2s)
    pkt = {"user_id": "alice", "nonce": nonce, "timestamp": now, "mac": mac}

    first = srv.authenticate_payload(pkt, now=now)
    second = srv.authenticate_payload(pkt, now=now + 1)
    assert first["success"] is True
    assert second["success"] is False
    assert second["details"]["reason"] == "REPLAY_DETECTED"


def test_replay_attack_succeeds_on_v1_vulnerable_baseline(demo_env: dict[str, Any]) -> None:
    """TC-10 (Tấn công phát lại): `SnifferAttacker` nghe lén và phát lại thành công trên V1."""
    accounts = demo_env["accounts"]
    alice = accounts["alice"]
    cfg = _v1_cfg(demo_env)
    attacker = SnifferAttacker(
        capture_file=demo_env["captures_dir"] / "v1_cap.json",
        log_file=demo_env["logs_dir"] / "attacker.log",
    )

    with V1PlainAuthServer(config=cfg, accounts=accounts) as srv:
        pkt = build_v1_packet("alice", str(alice["demo_password_runtime"]))
        attacker.intercept(pkt, protocol="V1-PLAIN")
        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)

    assert replay_res["success"] is True


def test_replay_attack_behavior_on_v2(demo_env: dict[str, Any]) -> None:
    """TC-11 (Tấn công phát lại): V2 giấu được mật khẩu rõ nhưng bản băm tĩnh vẫn phát lại được."""
    accounts = demo_env["accounts"]
    alice = accounts["alice"]
    cfg = _v2_cfg(demo_env)
    attacker = SnifferAttacker(
        capture_file=demo_env["captures_dir"] / "v2_cap.json",
        log_file=demo_env["logs_dir"] / "attacker.log",
    )

    digest = hash_password_with_salt(
        str(alice["demo_password_runtime"]),
        str(alice["password_salt_hex"]),
        cfg.pbkdf2_iterations,
    )
    pkt = build_v2_packet("alice", digest)
    assert str(alice["demo_password_runtime"]) not in json.dumps(pkt)

    with V2HashAuthServer(config=cfg, accounts=accounts) as srv:
        attacker.intercept(pkt, protocol="V2-HASH")
        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)

    assert replay_res["success"] is True


def test_replay_attack_blocked_on_v3_hardened(demo_env: dict[str, Any]) -> None:
    """TC-12 (Tấn công phát lại): `SnifferAttacker` phát lại gói tin V3 bị chặn 100%."""
    accounts = demo_env["accounts"]
    shared_key = bytes.fromhex(str(accounts["alice"]["shared_key_hex"]))
    cfg = _v3_cfg(demo_env)
    attacker = SnifferAttacker(
        capture_file=demo_env["captures_dir"] / "v3_cap.json",
        log_file=demo_env["logs_dir"] / "attacker.log",
    )

    now = time.time()
    nonce = generate_nonce(cfg.nonce_bytes)
    mac = compute_challenge_mac(shared_key, "alice", nonce, now, cfg.direction_tag_c2s)
    pkt = {"protocol": "V3-CHALLENGE", "action": "AUTH_RESP", "user_id": "alice", "nonce": nonce, "timestamp": now, "mac": mac}

    with V3ChallengeAuthServer(config=cfg, accounts=accounts) as srv:
        client = V3ChallengeAuthClient(host=cfg.host, port=srv.bound_port, timeout=cfg.socket_timeout_seconds)
        first_res = client.send_raw_packet(pkt)
        attacker.intercept(pkt, protocol="V3-CHALLENGE")
        replay_res = attacker.replay(target_host=cfg.host, target_port=srv.bound_port)

    assert first_res["success"] is True
    assert replay_res["success"] is False


def test_kerberos_expired_ticket_rejected(demo_env: dict[str, Any]) -> None:
    """TC-13 (Lỗi Kerberos): Service Ticket hết hạn bị `ServiceServer` từ chối."""
    cfg = load_kerberos_config()
    krb = demo_env["krb_data"]
    client_keys = {uid: bytes.fromhex(v["long_term_key_hex"]) for uid, v in krb["client_keys"].items()}
    tgs_secret = bytes.fromhex(krb["kdc_services"]["tgs"]["tgs_secret_key_hex"])
    app_secret = bytes.fromhex(krb["kdc_services"]["app_server"]["service_secret_key_hex"])

    as_srv = AuthenticationServer(config=cfg, client_keys=client_keys, tgs_secret_key=tgs_secret)
    tgs_srv = TicketGrantingServer(config=cfg, tgs_secret_key=tgs_secret, service_keys={cfg.app_server_id: app_secret})
    app_srv = ServiceServer(service_id=cfg.app_server_id, service_secret_key=app_secret, config=cfg)

    t0 = time.time()
    as_rep = as_srv.process_as_req("alice", now=t0)
    auth_tgs = create_authenticator("alice", as_rep["session_key_c_tgs_hex"], timestamp=t0)
    tgs_rep = tgs_srv.process_tgs_req(as_rep["tgt"], auth_tgs, cfg.app_server_id, now=t0, lifetime_override=5)

    t_expired = t0 + 10
    auth_ap = create_authenticator("alice", tgs_rep["session_key_c_v_hex"], timestamp=t_expired)
    ap_rep = app_srv.process_ap_req(tgs_rep["service_ticket"], auth_ap, now=t_expired)
    assert ap_rep["success"] is False


def test_v3_reflection_direction_binding_blocks_swap(demo_env: dict[str, Any]) -> None:
    """TC-14 (Phòng thủ phản chiếu): MAC chiều `S->C` không thể dùng thay thế cho chiều `C->S`."""
    accounts = demo_env["accounts"]
    shared_key = bytes.fromhex(str(accounts["alice"]["shared_key_hex"]))
    cfg = _v3_cfg(demo_env)
    srv = V3ChallengeAuthServer(config=cfg, accounts=accounts)

    now = time.time()
    nonce = generate_nonce(cfg.nonce_bytes)
    wrong_direction_mac = compute_challenge_mac(shared_key, "alice", nonce, now, cfg.direction_tag_s2c)

    res = srv.authenticate_payload(
        {"user_id": "alice", "nonce": nonce, "timestamp": now, "mac": wrong_direction_mac},
        now=now,
    )
    assert res["success"] is False
    assert res["details"]["reason"] == "INVALID_MAC"
