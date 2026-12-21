"""Kiểm thử đơn vị cho khung giao thức V1 dạng Plaintext (Task W1-03).

Kiểm tra việc nạp cấu hình từ `config/settings.json`, giao diện chuẩn Client/Server
và luồng gửi mật khẩu dạng plaintext của `src/proto_v1_plain.py`.

Author: Bao (Nhóm 01 - ĐT19)
Task: W1-03 - Thiết kế khung giao thức V1
"""

from __future__ import annotations

import json
import secrets
import tempfile
import unittest
from pathlib import Path

from src.key_generator import generate_all_demo_keys
from src.proto_v1_plain import (
    MSG_TYPE_LOGIN,
    PROTOCOL_VERSION,
    V1PlainAuthClient,
    V1PlainAuthServer,
    build_login_packet,
    load_v1_config,
)

__author__ = "Bao"


class TestProtoV1Skeleton(unittest.TestCase):
    """Kiểm thử khung giao thức V1 cho Task W1-03."""

    def test_load_v1_config_from_settings(self) -> None:
        """Đọc đúng tham số mạng và cờ giao thức V1 từ config/settings.json."""
        cfg = load_v1_config()
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertGreater(cfg.port, 0)
        self.assertFalse(cfg.use_nonce)
        self.assertFalse(cfg.use_timestamp)
        self.assertFalse(cfg.mutual_auth)
        self.assertFalse(cfg.replay_cache_enabled)

    def test_build_login_packet_plaintext_format(self) -> None:
        """Gói tin LOGIN V1 phải có đúng định dạng chứa mật khẩu dạng plaintext."""
        sample_cred = secrets.token_urlsafe(10)
        packet = build_login_packet("alice", sample_cred)
        self.assertEqual(packet["protocol"], PROTOCOL_VERSION)
        self.assertEqual(packet["type"], MSG_TYPE_LOGIN)
        self.assertEqual(packet["user_id"], "alice")
        self.assertEqual(packet["password"], sample_cred)

    def test_client_server_plaintext_login_and_wrong_password(self) -> None:
        """Luồng Client/Server V1 xác thực đúng tài khoản hợp lệ và từ chối mật khẩu sai."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            paths = generate_all_demo_keys(output_dir=Path(tmp_dir) / "keys", overwrite=True)
            accounts = json.loads(Path(paths["demo_accounts"]).read_text(encoding="utf-8"))["accounts"]
            alice_cred = str(accounts["alice"]["demo_password_runtime"])
            wrong_cred = secrets.token_urlsafe(12)

            with V1PlainAuthServer(accounts=accounts, port=0) as server:
                client = V1PlainAuthClient(host=server.host, port=server.bound_port)

                ok_res = client.authenticate("alice", alice_cred)
                self.assertTrue(ok_res.success)
                self.assertEqual(ok_res.status, "AUTH_OK")
                self.assertIn(alice_cred, ok_res.wire_request)

                fail_res = client.authenticate("alice", wrong_cred)
                self.assertFalse(fail_res.success)
                self.assertEqual(fail_res.status, "AUTH_FAIL")
                self.assertEqual(fail_res.reason, "INVALID_PASSWORD")


if __name__ == "__main__":
    unittest.main()
