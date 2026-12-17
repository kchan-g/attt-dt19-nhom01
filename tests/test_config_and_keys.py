"""Kiểm thử đơn vị cho cấu hình chung (config/settings.json) và bộ sinh khóa CSPRNG.

Author: Tuan (Nhóm 01 - ĐT19)
Task: W1-01 - Khởi tạo repo & Cấu hình chung
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from src.config_loader import load_settings
from src.key_generator import (
    derive_password_hash,
    generate_all_demo_keys,
    generate_secure_bytes,
)

__author__ = "Tuan"


class TestConfigAndKeyGenerator(unittest.TestCase):
    """Kiểm tra tính đúng đắn của tệp cấu hình và tính ngẫu nhiên mật mã của bộ sinh khóa."""

    def test_load_settings_valid_structure(self) -> None:
        """Cấu hình mặc định phải có đầy đủ các mục bắt buộc và tham số đạt chuẩn."""
        settings = load_settings()
        self.assertEqual(settings["project"]["name"], "attt-dt19-nhom01")
        self.assertGreaterEqual(settings["crypto"]["nonce_bytes"], 16)
        self.assertGreaterEqual(settings["crypto"]["shared_key_bytes"], 32)
        self.assertIn("v1", settings["protocols"])
        self.assertIn("v2", settings["protocols"])
        self.assertIn("v3", settings["protocols"])
        self.assertIn("kerberos", settings["protocols"])

    def test_generate_secure_bytes_sources(self) -> None:
        """Kiểm tra sinh byte ngẫu nhiên từ cả secrets và os.urandom."""
        b1 = generate_secure_bytes(32, source="secrets")
        b2 = generate_secure_bytes(32, source="secrets")
        b3 = generate_secure_bytes(16, source="os.urandom")

        self.assertEqual(len(b1), 32)
        self.assertEqual(len(b3), 16)
        self.assertNotEqual(b1, b2)

        with self.assertRaises(ValueError):
            generate_secure_bytes(0)
        with self.assertRaises(ValueError):
            generate_secure_bytes(16, source="invalid_source")

    def test_generate_all_demo_keys_dynamic_and_unique(self) -> None:
        """Hai lần sinh khóa độc lập phải cho ra các khóa 256-bit khác nhau hoàn toàn."""
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            paths1 = generate_all_demo_keys(output_dir=tmp1, overwrite=True)
            paths2 = generate_all_demo_keys(output_dir=tmp2, overwrite=True)

            acc1 = json.loads(Path(paths1["demo_accounts"]).read_text(encoding="utf-8"))
            acc2 = json.loads(Path(paths2["demo_accounts"]).read_text(encoding="utf-8"))
            krb1 = json.loads(Path(paths1["kerberos_keys"]).read_text(encoding="utf-8"))
            krb2 = json.loads(Path(paths2["kerberos_keys"]).read_text(encoding="utf-8"))

            alice1 = acc1["accounts"]["alice"]
            alice2 = acc2["accounts"]["alice"]

            self.assertEqual(alice1["key_bits"], 256)
            self.assertEqual(len(bytes.fromhex(alice1["shared_key_hex"])), 32)
            self.assertNotEqual(alice1["shared_key_hex"], alice2["shared_key_hex"])
            self.assertNotEqual(alice1["demo_password_runtime"], alice2["demo_password_runtime"])

            # Kiểm tra khớp PBKDF2 hash
            recomputed = derive_password_hash(
                alice1["demo_password_runtime"],
                bytes.fromhex(alice1["password_salt_hex"]),
                load_settings()["crypto"]["pbkdf2_iterations"],
            )
            self.assertEqual(alice1["password_hash_pbkdf2_hex"], recomputed)

            # Kiểm tra khóa Kerberos KDC
            self.assertNotEqual(
                krb1["kdc_services"]["tgs"]["tgs_secret_key_hex"],
                krb2["kdc_services"]["tgs"]["tgs_secret_key_hex"],
            )


if __name__ == "__main__":
    unittest.main()
