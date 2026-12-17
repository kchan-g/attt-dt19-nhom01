"""Module sinh khóa bí mật và tài khoản demo an toàn bằng secrets và os.urandom.

Module này đảm bảo KHÔNG hard-code bất kỳ mật khẩu hay khóa bí mật nào trong mã nguồn.
Mọi khóa đối xứng, salt, mật khẩu demo và khóa KDC (Kerberos) đều được tạo động tại thời
điểm chạy thông qua bộ sinh số ngẫu nhiên an toàn mật mã (CSPRNG) của hệ điều hành.

Author: Tuan (Nhóm 01 - ĐT19)
Task: W1-01 - Khởi tạo repo & Cấu hình chung
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_settings, resolve_project_path

__author__ = "Tuan"


def generate_secure_bytes(num_bytes: int, source: str = "secrets") -> bytes:
    """Sinh chuỗi byte ngẫu nhiên an toàn mật mã (CSPRNG).

    Args:
        num_bytes: Số byte cần sinh (phải lớn hơn 0).
        source: Nguồn CSPRNG, hỗ trợ 'secrets' hoặc 'os.urandom'.

    Returns:
        Chuỗi bytes ngẫu nhiên có độ dài đúng bằng num_bytes.

    Raises:
        ValueError: Nếu num_bytes <= 0 hoặc source không hợp lệ.
    """
    if num_bytes <= 0:
        raise ValueError("num_bytes phải lớn hơn 0.")
    if source == "secrets":
        return secrets.token_bytes(num_bytes)
    if source == "os.urandom":
        return os.urandom(num_bytes)
    raise ValueError(f"Nguồn CSPRNG không hợp lệ: {source}. Chỉ chấp nhận 'secrets' hoặc 'os.urandom'.")


def derive_password_hash(password: str, salt: bytes, iterations: int) -> str:
    """Dẫn xuất mã băm mật khẩu bằng PBKDF2-HMAC-SHA256.

    Args:
        password: Mật khẩu dạng chuỗi UTF-8 (được sinh động cho tài khoản demo).
        salt: Chuỗi salt ngẫu nhiên từ CSPRNG.
        iterations: Số vòng lặp PBKDF2.

    Returns:
        Chuỗi hex của khóa dẫn xuất 32-byte.
    """
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=32,
    )
    return derived.hex()


def build_demo_accounts_payload(settings: dict[str, Any]) -> dict[str, Any]:
    """Tạo cấu trúc dữ liệu tài khoản demo và khóa chia sẻ cho V1, V2, V3.

    Args:
        settings: Từ điển cấu hình nạp từ config/settings.json.

    Returns:
        Từ điển JSON chứa metadata và danh sách tài khoản với khóa sinh ngẫu nhiên.
    """
    crypto_cfg = settings["crypto"]
    account_cfg = settings["demo_accounts"]

    salt_bytes = int(crypto_cfg["salt_bytes"])
    key_bytes = int(crypto_cfg["shared_key_bytes"])
    iterations = int(crypto_cfg["pbkdf2_iterations"])
    pw_bytes = int(account_cfg.get("demo_password_bytes", 12))

    accounts: dict[str, dict[str, Any]] = {}
    for user in account_cfg["default_users"]:
        user_id = str(user["user_id"])
        # Sinh mật khẩu demo và salt/khóa hoàn toàn bằng CSPRNG (không hard-code)
        ephemeral_demo_pass = secrets.token_urlsafe(pw_bytes)
        salt = generate_secure_bytes(salt_bytes, source="os.urandom")
        shared_key = generate_secure_bytes(key_bytes, source="secrets")

        accounts[user_id] = {
            "user_id": user_id,
            "role": user.get("role", "client"),
            "description": user.get("description", ""),
            "demo_password_runtime": ephemeral_demo_pass,
            "password_salt_hex": salt.hex(),
            "password_hash_pbkdf2_hex": derive_password_hash(ephemeral_demo_pass, salt, iterations),
            "shared_key_hex": shared_key.hex(),
            "key_bits": len(shared_key) * 8,
            "csprng_source": "secrets.token_bytes + os.urandom",
        }

    return {
        "metadata": {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "generator": "src/key_generator.py",
            "csprng": "secrets + os.urandom",
            "kdf": f"pbkdf2_hmac_sha256 ({iterations} iterations)",
            "warning": "Tệp sinh tự động cho mục đích demo cục bộ. Không commit khóa thật lên Git.",
        },
        "accounts": accounts,
    }


def build_kerberos_keys_payload(settings: dict[str, Any]) -> dict[str, Any]:
    """Tạo bộ khóa KDC và khóa dài hạn cho mô phỏng luồng vé Kerberos.

    Args:
        settings: Từ điển cấu hình nạp từ config/settings.json.

    Returns:
        Từ điển JSON chứa khóa bí mật của AS, TGS, Application Server và khóa Client-AS.
    """
    crypto_cfg = settings["crypto"]
    krb_cfg = settings["protocols"]["kerberos"]
    account_cfg = settings["demo_accounts"]

    key_bytes = int(crypto_cfg.get("ticket_key_bytes", 32))

    client_long_term_keys: dict[str, dict[str, Any]] = {}
    for user in account_cfg["default_users"]:
        user_id = str(user["user_id"])
        client_key = generate_secure_bytes(key_bytes, source="os.urandom")
        client_long_term_keys[user_id] = {
            "principal": f"{user_id}@{krb_cfg['realm']}",
            "long_term_key_hex": client_key.hex(),
            "key_bits": len(client_key) * 8,
        }

    return {
        "metadata": {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "generator": "src/key_generator.py",
            "csprng": "secrets + os.urandom",
            "realm": krb_cfg["realm"],
            "warning": "Tệp sinh tự động cho mô phỏng Kerberos cục bộ. Không commit khóa thật lên Git.",
        },
        "kdc_services": {
            "as": {
                "service_id": krb_cfg["as_id"],
                "master_key_hex": generate_secure_bytes(key_bytes, source="secrets").hex(),
                "key_bits": key_bytes * 8,
            },
            "tgs": {
                "service_id": krb_cfg["tgs_id"],
                "tgs_secret_key_hex": generate_secure_bytes(key_bytes, source="os.urandom").hex(),
                "key_bits": key_bytes * 8,
            },
            "app_server": {
                "service_id": krb_cfg["app_server_id"],
                "service_secret_key_hex": generate_secure_bytes(key_bytes, source="secrets").hex(),
                "key_bits": key_bytes * 8,
            },
        },
        "client_keys": client_long_term_keys,
    }


def write_json_secure(target_path: Path, payload: dict[str, Any]) -> None:
    """Ghi tệp JSON khóa demo và cố gắng thu hẹp quyền đọc/ghi ở mức người dùng.

    Args:
        target_path: Đường dẫn tệp đích cần ghi.
        payload: Dữ liệu JSON cần lưu.
    """
    target_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False)
    target_path.write_text(serialized + "\n", encoding="utf-8")
    try:
        os.chmod(target_path, 0o600)
    except OSError:
        # Trên Windows quyền POSIX chmod có thể bị bỏ qua; chấp nhận fallback an toàn.
        pass


def generate_all_demo_keys(
    config_path: Path | str | None = None,
    output_dir: Path | str | None = None,
    overwrite: bool = False,
) -> dict[str, Path]:
    """Sinh đầy đủ tệp tài khoản demo và tệp khóa Kerberos vào data/demo_keys/.

    Args:
        config_path: Đường dẫn tệp settings.json (tùy chọn).
        output_dir: Thư mục ghi khóa đầu ra (mặc định đọc từ settings.json).
        overwrite: Nếu False và tệp đã tồn tại thì giữ nguyên để không làm mất khóa phiên hiện tại.

    Returns:
        Từ điển ánh xạ tên bộ khóa sang đường dẫn Path đã sinh.
    """
    settings = load_settings(config_path)

    if output_dir is not None:
        base_out = Path(output_dir).resolve()
        accounts_path = base_out / "demo_accounts.json"
        kerberos_path = base_out / "kerberos_keys.json"
    else:
        accounts_path = resolve_project_path(settings["paths"]["demo_accounts_file"], PROJECT_ROOT)
        kerberos_path = resolve_project_path(settings["paths"]["kerberos_keys_file"], PROJECT_ROOT)

    if overwrite or not accounts_path.exists():
        accounts_payload = build_demo_accounts_payload(settings)
        write_json_secure(accounts_path, accounts_payload)

    if overwrite or not kerberos_path.exists():
        kerberos_payload = build_kerberos_keys_payload(settings)
        write_json_secure(kerberos_path, kerberos_payload)

    return {
        "demo_accounts": accounts_path,
        "kerberos_keys": kerberos_path,
    }


def main() -> None:
    """Điểm vào CLI cho phép sinh hoặc tái sinh khóa demo bằng dòng lệnh."""
    parser = argparse.ArgumentParser(
        description="Sinh khóa và tài khoản demo bằng CSPRNG (secrets/os.urandom) cho đồ án ĐT19."
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Đường dẫn tùy chọn tới config/settings.json.",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=None,
        help="Thư mục lưu khóa đầu ra (mặc định dùng đường dẫn trong settings.json).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Ghi đè và sinh lại toàn bộ khóa demo mới.",
    )
    args = parser.parse_args()

    result = generate_all_demo_keys(
        config_path=args.config,
        output_dir=args.output_dir,
        overwrite=args.force,
    )
    print("[OK] Đã khởi tạo khóa và tài khoản demo bằng secrets/os.urandom:")
    for label, file_path in result.items():
        print(f"  - {label}: {file_path}")


if __name__ == "__main__":
    main()
