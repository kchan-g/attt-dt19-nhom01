"""Module nạp và xác thực tệp cấu hình chung config/settings.json cho toàn bộ đồ án ĐT19.

Author: Tuan (Nhóm 01 - ĐT19)
Task: W1-01 - Khởi tạo repo & Cấu hình chung
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

__author__ = "Tuan"

PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH: Path = PROJECT_ROOT / "config" / "settings.json"


def load_settings(config_path: Path | str | None = None) -> dict[str, Any]:
    """Đọc và kiểm tra tính hợp lệ cơ bản của tệp cấu hình JSON.

    Args:
        config_path: Đường dẫn tới tệp settings.json. Mặc định dùng config/settings.json.

    Returns:
        Từ điển chứa toàn bộ tham số cấu hình của dự án.

    Raises:
        FileNotFoundError: Nếu tệp cấu hình không tồn tại.
        ValueError: Nếu cấu hình thiếu các mục bắt buộc hoặc tham số mật mã không đạt chuẩn.
    """
    path = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy tệp cấu hình tại: {path}")

    with path.open("r", encoding="utf-8") as handle:
        settings: dict[str, Any] = json.load(handle)

    required_sections = ("project", "paths", "network", "crypto", "protocols", "demo_accounts")
    missing = [section for section in required_sections if section not in settings]
    if missing:
        raise ValueError(f"Tệp cấu hình thiếu các mục bắt buộc: {', '.join(missing)}")

    crypto = settings["crypto"]
    if crypto.get("nonce_bytes", 0) < 16:
        raise ValueError("Tham số crypto.nonce_bytes phải >= 16 bytes (128-bit) để chống đoán/trùng Nonce.")
    if crypto.get("shared_key_bytes", 0) < 32:
        raise ValueError("Tham số crypto.shared_key_bytes phải >= 32 bytes (256-bit).")

    return settings


def resolve_project_path(relative_path: str, root: Path | None = None) -> Path:
    """Chuyển đổi đường dẫn tương đối trong settings.json thành đường dẫn tuyệt đối.

    Args:
        relative_path: Đường dẫn tương đối tính từ thư mục gốc dự án.
        root: Thư mục gốc dự án (mặc định dùng PROJECT_ROOT).

    Returns:
        Đường dẫn tuyệt đối dạng Path.
    """
    base = root if root is not None else PROJECT_ROOT
    return (base / relative_path).resolve()
