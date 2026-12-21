"""Khung giao thức xác thực V2 (Băm mật khẩu với Salt / HMAC-SHA256) — Nhóm 01 ĐT19.

Module khung (skeleton) cho tác vụ W1-04 & W2-02:
- Thiết kế cấu trúc gói tin và hàm băm mật khẩu (SHA-256 / HMAC-SHA256 kèm salt từ
  `data/demo_keys/`) cho phiên bản V2, đảm bảo không lưu và không truyền mật khẩu rõ.
- Phía Server xác minh bằng so sánh hằng thời gian (`hmac.compare_digest`), xử lý ngoại
  lệ an toàn (`try/except`) và ghi nhật ký phiên đăng nhập.

Author: Dat (Nhóm 01 - ĐT19)
Tasks: W1-04, W2-02, W3-03
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import socket
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_settings, resolve_project_path

__author__ = "Dat"

PROTOCOL_VERSION = "V2-HASH"


@dataclass(frozen=True)
class V2ProtocolConfig:
    """Cấu hình giao thức V2 nạp từ `config/settings.json`."""

    host: str
    port: int
    socket_timeout_seconds: float
    max_message_bytes: int
    hash_algorithm: str
    mac_algorithm: str
    pbkdf2_iterations: int
    demo_accounts_file: Path
    log_file: Path


@dataclass
class V2AuthResult:
    """Kết quả một phiên xác thực V2 (Client/Server)."""

    success: bool
    user_id: str
    message: str
    protocol: str = PROTOCOL_VERSION
    timestamp_utc: str = ""
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Chuyển kết quả xác thực sang dictionary."""
        return asdict(self)


def load_v2_config(config_path: Path | str | None = None) -> V2ProtocolConfig:
    """Đọc cấu hình V2 từ `config/settings.json`.

    # TODO:
    # 1. Gọi `load_settings(config_path)` để lấy toàn bộ cấu hình.
    # 2. Trích xuất `network`, `crypto`, `paths` và trả về `V2ProtocolConfig`.
    # 3. Đặt đường dẫn log mặc định tại `evidence/logs/proto_v2_hash.log`.
    """
    settings = load_settings(config_path)
    network = settings["network"]
    crypto = settings["crypto"]
    paths = settings["paths"]
    return V2ProtocolConfig(
        host=str(network["host"]),
        port=int(network["server_port"]),
        socket_timeout_seconds=float(network["socket_timeout_seconds"]),
        max_message_bytes=int(network["max_message_bytes"]),
        hash_algorithm=str(crypto["hash_algorithm"]),
        mac_algorithm=str(crypto["mac_algorithm"]),
        pbkdf2_iterations=int(crypto["pbkdf2_iterations"]),
        demo_accounts_file=resolve_project_path(paths["demo_accounts_file"], PROJECT_ROOT),
        log_file=resolve_project_path(paths["logs_dir"], PROJECT_ROOT) / "proto_v2_hash.log",
    )


def load_demo_accounts(accounts_file: Path | str | None = None) -> dict[str, dict[str, Any]]:
    """Đọc danh sách tài khoản và salt/hash từ `data/demo_keys/`.

    # TODO:
    # 1. Đọc tệp JSON tại `accounts_file` (mặc định `data/demo_keys/demo_accounts.json`).
    # 2. Xử lý `FileNotFoundError` / `json.JSONDecodeError` an toàn bằng `try/except`.
    # 3. Trả về dictionary `accounts` chứa `password_salt_hex`, `password_hash_pbkdf2_hex`, `shared_key_hex`.
    """
    raise NotImplementedError("TODO (Dat): Cài đặt hàm đọc tài khoản & salt từ data/demo_keys/.")


def hash_password_with_salt(password: str, salt_hex: str, iterations: int = 200_000) -> str:
    """Băm mật khẩu với salt bằng SHA-256 / PBKDF2-HMAC-SHA256.

    # TODO:
    # 1. Chuyển `salt_hex` sang bytes (`bytes.fromhex(salt_hex)`).
    # 2. Dùng `hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)`
    #    hoặc HMAC-SHA256 theo thiết kế của V2 và trả về chuỗi hex.
    """
    raise NotImplementedError("TODO (Dat): Cài đặt hàm băm mật khẩu kèm salt.")


def build_login_packet(user_id: str, credential_digest: str, nonce_hex: str = "") -> dict[str, Any]:
    """Đóng gói thông điệp đăng nhập V2 (chỉ chứa digest/HMAC, không chứa mật khẩu rõ).

    # TODO:
    # 1. Tạo dict gói tin chuẩn khớp với V1 (`protocol`, `action`, `user_id`, `digest`, ...).
    # 2. Nếu có dùng nonce 1 chiều cho V2, bổ sung trường `nonce` vào gói tin.
    """
    raise NotImplementedError("TODO (Dat): Cài đặt hàm đóng gói gói tin V2.")


def serialize_packet(packet: dict[str, Any]) -> bytes:
    """Tuần tự hóa gói tin JSON thành bytes kết thúc bằng `\\n` (khớp chuẩn V1)."""
    return (json.dumps(packet, ensure_ascii=False) + "\n").encode("utf-8")


def parse_packet(raw_bytes: bytes) -> dict[str, Any]:
    """Giải mã bytes nhận từ socket thành gói tin dict (khớp chuẩn V1).

    # TODO:
    # 1. Decode UTF-8, strip whitespace và parse JSON.
    # 2. Bắt `UnicodeDecodeError` / `json.JSONDecodeError` và ném `ValueError` rõ nghĩa.
    """
    raise NotImplementedError("TODO (Dat): Cài đặt hàm giải mã gói tin JSON.")


class V2HashAuthServer:
    """Máy chủ xác thực V2 (xác minh bằng băm mật khẩu + `hmac.compare_digest`)."""

    def __init__(
        self,
        config: V2ProtocolConfig | None = None,
        accounts: dict[str, dict[str, Any]] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        """Khởi tạo Server V2.

        # TODO:
        # 1. Nạp `V2ProtocolConfig` và danh sách tài khoản từ `data/demo_keys/`.
        # 2. Thiết lập `logging.Logger` ghi log phiên đăng nhập ra `config.log_file`.
        # 3. Chuẩn bị socket TCP (`self._server_socket`) và cờ dừng an toàn.
        """
        self.config = config or load_v2_config()
        self.accounts = accounts or {}
        self.logger = logger or logging.getLogger("proto_v2_hash")
        self._server_socket: socket.socket | None = None

    def _verify_credential(self, account: dict[str, Any], candidate_digest: str) -> bool:
        """Xác minh digest phía Server bằng so sánh an toàn `hmac.compare_digest`.

        # TODO:
        # 1. Lấy giá trị hash/digest chuẩn từ `account`.
        # 2. Dùng `hmac.compare_digest(expected_digest, candidate_digest)` để tránh timing attack.
        # 3. Bắt ngoại lệ `TypeError`/`ValueError` nếu đầu vào không hợp lệ, trả về False.
        """
        raise NotImplementedError("TODO (Dat): Cài đặt xác minh bằng hmac.compare_digest.")

    def authenticate_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Xử lý logic xác thực một gói tin dict từ Client (khớp chuẩn V1).

        # TODO:
        # 1. Kiểm tra các trường bắt buộc (`user_id`, `digest`/`credential`) không rỗng.
        # 2. Tìm tài khoản trong `self.accounts`; nếu không thấy trả về phản hồi thất bại.
        # 3. Gọi `self._verify_credential(...)` và ghi log kết quả (thành công/thất bại).
        # 4. Bọc `try/except` để không làm sập Server khi gặp dữ liệu lỗi.
        """
        raise NotImplementedError("TODO (Dat): Cài đặt authenticate_payload cho V2.")

    def start(self) -> int:
        """Khởi động TCP Server ở chế độ lắng nghe và trả về cổng thực tế."""
        # TODO: Bind socket, listen và khởi chạy luồng chấp nhận kết nối (khớp V1).
        raise NotImplementedError("TODO (Dat): Cài đặt start() cho V2HashAuthServer.")

    def stop(self) -> None:
        """Dừng Server và đóng socket an toàn."""
        # TODO: Đóng `self._server_socket` trong `try/except OSError`.
        pass

    def __enter__(self) -> V2HashAuthServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class V2HashAuthClient:
    """Máy khách xác thực V2 (băm mật khẩu trước khi gửi qua mạng)."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5000, timeout: float = 5.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def authenticate(self, user_id: str, password: str, salt_hex: str) -> V2AuthResult:
        """Thực hiện đăng nhập V2 qua TCP socket.

        # TODO:
        # 1. Băm `password` với `salt_hex` bằng `hash_password_with_salt`.
        # 2. Đóng gói bằng `build_login_packet` và tuần tự hóa bằng `serialize_packet`.
        # 3. Kết nối TCP tới `(self.host, self.port)`, gửi gói tin, nhận phản hồi.
        # 4. Bắt `socket.timeout`, `OSError`, `ValueError` bằng `try/except` và trả về `V2AuthResult`.
        """
        raise NotImplementedError("TODO (Dat): Cài đặt authenticate() cho V2HashAuthClient.")

    def send_raw_packet(self, packet: dict[str, Any]) -> dict[str, Any]:
        """Gửi trực tiếp một gói tin dict thô (phục vụ kiểm thử và mô phỏng replay)."""
        # TODO: Kết nối TCP, gửi `serialize_packet(packet)`, đọc phản hồi và parse JSON.
        raise NotImplementedError("TODO (Dat): Cài đặt send_raw_packet() cho V2HashAuthClient.")
