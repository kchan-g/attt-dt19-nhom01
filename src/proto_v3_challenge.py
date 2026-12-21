"""Khung giao thức xác thực V3 (Thử thách–Phản hồi dùng Nonce + Timestamp + Replay Cache).

Module khung (skeleton) cho tác vụ W1-05 & W2-03:
- Cơ chế thử thách–phản hồi (Challenge-Response) dùng nonce ngẫu nhiên
  (`secrets.token_bytes`) và dấu thời gian (`timestamp`) chống phát lại.
- Phía Server kiểm tra cửa sổ thời gian hợp lệ từ `config/settings.json` và duy trì
  bộ nhớ đệm nonce đã dùng (`ReplayCache`) để từ chối gói tin phát lại.

Author: Hoai (Nhóm 01 - ĐT19)
Tasks: W1-05, W2-03, W3-04
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import socket
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_settings, resolve_project_path

__author__ = "Hoai"

PROTOCOL_VERSION = "V3-CHALLENGE"


@dataclass(frozen=True)
class V3ProtocolConfig:
    """Cấu hình giao thức V3 nạp từ `config/settings.json`."""

    host: str
    port: int
    socket_timeout_seconds: float
    max_message_bytes: int
    nonce_bytes: int
    nonce_ttl_seconds: int
    max_clock_skew_seconds: int
    replay_cache_ttl_seconds: int
    mutual_auth: bool
    direction_tag_c2s: str
    direction_tag_s2c: str
    demo_accounts_file: Path
    log_file: Path


@dataclass
class V3AuthResult:
    """Kết quả một phiên xác thực V3."""

    success: bool
    user_id: str
    message: str
    protocol: str = PROTOCOL_VERSION
    session_key_hex: str = ""
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Chuyển kết quả sang dictionary."""
        return asdict(self)


def load_v3_config(config_path: Path | str | None = None) -> V3ProtocolConfig:
    """Đọc cấu hình V3 (nonce, cửa sổ thời gian, replay cache TTL) từ `config/settings.json`.

    # TODO:
    # 1. Nạp `settings = load_settings(config_path)`.
    # 2. Đọc `protocols.v3` (`nonce_bytes`, `nonce_ttl_seconds`, `max_clock_skew_seconds`,
    #    `replay_cache_ttl_seconds`, `mutual_auth`, `direction_tags`).
    """
    settings = load_settings(config_path)
    network = settings["network"]
    paths = settings["paths"]
    v3 = settings["protocols"]["v3"]
    tags = v3.get("direction_tags", {})
    return V3ProtocolConfig(
        host=str(network["host"]),
        port=int(network["server_port"]),
        socket_timeout_seconds=float(network["socket_timeout_seconds"]),
        max_message_bytes=int(network["max_message_bytes"]),
        nonce_bytes=int(v3["nonce_bytes"]),
        nonce_ttl_seconds=int(v3["nonce_ttl_seconds"]),
        max_clock_skew_seconds=int(v3["max_clock_skew_seconds"]),
        replay_cache_ttl_seconds=int(v3["replay_cache_ttl_seconds"]),
        mutual_auth=bool(v3["mutual_auth"]),
        direction_tag_c2s=str(tags.get("client_to_server", "C->S")),
        direction_tag_s2c=str(tags.get("server_to_client", "S->C")),
        demo_accounts_file=resolve_project_path(paths["demo_accounts_file"], PROJECT_ROOT),
        log_file=resolve_project_path(paths["logs_dir"], PROJECT_ROOT) / "proto_v3_challenge.log",
    )


def generate_nonce(num_bytes: int = 16) -> str:
    """Sinh nonce ngẫu nhiên chuẩn mật mã học bằng `secrets.token_bytes`.

    # TODO:
    # 1. Kiểm tra `num_bytes >= 16` (nếu nhỏ hơn thì ném `ValueError`).
    # 2. Sinh `secrets.token_bytes(num_bytes)` và trả về chuỗi hex (`.hex()`).
    """
    raise NotImplementedError("TODO (Hoai): Cài đặt generate_nonce() dùng secrets.token_bytes.")


def compute_challenge_mac(
    shared_key: bytes,
    user_id: str,
    nonce_hex: str,
    timestamp: float,
    direction_tag: str = "C->S",
) -> str:
    """Tính HMAC-SHA256 ràng buộc `user_id`, `nonce_hex`, `timestamp` và `direction_tag`.

    # TODO:
    # 1. Tạo thông điệp chuẩn hóa (ví dụ `f"{direction_tag}|{user_id}|{nonce_hex}|{int(timestamp)}"`).
    # 2. Tính `hmac.new(shared_key, message.encode("utf-8"), hashlib.sha256).hexdigest()`.
    """
    raise NotImplementedError("TODO (Hoai): Cài đặt compute_challenge_mac() bằng HMAC-SHA256.")


class ReplayCache:
    """Bộ nhớ đệm lưu các nonce đã sử dụng để phát hiện và chặn tấn công phát lại."""

    def __init__(self, ttl_seconds: int = 60) -> None:
        self.ttl_seconds = ttl_seconds
        self._seen_nonces: dict[str, float] = {}

    def purge_expired(self, now: float | None = None) -> int:
        """Dọn dẹp các nonce đã quá hạn `ttl_seconds` khỏi bộ nhớ đệm."""
        # TODO: Duyệt `self._seen_nonces`, xóa các mục có `now - seen_at > self.ttl_seconds`.
        raise NotImplementedError("TODO (Hoai): Cài đặt purge_expired() cho ReplayCache.")

    def check_and_record(self, nonce_hex: str, now: float | None = None) -> bool:
        """Kiểm tra nonce đã tồn tại chưa; nếu chưa thì ghi nhận và trả về True.

        # TODO:
        # 1. Gọi `self.purge_expired(current_time)`.
        # 2. Nếu `nonce_hex` đã có trong `self._seen_nonces` -> trả về False (phát hiện replay!).
        # 3. Nếu chưa có -> lưu `self._seen_nonces[nonce_hex] = current_time` và trả về True.
        """
        raise NotImplementedError("TODO (Hoai): Cài đặt check_and_record() để chặn lặp nonce.")


class V3ChallengeAuthServer:
    """Máy chủ xác thực V3 (Challenge-Response + Timestamp + Replay Cache)."""

    def __init__(
        self,
        config: V3ProtocolConfig | None = None,
        accounts: dict[str, dict[str, Any]] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config or load_v3_config()
        self.accounts = accounts or {}
        self.logger = logger or logging.getLogger("proto_v3_challenge")
        self.replay_cache = ReplayCache(ttl_seconds=self.config.replay_cache_ttl_seconds)
        self._server_socket: socket.socket | None = None

    def is_timestamp_valid(self, msg_timestamp: float, now: float | None = None) -> bool:
        """Kiểm tra dấu thời gian nằm trong cửa sổ `max_clock_skew_seconds` từ `config/settings.json`.

        # TODO:
        # 1. Lấy `current = time.time()` nếu `now is None`.
        # 2. Kiểm tra `abs(current - float(msg_timestamp)) <= self.config.max_clock_skew_seconds`.
        """
        raise NotImplementedError("TODO (Hoai): Cài đặt kiểm tra cửa sổ thời gian hợp lệ.")

    def issue_challenge(self, user_id: str) -> dict[str, Any]:
        """Sinh thử thách (nonce_s + timestamp) gửi về Client."""
        # TODO: Sinh nonce bằng `generate_nonce(self.config.nonce_bytes)` và gắn `time.time()`.
        raise NotImplementedError("TODO (Hoai): Cài đặt issue_challenge() cho Server V3.")

    def authenticate_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Xác thực phản hồi của Client, kiểm tra timestamp, replay cache và `hmac.compare_digest`.

        # TODO:
        # 1. Kiểm tra đủ các trường (`user_id`, `nonce`, `timestamp`, `mac`) không rỗng.
        # 2. Kiểm tra `self.is_timestamp_valid(payload["timestamp"])`; nếu quá hạn -> từ chối.
        # 3. Kiểm tra `self.replay_cache.check_and_record(payload["nonce"])`; nếu lặp -> từ chối (REPLAY).
        # 4. Tính MAC kỳ vọng bằng `compute_challenge_mac` và so sánh bằng `hmac.compare_digest`.
        # 5. Nếu `mutual_auth=True`, tính thêm MAC chiều `S->C` trả về cho Client.
        """
        raise NotImplementedError("TODO (Hoai): Cài đặt authenticate_payload() cho V3.")

    def start(self) -> int:
        """Khởi động TCP Server V3."""
        # TODO: Bind socket, listen và chạy luồng phục vụ kết nối (khớp chuẩn V1).
        raise NotImplementedError("TODO (Hoai): Cài đặt start() cho V3ChallengeAuthServer.")

    def stop(self) -> None:
        """Dừng TCP Server V3 an toàn."""
        pass

    def __enter__(self) -> V3ChallengeAuthServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class V3ChallengeAuthClient:
    """Máy khách xác thực V3 (nhận challenge, gắn timestamp + nonce và tính HMAC)."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5000, timeout: float = 5.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def authenticate(self, user_id: str, shared_key: bytes) -> V3AuthResult:
        """Thực hiện bắt tay Challenge-Response V3 với Server.

        # TODO:
        # 1. Gửi yêu cầu lấy challenge (hoặc sinh nonce_c nếu 1-round), nhận `nonce_s`.
        # 2. Gắn `timestamp = time.time()` và tính `mac` bằng `compute_challenge_mac`.
        # 3. Gửi gói tin phản hồi và xác minh MAC chiều `S->C` từ Server nếu có.
        # 4. Bọc `try/except` xử lý lỗi mạng/timeout/JSON an toàn.
        """
        raise NotImplementedError("TODO (Hoai): Cài đặt authenticate() cho V3ChallengeAuthClient.")

    def send_raw_packet(self, packet: dict[str, Any]) -> dict[str, Any]:
        """Gửi trực tiếp một gói tin thô qua TCP (phục vụ mô phỏng Replay Attack)."""
        # TODO: Kết nối TCP, gửi JSON + `\\n`, đọc và trả về dict phản hồi.
        raise NotImplementedError("TODO (Hoai): Cài đặt send_raw_packet() cho V3ChallengeAuthClient.")
