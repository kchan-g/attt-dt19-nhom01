"""Giao thức xác thực V3 (Thử thách–Phản hồi dùng Nonce + Timestamp + Replay Cache).

Module cài đặt hoàn chỉnh phiên bản giao thức V3 cho đồ án ĐT19:
- W1-05: Cơ chế thử thách–phản hồi (Challenge-Response) dùng nonce ngẫu nhiên
  (`secrets.token_bytes`), dấu thời gian (`timestamp`) và ràng buộc hướng truyền
  (`C->S`, `S->C`) để chống tấn công phát lại và phản chiếu (reflection).
- W2-03: Kiểm tra cửa sổ thời gian hợp lệ (`max_clock_skew_seconds`), duy trì bộ nhớ
  đệm nonce đã dùng (`ReplayCache`) để từ chối gói tin phát lại, xác minh bằng
  `hmac.compare_digest`, dẫn xuất khóa phiên và ghi log ra `evidence/logs/proto_v3_challenge.log`.
- W3-04: Chuẩn hóa docstring và chú thích giải thích chi tiết từng lớp phòng thủ của V3.

Lưu ý học thuật:
    Tất cả khóa chia sẻ nạp từ `data/demo_keys/` CHỈ DÙNG ĐỂ DEMO trong môi trường lab.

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
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_settings, resolve_project_path
from src.key_generator import generate_all_demo_keys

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
    timestamp_utc: str = ""
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Chuyển kết quả sang dictionary."""
        return asdict(self)


def _utc_now_iso() -> str:
    """Trả về dấu thời gian UTC chuẩn ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def _create_v3_logger(log_file: Path) -> logging.Logger:
    """Tạo logger ghi sự kiện xác thực và cảnh báo phát lại V3 ra tệp."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"proto_v3_challenge.{log_file}")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.FileHandler(log_file, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def load_v3_config(config_path: Path | str | None = None) -> V3ProtocolConfig:
    """Đọc cấu hình V3 (nonce, cửa sổ thời gian, replay cache TTL) từ `config/settings.json`."""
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


def load_demo_accounts(
    accounts_file: Path | str | None = None,
    config_path: Path | str | None = None,
) -> dict[str, dict[str, Any]]:
    """Đọc tài khoản và khóa chia sẻ `shared_key_hex` từ `data/demo_keys/demo_accounts.json`.

    Ghi chú: Dữ liệu nạp từ tệp này CHỈ DÙNG ĐỂ DEMO cục bộ, không hard-code khóa.
    """
    cfg = load_v3_config(config_path)
    target = Path(accounts_file) if accounts_file is not None else cfg.demo_accounts_file
    if not target.is_file():
        generated = generate_all_demo_keys(config_path=config_path, output_dir=target.parent)
        target = generated["demo_accounts"]

    try:
        with target.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        accounts = payload.get("accounts", {})
        if not isinstance(accounts, dict):
            raise ValueError("Trường 'accounts' không hợp lệ.")
        return accounts
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Không thể nạp tài khoản demo V3 từ {target}: {exc}") from exc


def generate_nonce(num_bytes: int = 16) -> str:
    """Sinh nonce ngẫu nhiên chuẩn mật mã học bằng `secrets.token_bytes` (>= 128-bit)."""
    if num_bytes < 16:
        raise ValueError("num_bytes cho nonce phải >= 16 bytes (128-bit).")
    return secrets.token_bytes(num_bytes).hex()


def compute_challenge_mac(
    shared_key: bytes,
    user_id: str,
    nonce_hex: str,
    timestamp: float,
    direction_tag: str = "C->S",
) -> str:
    """Tính HMAC-SHA256 ràng buộc `direction_tag`, `user_id`, `nonce_hex` và `timestamp`.

    Ghi chú bảo mật:
        - Ràng buộc `direction_tag` (`C->S` / `S->C`) chống tấn công phản chiếu (reflection).
        - Ràng buộc `timestamp` và `nonce_hex` đảm bảo tính tươi mới của thông điệp.
    """
    if not shared_key:
        raise ValueError("shared_key không được rỗng.")
    canonical = f"{direction_tag}|{user_id}|{nonce_hex}|{int(timestamp)}"
    return hmac.new(shared_key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def derive_session_key(shared_key: bytes, nonce_hex: str, user_id: str) -> str:
    """Dẫn xuất khóa phiên tạm thời từ `shared_key` và `nonce_hex` bằng HMAC-SHA256."""
    info = f"SESSION_KEY|{user_id}|{nonce_hex}".encode("utf-8")
    return hmac.new(shared_key, info, hashlib.sha256).hexdigest()


def serialize_packet(packet: dict[str, Any]) -> bytes:
    """Tuần tự hóa gói tin JSON thành bytes kết thúc bằng `\\n`."""
    return (json.dumps(packet, ensure_ascii=False) + "\n").encode("utf-8")


def parse_packet(raw_bytes: bytes) -> dict[str, Any]:
    """Giải mã bytes nhận từ socket thành gói tin dict."""
    try:
        text = raw_bytes.decode("utf-8").strip()
        if not text:
            raise ValueError("Gói tin rỗng.")
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("Gói tin phải là JSON object.")
        return data
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Gói tin JSON không hợp lệ: {exc}") from exc


def _recv_line(conn: socket.socket, max_bytes: int) -> bytes:
    """Đọc một dòng dữ liệu (kết thúc bằng `\\n`) giới hạn `max_bytes` từ socket."""
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        chunk = conn.recv(min(1024, max_bytes - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if b"\n" in chunk:
            break
    return b"".join(chunks)


class ReplayCache:
    """Bộ nhớ đệm an toàn luồng lưu các nonce đã dùng để phát hiện & chặn Replay Attack."""

    def __init__(self, ttl_seconds: int = 60) -> None:
        self.ttl_seconds = ttl_seconds
        self._seen_nonces: dict[str, float] = {}
        self._lock = threading.Lock()

    def purge_expired(self, now: float | None = None) -> int:
        """Dọn dẹp các nonce đã quá hạn `ttl_seconds` khỏi bộ nhớ đệm."""
        current = time.time() if now is None else float(now)
        with self._lock:
            expired = [n for n, seen_at in self._seen_nonces.items() if current - seen_at > self.ttl_seconds]
            for nonce_key in expired:
                del self._seen_nonces[nonce_key]
            return len(expired)

    def check_and_record(self, nonce_hex: str, now: float | None = None) -> bool:
        """Kiểm tra nonce đã tồn tại chưa; nếu chưa thì ghi nhận và trả về True.

        Trả về False nếu nonce đã từng được sử dụng trong cửa sổ TTL (phát hiện replay).
        """
        if not nonce_hex:
            return False
        current = time.time() if now is None else float(now)
        with self._lock:
            expired = [n for n, seen_at in self._seen_nonces.items() if current - seen_at > self.ttl_seconds]
            for nonce_key in expired:
                del self._seen_nonces[nonce_key]

            if nonce_hex in self._seen_nonces:
                return False
            self._seen_nonces[nonce_hex] = current
            return True


class V3ChallengeAuthServer:
    """Máy chủ xác thực V3 (Challenge-Response + Timestamp + Replay Cache)."""

    def __init__(
        self,
        config: V3ProtocolConfig | None = None,
        accounts: dict[str, dict[str, Any]] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config or load_v3_config()
        self.accounts = accounts if accounts is not None else load_demo_accounts(self.config.demo_accounts_file)
        self.logger = logger or _create_v3_logger(self.config.log_file)
        self.replay_cache = ReplayCache(ttl_seconds=self.config.replay_cache_ttl_seconds)
        self._server_socket: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    @property
    def bound_port(self) -> int:
        """Trả về cổng TCP thực tế mà Server đang lắng nghe."""
        if self._server_socket is None:
            return self.config.port
        return int(self._server_socket.getsockname()[1])

    def is_timestamp_valid(self, msg_timestamp: float, now: float | None = None) -> bool:
        """Kiểm tra dấu thời gian nằm trong cửa sổ `max_clock_skew_seconds` từ `config/settings.json`."""
        try:
            current = time.time() if now is None else float(now)
            ts = float(msg_timestamp)
            return abs(current - ts) <= self.config.max_clock_skew_seconds
        except (TypeError, ValueError):
            return False

    def issue_challenge(self, user_id: str) -> dict[str, Any]:
        """Sinh thử thách (`nonce_s` + `timestamp`) gửi về Client."""
        nonce_s = generate_nonce(self.config.nonce_bytes)
        ts = time.time()
        self.logger.info("V3_CHALLENGE_ISSUED | user_id=%s", user_id)
        return {
            "protocol": PROTOCOL_VERSION,
            "action": "CHALLENGE",
            "user_id": user_id,
            "nonce_s": nonce_s,
            "timestamp": ts,
        }

    def authenticate_payload(self, payload: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        """Xác thực phản hồi của Client: kiểm tra trường, timestamp, replay cache và MAC."""
        try:
            if not isinstance(payload, dict):
                return V3AuthResult(False, "", "Gói tin không đúng định dạng.", timestamp_utc=_utc_now_iso()).to_dict()

            user_id = str(payload.get("user_id", "")).strip()
            nonce_hex = str(payload.get("nonce", "")).strip()
            client_mac = str(payload.get("mac", "")).strip()
            raw_ts = payload.get("timestamp")

            if not user_id or not nonce_hex or not client_mac or raw_ts is None:
                self.logger.warning("V3_AUTH_FAIL | user_id=%r | reason=missing_fields", user_id)
                return V3AuthResult(
                    False,
                    user_id,
                    "Thiếu trường bắt buộc (user_id, nonce, timestamp hoặc mac).",
                    timestamp_utc=_utc_now_iso(),
                ).to_dict()

            # Bước 1: Kiểm tra cửa sổ thời gian hợp lệ (chống gói tin cũ quá hạn)
            if not self.is_timestamp_valid(float(raw_ts), now=now):
                self.logger.warning("V3_AUTH_REJECT | user_id=%s | reason=expired_timestamp", user_id)
                return V3AuthResult(
                    False,
                    user_id,
                    "Từ chối: dấu thời gian (timestamp) nằm ngoài cửa sổ hợp lệ.",
                    timestamp_utc=_utc_now_iso(),
                    details={"reason": "EXPIRED_TIMESTAMP"},
                ).to_dict()

            # Bước 2: Kiểm tra bộ nhớ đệm nonce đã dùng (chống Replay Attack)
            if not self.replay_cache.check_and_record(nonce_hex, now=now):
                self.logger.warning("V3_REPLAY_BLOCKED | user_id=%s | reason=duplicate_nonce", user_id)
                return V3AuthResult(
                    False,
                    user_id,
                    "Từ chối (REPLAY_DETECTED): nonce đã được sử dụng trước đó.",
                    timestamp_utc=_utc_now_iso(),
                    details={"reason": "REPLAY_DETECTED"},
                ).to_dict()

            # Bước 3: Tra cứu khóa chia sẻ của tài khoản và xác minh HMAC bằng compare_digest
            account = self.accounts.get(user_id)
            if account is None:
                self.logger.warning("V3_AUTH_FAIL | user_id=%s | reason=unknown_user", user_id)
                return V3AuthResult(
                    False,
                    user_id,
                    "Xác thực thất bại: thông tin xác thực không hợp lệ.",
                    timestamp_utc=_utc_now_iso(),
                ).to_dict()

            shared_key = bytes.fromhex(str(account["shared_key_hex"]))
            expected_mac = compute_challenge_mac(
                shared_key=shared_key,
                user_id=user_id,
                nonce_hex=nonce_hex,
                timestamp=float(raw_ts),
                direction_tag=self.config.direction_tag_c2s,
            )

            if not hmac.compare_digest(expected_mac.lower(), client_mac.lower()):
                self.logger.warning("V3_AUTH_FAIL | user_id=%s | reason=mac_mismatch", user_id)
                return V3AuthResult(
                    False,
                    user_id,
                    "Xác thực thất bại: mã xác thực HMAC không hợp lệ.",
                    timestamp_utc=_utc_now_iso(),
                    details={"reason": "INVALID_MAC"},
                ).to_dict()

            # Bước 4: Xác thực lẫn nhau (Server -> Client MAC) và dẫn xuất khóa phiên
            details: dict[str, Any] = {"direction_verified": self.config.direction_tag_c2s}
            if self.config.mutual_auth:
                server_ts = time.time() if now is None else float(now)
                server_mac = compute_challenge_mac(
                    shared_key=shared_key,
                    user_id=user_id,
                    nonce_hex=nonce_hex,
                    timestamp=server_ts,
                    direction_tag=self.config.direction_tag_s2c,
                )
                details["server_mac"] = server_mac
                details["server_timestamp"] = server_ts

            session_key_hex = derive_session_key(shared_key, nonce_hex, user_id)
            self.logger.info("V3_AUTH_OK | user_id=%s | mutual_auth=%s", user_id, self.config.mutual_auth)
            return V3AuthResult(
                True,
                user_id,
                "Xác thực lẫn nhau V3 (Challenge-Response + Timestamp + ReplayCache) thành công.",
                session_key_hex=session_key_hex,
                timestamp_utc=_utc_now_iso(),
                details=details,
            ).to_dict()
        except (TypeError, ValueError, KeyError) as exc:
            self.logger.warning("V3_AUTH_ERROR | detail=%s", type(exc).__name__)
            return V3AuthResult(
                False,
                "",
                "Dữ liệu xác thực V3 không hợp lệ.",
                timestamp_utc=_utc_now_iso(),
            ).to_dict()
        except Exception as exc:
            self.logger.error("V3_INTERNAL_ERROR | error=%s", type(exc).__name__)
            return V3AuthResult(
                False,
                "",
                "Lỗi nội bộ khi xử lý xác thực V3.",
                timestamp_utc=_utc_now_iso(),
            ).to_dict()

    def _handle_client_connection(self, conn: socket.socket) -> None:
        """Hỗ trợ cả phiên 2 bước (CHALLENGE_REQ -> AUTH_RESP) và gửi trực tiếp AUTH_RESP."""
        try:
            conn.settimeout(self.config.socket_timeout_seconds)
            first_raw = _recv_line(conn, self.config.max_message_bytes)
            first_pkt = parse_packet(first_raw)
            action = str(first_pkt.get("action", "")).upper()

            if action == "CHALLENGE_REQ":
                user_id = str(first_pkt.get("user_id", "")).strip()
                challenge = self.issue_challenge(user_id)
                conn.sendall(serialize_packet(challenge))

                second_raw = _recv_line(conn, self.config.max_message_bytes)
                second_pkt = parse_packet(second_raw)
                response = self.authenticate_payload(second_pkt)
            else:
                response = self.authenticate_payload(first_pkt)
        except (OSError, ValueError) as exc:
            self.logger.warning("V3_CONN_ERROR | detail=%s", exc)
            response = V3AuthResult(
                False,
                "",
                "Kết nối hoặc gói tin V3 không hợp lệ.",
                timestamp_utc=_utc_now_iso(),
            ).to_dict()

        try:
            conn.sendall(serialize_packet(response))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        """Vòng lặp chấp nhận kết nối TCP đến Server V3."""
        while not self._stop_event.is_set() and self._server_socket is not None:
            try:
                conn, _ = self._server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle_client_connection(conn)

    def start(self) -> int:
        """Khởi động TCP Server V3 và trả về cổng thực tế."""
        self._stop_event.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.config.host, self.config.port))
        sock.listen(16)
        sock.settimeout(0.2)
        self._server_socket = sock
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        return self.bound_port

    def stop(self) -> None:
        """Dừng TCP Server V3 an toàn."""
        self._stop_event.set()
        if self._server_socket is not None:
            try:
                self._server_socket.close()
            except OSError:
                pass
            self._server_socket = None
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=1.0)
            self._accept_thread = None

    def __enter__(self) -> V3ChallengeAuthServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class V3ChallengeAuthClient:
    """Máy khách xác thực V3 (nhận challenge, gắn timestamp + nonce và xác minh lẫn nhau)."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5000,
        timeout: float = 5.0,
        max_message_bytes: int = 8192,
        direction_tag_c2s: str = "C->S",
        direction_tag_s2c: str = "S->C",
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.max_message_bytes = max_message_bytes
        self.direction_tag_c2s = direction_tag_c2s
        self.direction_tag_s2c = direction_tag_s2c

    def authenticate(self, user_id: str, shared_key: bytes) -> V3AuthResult:
        """Thực hiện bắt tay Challenge-Response V3 qua TCP socket."""
        try:
            if not user_id or not shared_key:
                return V3AuthResult(False, user_id, "user_id hoặc shared_key không được rỗng.")

            with socket.create_connection((self.host, self.port), timeout=self.timeout) as conn:
                conn.settimeout(self.timeout)
                req_pkt = {
                    "protocol": PROTOCOL_VERSION,
                    "action": "CHALLENGE_REQ",
                    "user_id": user_id,
                }
                conn.sendall(serialize_packet(req_pkt))
                challenge = parse_packet(_recv_line(conn, self.max_message_bytes))
                nonce_s = str(challenge.get("nonce_s", "")).strip()
                if not nonce_s:
                    return V3AuthResult(False, user_id, "Server không trả về nonce thử thách hợp lệ.")

                ts = time.time()
                mac = compute_challenge_mac(
                    shared_key=shared_key,
                    user_id=user_id,
                    nonce_hex=nonce_s,
                    timestamp=ts,
                    direction_tag=self.direction_tag_c2s,
                )
                resp_pkt = {
                    "protocol": PROTOCOL_VERSION,
                    "action": "AUTH_RESP",
                    "user_id": user_id,
                    "nonce": nonce_s,
                    "timestamp": ts,
                    "mac": mac,
                }
                conn.sendall(serialize_packet(resp_pkt))
                result_pkt = parse_packet(_recv_line(conn, self.max_message_bytes))

            success = bool(result_pkt.get("success", False))
            details = result_pkt.get("details") or {}
            # Xác minh ngược Server MAC (xác thực lẫn nhau S->C)
            if success and "server_mac" in details and "server_timestamp" in details:
                expected_server_mac = compute_challenge_mac(
                    shared_key=shared_key,
                    user_id=user_id,
                    nonce_hex=nonce_s,
                    timestamp=float(details["server_timestamp"]),
                    direction_tag=self.direction_tag_s2c,
                )
                if not hmac.compare_digest(expected_server_mac.lower(), str(details["server_mac"]).lower()):
                    return V3AuthResult(False, user_id, "Cảnh báo: xác minh Server MAC (S->C) thất bại.")

            return V3AuthResult(
                success=success,
                user_id=str(result_pkt.get("user_id", user_id)),
                message=str(result_pkt.get("message", "")),
                protocol=str(result_pkt.get("protocol", PROTOCOL_VERSION)),
                session_key_hex=str(result_pkt.get("session_key_hex", "")),
                timestamp_utc=str(result_pkt.get("timestamp_utc", "")),
                details=details,
            )
        except (OSError, ValueError, TypeError) as exc:
            return V3AuthResult(False, user_id, f"Lỗi khi xác thực V3: {exc}")

    def send_raw_packet(self, packet: dict[str, Any]) -> dict[str, Any]:
        """Gửi trực tiếp một gói tin thô qua TCP (phục vụ mô phỏng Replay Attack)."""
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as conn:
            conn.settimeout(self.timeout)
            conn.sendall(serialize_packet(packet))
            return parse_packet(_recv_line(conn, self.max_message_bytes))
