"""Giao thức xác thực V2 (Băm mật khẩu với Salt / PBKDF2-HMAC-SHA256) — Nhóm 01 ĐT19.

Module cài đặt hoàn chỉnh phiên bản giao thức V2 cho đồ án ĐT19:
- W1-04: Thiết kế gói tin và hàm băm mật khẩu (PBKDF2-HMAC-SHA256 kèm salt từ
  `data/demo_keys/demo_accounts.json`) để không lưu và không truyền mật khẩu rõ.
- W2-02: Hoàn thiện cài đặt Server/Client qua TCP socket, xác minh phía Server bằng
  so sánh hằng thời gian (`hmac.compare_digest`), xử lý ngoại lệ an toàn (`try/except`)
  và ghi nhận nhật ký phiên đăng nhập ra `evidence/logs/proto_v2_hash.log`.
- W3-03: Chuẩn hóa docstring và chú thích giải thích cơ chế bảo vệ mật khẩu rõ của V2
  cũng như giới hạn còn lại (nếu không có nonce/timestamp/replay cache thì vẫn có nguy cơ
  phát lại bản băm tĩnh — lý do cần nâng cấp lên V3).

Lưu ý học thuật:
    Tất cả khóa và tài khoản nạp từ `data/demo_keys/` CHỈ DÙNG ĐỂ DEMO trong môi trường lab.

Author: Dat (Nhóm 01 - ĐT19)
Tasks: W1-04, W2-02, W3-03
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import socket
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_settings, resolve_project_path
from src.key_generator import derive_password_hash, generate_all_demo_keys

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


def _utc_now_iso() -> str:
    """Trả về dấu thời gian UTC chuẩn ISO-8601 phục vụ ghi log."""
    return datetime.now(timezone.utc).isoformat()


def _create_v2_logger(log_file: Path) -> logging.Logger:
    """Tạo logger ghi sự kiện xác thực V2 ra tệp (không ghi mật khẩu/hash thô)."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"proto_v2_hash.{log_file}")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.FileHandler(log_file, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def load_v2_config(config_path: Path | str | None = None) -> V2ProtocolConfig:
    """Đọc cấu hình V2 từ `config/settings.json`."""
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


def load_demo_accounts(
    accounts_file: Path | str | None = None,
    config_path: Path | str | None = None,
) -> dict[str, dict[str, Any]]:
    """Đọc danh sách tài khoản và salt/hash demo từ `data/demo_keys/demo_accounts.json`.

    Ghi chú: Dữ liệu nạp từ tệp này CHỈ DÙNG ĐỂ DEMO cục bộ, không hard-code khóa.
    Nếu tệp chưa tồn tại, tự động gọi `generate_all_demo_keys()` để sinh bằng CSPRNG.
    """
    cfg = load_v2_config(config_path)
    target = Path(accounts_file) if accounts_file is not None else cfg.demo_accounts_file
    if not target.is_file():
        generated = generate_all_demo_keys(config_path=config_path, output_dir=target.parent)
        target = generated["demo_accounts"]

    try:
        with target.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        accounts = payload.get("accounts", {})
        if not isinstance(accounts, dict):
            raise ValueError("Trường 'accounts' trong tệp tài khoản demo không hợp lệ.")
        return accounts
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Không thể nạp tài khoản demo V2 từ {target}: {exc}") from exc


def hash_password_with_salt(
    password: str,
    salt_hex: str,
    iterations: int = 200_000,
) -> str:
    """Băm mật khẩu với salt bằng PBKDF2-HMAC-SHA256.

    Giải thích bảo mật:
        - `salt` ngăn chặn tấn công tra bảng cầu vồng (Rainbow Table).
        - `iterations` cao làm chậm tấn công vét cạn (brute-force) ngoại tuyến.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("Mật khẩu đầu vào không được rỗng.")
    if not isinstance(salt_hex, str) or not salt_hex:
        raise ValueError("Salt hex không được rỗng.")
    salt_bytes = bytes.fromhex(salt_hex)
    return derive_password_hash(password=password, salt=salt_bytes, iterations=iterations)


def build_login_packet(user_id: str, credential_digest: str) -> dict[str, Any]:
    """Đóng gói thông điệp đăng nhập V2 (chỉ mang giá trị băm, không mang mật khẩu rõ)."""
    return {
        "protocol": PROTOCOL_VERSION,
        "action": "LOGIN_HASH",
        "user_id": user_id,
        "digest": credential_digest,
        "sent_at_utc": _utc_now_iso(),
    }


def serialize_packet(packet: dict[str, Any]) -> bytes:
    """Tuần tự hóa gói tin JSON thành bytes kết thúc bằng `\\n` (khớp chuẩn V1)."""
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


class V2HashAuthServer:
    """Máy chủ xác thực V2 (xác minh bản băm mật khẩu bằng `hmac.compare_digest`)."""

    def __init__(
        self,
        config: V2ProtocolConfig | None = None,
        accounts: dict[str, dict[str, Any]] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config or load_v2_config()
        self.accounts = accounts if accounts is not None else load_demo_accounts(self.config.demo_accounts_file)
        self.logger = logger or _create_v2_logger(self.config.log_file)
        self._server_socket: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    @property
    def bound_port(self) -> int:
        """Trả về cổng TCP thực tế mà Server đang lắng nghe."""
        if self._server_socket is None:
            return self.config.port
        return int(self._server_socket.getsockname()[1])

    def _verify_credential(self, account: dict[str, Any], candidate_digest: str) -> bool:
        """Xác minh digest phía Server bằng so sánh hằng thời gian `hmac.compare_digest`.

        So sánh hằng thời gian giúp chống tấn công kênh kề thời gian (timing side-channel).
        """
        try:
            expected_digest = str(account.get("password_hash_pbkdf2_hex", ""))
            if not expected_digest or not isinstance(candidate_digest, str) or not candidate_digest:
                return False
            return hmac.compare_digest(expected_digest.lower(), candidate_digest.strip().lower())
        except (TypeError, ValueError):
            return False

    def authenticate_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Xử lý xác thực một gói tin dict từ Client (hỗ trợ cả socket và gọi trực tiếp)."""
        try:
            if not isinstance(payload, dict):
                return V2AuthResult(False, "", "Gói tin không đúng định dạng.", timestamp_utc=_utc_now_iso()).to_dict()

            user_id = str(payload.get("user_id", "")).strip()
            candidate_digest = str(payload.get("digest", "")).strip()
            if not user_id or not candidate_digest:
                self.logger.warning("V2_AUTH_FAIL | user_id=%r | reason=empty_input", user_id)
                return V2AuthResult(
                    False,
                    user_id,
                    "Thiếu user_id hoặc digest xác thực.",
                    timestamp_utc=_utc_now_iso(),
                ).to_dict()

            account = self.accounts.get(user_id)
            if account is None:
                self.logger.warning("V2_AUTH_FAIL | user_id=%s | reason=unknown_user", user_id)
                return V2AuthResult(
                    False,
                    user_id,
                    "Xác thực thất bại: tài khoản hoặc thông tin đăng nhập không hợp lệ.",
                    timestamp_utc=_utc_now_iso(),
                ).to_dict()

            if self._verify_credential(account, candidate_digest):
                self.logger.info("V2_AUTH_OK | user_id=%s | method=pbkdf2_hmac_compare_digest", user_id)
                return V2AuthResult(
                    True,
                    user_id,
                    "Xác thực V2 (PBKDF2-HMAC-SHA256) thành công.",
                    timestamp_utc=_utc_now_iso(),
                ).to_dict()

            self.logger.warning("V2_AUTH_FAIL | user_id=%s | reason=digest_mismatch", user_id)
            return V2AuthResult(
                False,
                user_id,
                "Xác thực thất bại: tài khoản hoặc thông tin đăng nhập không hợp lệ.",
                timestamp_utc=_utc_now_iso(),
            ).to_dict()
        except Exception as exc:  # Bọc an toàn tuyệt đối để không làm sập tiến trình Server
            self.logger.error("V2_AUTH_ERROR | error=%s", type(exc).__name__)
            return V2AuthResult(
                False,
                "",
                "Lỗi nội bộ khi xử lý yêu cầu xác thực V2.",
                timestamp_utc=_utc_now_iso(),
            ).to_dict()

    def _handle_client_connection(self, conn: socket.socket) -> None:
        """Xử lý từng kết nối TCP Client với timeout và bắt ngoại lệ an toàn."""
        try:
            conn.settimeout(self.config.socket_timeout_seconds)
            raw = _recv_line(conn, self.config.max_message_bytes)
            payload = parse_packet(raw)
            response = self.authenticate_payload(payload)
        except (OSError, ValueError) as exc:
            self.logger.warning("V2_CONN_ERROR | detail=%s", exc)
            response = V2AuthResult(
                False,
                "",
                "Dữ liệu hoặc kết nối không hợp lệ.",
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
        """Vòng lặp lắng nghe kết nối đến cho đến khi `stop()` được gọi."""
        while not self._stop_event.is_set() and self._server_socket is not None:
            try:
                conn, _ = self._server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle_client_connection(conn)

    def start(self) -> int:
        """Khởi động TCP Server ở chế độ lắng nghe và trả về cổng thực tế."""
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
        """Dừng Server và đóng socket an toàn."""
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

    def __enter__(self) -> V2HashAuthServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class V2HashAuthClient:
    """Máy khách xác thực V2 (băm mật khẩu kèm salt trước khi truyền qua mạng)."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5000,
        timeout: float = 5.0,
        max_message_bytes: int = 8192,
        iterations: int = 200_000,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.max_message_bytes = max_message_bytes
        self.iterations = iterations

    def authenticate(self, user_id: str, password: str, salt_hex: str) -> V2AuthResult:
        """Thực hiện đăng nhập V2 qua TCP socket (không gửi mật khẩu rõ)."""
        try:
            if not user_id or not password or not salt_hex:
                return V2AuthResult(False, user_id, "Đầu vào đăng nhập V2 không được để trống.")
            digest = hash_password_with_salt(password=password, salt_hex=salt_hex, iterations=self.iterations)
            packet = build_login_packet(user_id=user_id, credential_digest=digest)
            resp = self.send_raw_packet(packet)
            return V2AuthResult(
                success=bool(resp.get("success", False)),
                user_id=str(resp.get("user_id", user_id)),
                message=str(resp.get("message", "")),
                protocol=str(resp.get("protocol", PROTOCOL_VERSION)),
                timestamp_utc=str(resp.get("timestamp_utc", "")),
                details=resp.get("details"),
            )
        except (OSError, ValueError) as exc:
            return V2AuthResult(False, user_id, f"Lỗi khi xác thực V2: {exc}")

    def send_raw_packet(self, packet: dict[str, Any]) -> dict[str, Any]:
        """Gửi trực tiếp một gói tin dict thô qua TCP (phục vụ kiểm thử và mô phỏng replay)."""
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as conn:
            conn.settimeout(self.timeout)
            conn.sendall(serialize_packet(packet))
            raw = _recv_line(conn, self.max_message_bytes)
            return parse_packet(raw)
