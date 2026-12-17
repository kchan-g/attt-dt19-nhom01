"""Khung giao thức xác thực V1 dạng Plaintext (Client/Server) — Task W1-03.

Module định nghĩa giao diện chuẩn Client/Server, định dạng gói tin gửi mật khẩu
dạng plaintext cho phiên bản V1 (mốc cơ sở dễ bị tấn công phát lại) và tích hợp
đọc tham số cấu hình từ `config/settings.json`.

Ghi chú phạm vi Tuần 1 (W1-03):
    - Đã hoàn thiện khung cấu hình (`V1ProtocolConfig`), cấu trúc gói tin `LOGIN`,
      và giao diện chuẩn `V1PlainAuthServer` / `V1PlainAuthClient`.
    - Phần ghi log phiên đăng nhập chi tiết và xử lý ngoại lệ an toàn đầy đủ sẽ
      được bổ sung ở Tuần 2 (Task W2-01).

Author: Bao (Nhóm 01 - ĐT19)
Task: W1-03 - Thiết kế khung giao thức V1
"""

from __future__ import annotations

import hmac
import json
import secrets
import socket
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_settings, resolve_project_path
from src.key_generator import derive_password_hash, generate_all_demo_keys

__author__ = "Bao"

PROTOCOL_VERSION = "V1-PLAIN"
MSG_TYPE_LOGIN = "LOGIN"


@dataclass(frozen=True)
class V1ProtocolConfig:
    """Tham số cấu hình của giao thức V1 nạp từ `config/settings.json`."""

    host: str
    port: int
    socket_timeout: float
    max_message_bytes: int
    demo_accounts_path: Path
    pbkdf2_iterations: int
    use_constant_time_compare: bool
    protocol_name: str
    use_nonce: bool = False
    use_timestamp: bool = False
    mutual_auth: bool = False
    replay_cache_enabled: bool = False


@dataclass
class V1AuthResult:
    """Cấu trúc kết quả trả về chuẩn cho một phiên xác thực V1."""

    success: bool
    status: str
    reason: str
    user_id: str
    session_id: str | None = None
    protocol_version: str = PROTOCOL_VERSION
    timestamp_utc: str = ""
    wire_request: str = ""
    wire_response: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Chuyển đổi kết quả sang từ điển JSON."""
        return asdict(self)


def load_v1_config(config_path: Path | str | None = None) -> V1ProtocolConfig:
    """Đọc cấu hình giao thức V1 từ tệp `config/settings.json`."""
    settings = load_settings(config_path)
    net_cfg = settings["network"]
    paths_cfg = settings["paths"]
    crypto_cfg = settings["crypto"]
    v1_cfg = settings["protocols"].get("v1", {})

    return V1ProtocolConfig(
        host=str(net_cfg["host"]),
        port=int(net_cfg["server_port"]),
        socket_timeout=float(net_cfg.get("socket_timeout_seconds", 5.0)),
        max_message_bytes=int(net_cfg.get("max_message_bytes", 8192)),
        demo_accounts_path=resolve_project_path(paths_cfg["demo_accounts_file"], PROJECT_ROOT),
        pbkdf2_iterations=int(crypto_cfg.get("pbkdf2_iterations", 200000)),
        use_constant_time_compare=bool(crypto_cfg.get("constant_time_compare", True)),
        protocol_name=str(v1_cfg.get("name", "V1 - Static Authentication (Vulnerable Baseline)")),
        use_nonce=bool(v1_cfg.get("use_nonce", False)),
        use_timestamp=bool(v1_cfg.get("use_timestamp", False)),
        mutual_auth=bool(v1_cfg.get("mutual_auth", False)),
        replay_cache_enabled=bool(v1_cfg.get("replay_cache_enabled", False)),
    )


def load_demo_accounts(
    accounts_path: Path,
    auto_generate: bool = True,
    config_path: Path | str | None = None,
) -> dict[str, dict[str, Any]]:
    """Nạp danh sách tài khoản demo từ tệp JSON do `src/key_generator.py` sinh động."""
    if not accounts_path.is_file():
        if not auto_generate:
            raise FileNotFoundError(f"Không tìm thấy tệp tài khoản demo tại: {accounts_path}")
        generate_all_demo_keys(config_path=config_path, output_dir=accounts_path.parent, overwrite=False)

    raw_data = json.loads(accounts_path.read_text(encoding="utf-8"))
    accounts = raw_data.get("accounts")
    if not isinstance(accounts, dict):
        raise ValueError("Tệp tài khoản demo thiếu mục 'accounts'.")
    return accounts


def build_login_packet(user_id: str, credential: str) -> dict[str, Any]:
    """Tạo gói tin yêu cầu đăng nhập V1 với mật khẩu dạng plaintext (không Nonce/Timestamp)."""
    return {
        "protocol": PROTOCOL_VERSION,
        "type": MSG_TYPE_LOGIN,
        "user_id": user_id,
        "password": credential,
    }


def serialize_packet(packet: dict[str, Any]) -> bytes:
    """Đóng gói từ điển JSON thành khung byte kết thúc bằng ký tự xuống dòng."""
    return (json.dumps(packet, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def parse_packet(raw_bytes: bytes) -> dict[str, Any]:
    """Giải mã khung byte JSON nhận từ đường truyền."""
    return json.loads(raw_bytes.decode("utf-8").strip())


def _recv_line(conn: socket.socket, max_bytes: int) -> bytes:
    """Đọc một dòng gói tin kết thúc bằng `\\n` từ socket TCP."""
    buffer = bytearray()
    while len(buffer) < max_bytes:
        chunk = conn.recv(min(1024, max_bytes - len(buffer)))
        if not chunk:
            break
        buffer.extend(chunk)
        if b"\n" in chunk:
            break
    return bytes(buffer)


def _utc_now_iso() -> str:
    """Trả về thời điểm hiện tại theo chuẩn ISO-8601 UTC."""
    return datetime.now(timezone.utc).isoformat()


class V1PlainAuthServer:
    """Khung máy chủ xác thực V1 (nhận mật khẩu plaintext, không chống phát lại)."""

    def __init__(
        self,
        config: V1ProtocolConfig | None = None,
        config_path: Path | str | None = None,
        accounts: dict[str, dict[str, Any]] | None = None,
        host: str | None = None,
        port: int | None = None,
    ) -> None:
        self.config = config if config is not None else load_v1_config(config_path=config_path)
        self.host = host if host is not None else self.config.host
        self.port = port if port is not None else self.config.port
        self.accounts = (
            accounts
            if accounts is not None
            else load_demo_accounts(self.config.demo_accounts_path, auto_generate=True, config_path=config_path)
        )
        self._server_socket: socket.socket | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        """Trả về cổng TCP thực tế mà Server đang lắng nghe."""
        if self._server_socket is not None:
            return int(self._server_socket.getsockname()[1])
        return self.port

    def _verify_credential(self, account: dict[str, Any], candidate_credential: str) -> bool:
        """Đối chiếu mật khẩu plaintext nhận được với thông tin tài khoản lưu tại Server."""
        salt_hex = account.get("password_salt_hex")
        stored_hash = account.get("password_hash_pbkdf2_hex")
        if isinstance(salt_hex, str) and isinstance(stored_hash, str):
            computed = derive_password_hash(
                candidate_credential,
                bytes.fromhex(salt_hex),
                self.config.pbkdf2_iterations,
            )
            if self.config.use_constant_time_compare:
                return hmac.compare_digest(computed, stored_hash)
            return computed == stored_hash

        stored_plain = account.get("demo_password_runtime")
        if isinstance(stored_plain, str):
            return hmac.compare_digest(candidate_credential, stored_plain)
        return False

    def authenticate_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Xác thực gói tin `LOGIN` V1 dạng plaintext (không kiểm tra Nonce/Replay Cache)."""
        now_iso = _utc_now_iso()
        user_id = str(payload.get("user_id", "")).strip()
        candidate = str(payload.get("password", ""))

        if payload.get("type") != MSG_TYPE_LOGIN:
            return {
                "protocol": PROTOCOL_VERSION,
                "status": "AUTH_FAIL",
                "reason": "UNSUPPORTED_MESSAGE_TYPE",
                "user_id": user_id,
                "session_id": None,
                "timestamp_utc": now_iso,
            }

        account = self.accounts.get(user_id)
        if account is None:
            return {
                "protocol": PROTOCOL_VERSION,
                "status": "AUTH_FAIL",
                "reason": "UNKNOWN_USER",
                "user_id": user_id,
                "session_id": None,
                "timestamp_utc": now_iso,
            }

        if not self._verify_credential(account, candidate):
            return {
                "protocol": PROTOCOL_VERSION,
                "status": "AUTH_FAIL",
                "reason": "INVALID_PASSWORD",
                "user_id": user_id,
                "session_id": None,
                "timestamp_utc": now_iso,
            }

        # TODO (W2-01): Ghi log phiên đăng nhập thành công/thất bại ra evidence/logs/
        return {
            "protocol": PROTOCOL_VERSION,
            "status": "AUTH_OK",
            "reason": "AUTHENTICATED_PLAINTEXT",
            "user_id": user_id,
            "session_id": f"v1-{secrets.token_hex(8)}",
            "timestamp_utc": now_iso,
        }

    def _handle_client_connection(self, conn: socket.socket) -> None:
        """Nhận một gói tin `LOGIN` từ kết nối TCP và trả về phản hồi JSON."""
        try:
            conn.settimeout(self.config.socket_timeout)
            raw_request = _recv_line(conn, max_bytes=self.config.max_message_bytes)
            payload = parse_packet(raw_request)
            response = self.authenticate_payload(payload)
            conn.sendall(serialize_packet(response))
        finally:
            conn.close()

    def start(self) -> int:
        """Khởi động máy chủ TCP V1 trên luồng nền."""
        if self._server_socket is not None:
            return self.bound_port

        self._stop_event.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(16)
        sock.settimeout(0.3)
        self._server_socket = sock

        self._thread = threading.Thread(target=self._accept_loop, name="V1PlainAuthServer", daemon=True)
        self._thread.start()
        return self.bound_port

    def _accept_loop(self) -> None:
        """Vòng lặp chấp nhận kết nối TCP mới từ Client."""
        while not self._stop_event.is_set() and self._server_socket is not None:
            try:
                conn, _addr = self._server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client_connection, args=(conn,), daemon=True).start()

    def stop(self) -> None:
        """Dừng máy chủ TCP và đóng socket."""
        self._stop_event.set()
        if self._server_socket is not None:
            self._server_socket.close()
            self._server_socket = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def __enter__(self) -> V1PlainAuthServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


class V1PlainAuthClient:
    """Khung ứng dụng khách (Client) gửi thông điệp đăng nhập plaintext V1."""

    def __init__(
        self,
        config: V1ProtocolConfig | None = None,
        config_path: Path | str | None = None,
        host: str | None = None,
        port: int | None = None,
    ) -> None:
        self.config = config if config is not None else load_v1_config(config_path=config_path)
        self.host = host if host is not None else self.config.host
        self.port = port if port is not None else self.config.port

    def authenticate(
        self,
        user_id: str,
        credential: str,
        host: str | None = None,
        port: int | None = None,
    ) -> V1AuthResult:
        """Gửi gói tin `LOGIN(user_id, password)` dạng plaintext tới Server V1."""
        packet = build_login_packet(user_id, credential)
        raw_request = serialize_packet(packet)
        return self.send_raw_packet(raw_request, user_id=user_id, host=host, port=port)

    def send_raw_packet(
        self,
        raw_packet: bytes,
        user_id: str = "",
        host: str | None = None,
        port: int | None = None,
    ) -> V1AuthResult:
        """Gửi trực tiếp khung byte gói tin tới Server V1 và đọc kết quả phản hồi."""
        target_host = host if host is not None else self.host
        target_port = port if port is not None else self.port

        # TODO (W2-01): Bổ sung xử lý ngoại lệ mạng an toàn (try/except) và ghi log phiên
        with socket.create_connection((target_host, target_port), timeout=self.config.socket_timeout) as sock:
            sock.settimeout(self.config.socket_timeout)
            sock.sendall(raw_packet)
            raw_response = _recv_line(sock, max_bytes=self.config.max_message_bytes)

        response_payload = parse_packet(raw_response)
        status = str(response_payload.get("status", "AUTH_FAIL"))
        return V1AuthResult(
            success=(status == "AUTH_OK"),
            status=status,
            reason=str(response_payload.get("reason", "")),
            user_id=str(response_payload.get("user_id", user_id)),
            session_id=response_payload.get("session_id"),
            protocol_version=str(response_payload.get("protocol", PROTOCOL_VERSION)),
            timestamp_utc=str(response_payload.get("timestamp_utc", _utc_now_iso())),
            wire_request=raw_packet.decode("utf-8", errors="replace").strip(),
            wire_response=raw_response.decode("utf-8", errors="replace").strip(),
        )


def run_v1_client_login(
    user_id: str,
    credential: str,
    config_path: Path | str | None = None,
    host: str | None = None,
    port: int | None = None,
) -> V1AuthResult:
    """Hàm giao diện chuẩn mức module để Client đăng nhập theo giao thức V1."""
    client = V1PlainAuthClient(config_path=config_path, host=host, port=port)
    return client.authenticate(user_id=user_id, credential=credential)
