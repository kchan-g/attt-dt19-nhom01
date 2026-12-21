"""Khung mô phỏng giao thức Kerberos đơn giản hóa (AS, TGS, Service Server).

Module khung (skeleton) cho tác vụ W1-06 & W2-04:
- Mô phỏng 3 thành phần: `AuthenticationServer` (AS), `TicketGrantingServer` (TGS),
  và `ServiceServer` (APP_SERVER_01).
- Định nghĩa cấu trúc vé `TGT` (Ticket-Granting Ticket) và `ServiceTicket`.
- Minh họa luồng cấp phát vé, kiểm tra khóa phiên và từ chối vé hết hạn.

Author: Nhuan (Nhóm 01 - ĐT19)
Tasks: W1-06, W2-04, W3-05
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_settings, resolve_project_path

__author__ = "Nhuan"

PROTOCOL_VERSION = "KERBEROS-V5-SIM"


@dataclass(frozen=True)
class KerberosConfig:
    """Cấu hình Kerberos nạp từ `config/settings.json`."""

    realm: str
    as_id: str
    tgs_id: str
    app_server_id: str
    tgt_lifetime_seconds: int
    service_ticket_lifetime_seconds: int
    max_clock_skew_seconds: int
    require_mutual_ap_rep: bool
    kerberos_keys_file: Path
    log_file: Path


@dataclass
class TGT:
    """Ticket-Granting Ticket do AS cấp và mã hóa/bảo vệ bằng khóa bí mật của TGS."""

    client_id: str
    tgs_id: str
    realm: str
    session_key_c_tgs_hex: str
    issued_at: float
    lifetime_seconds: int
    signature_hex: str = ""

    def is_expired(self, now: float | None = None) -> bool:
        """Kiểm tra vé TGT đã hết hạn hay chưa."""
        # TODO: So sánh `(now or time.time()) > self.issued_at + self.lifetime_seconds`.
        raise NotImplementedError("TODO (Nhuan): Cài đặt kiểm tra hết hạn cho TGT.")

    def to_dict(self) -> dict[str, Any]:
        """Chuyển TGT sang dictionary."""
        return asdict(self)


@dataclass
class ServiceTicket:
    """Service Ticket do TGS cấp cho Client để truy cập `ServiceServer`."""

    client_id: str
    service_id: str
    realm: str
    session_key_c_v_hex: str
    issued_at: float
    lifetime_seconds: int
    signature_hex: str = ""

    def is_expired(self, now: float | None = None) -> bool:
        """Kiểm tra Service Ticket đã hết hạn hay chưa."""
        # TODO: So sánh `(now or time.time()) > self.issued_at + self.lifetime_seconds`.
        raise NotImplementedError("TODO (Nhuan): Cài đặt kiểm tra hết hạn cho ServiceTicket.")

    def to_dict(self) -> dict[str, Any]:
        """Chuyển ServiceTicket sang dictionary."""
        return asdict(self)


def load_kerberos_config(config_path: Path | str | None = None) -> KerberosConfig:
    """Đọc cấu hình Kerberos từ `config/settings.json`."""
    settings = load_settings(config_path)
    paths = settings["paths"]
    krb = settings["protocols"]["kerberos"]
    return KerberosConfig(
        realm=str(krb["realm"]),
        as_id=str(krb["as_id"]),
        tgs_id=str(krb["tgs_id"]),
        app_server_id=str(krb["app_server_id"]),
        tgt_lifetime_seconds=int(krb["tgt_lifetime_seconds"]),
        service_ticket_lifetime_seconds=int(krb["service_ticket_lifetime_seconds"]),
        max_clock_skew_seconds=int(krb["max_clock_skew_seconds"]),
        require_mutual_ap_rep=bool(krb["require_mutual_ap_rep"]),
        kerberos_keys_file=resolve_project_path(paths["kerberos_keys_file"], PROJECT_ROOT),
        log_file=resolve_project_path(paths["logs_dir"], PROJECT_ROOT) / "kerberos_sim.log",
    )


def _sign_ticket_payload(secret_key: bytes, payload: dict[str, Any]) -> str:
    """Tạo chữ ký HMAC-SHA256 bảo vệ tính toàn vẹn của vé TGT/ServiceTicket.

    # TODO:
    # 1. Tuần tự hóa `payload` (loại bỏ `signature_hex`) bằng `json.dumps(..., sort_keys=True)`.
    # 2. Trả về `hmac.new(secret_key, raw, hashlib.sha256).hexdigest()`.
    """
    raise NotImplementedError("TODO (Nhuan): Cài đặt hàm ký vé bằng HMAC-SHA256.")


class AuthenticationServer:
    """Thành phần AS (Authentication Server): Xác thực Client và cấp phát TGT."""

    def __init__(
        self,
        config: KerberosConfig | None = None,
        client_keys: dict[str, bytes] | None = None,
        tgs_secret_key: bytes | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config or load_kerberos_config()
        self.client_keys = client_keys or {}
        self.tgs_secret_key = tgs_secret_key or secrets.token_bytes(32)
        self.logger = logger or logging.getLogger("kerberos_as")

    def process_as_req(self, client_id: str, tgs_id: str) -> dict[str, Any]:
        """Xử lý yêu cầu AS_REQ và cấp TGT + khóa phiên `K_{c,tgs}`.

        # TODO:
        # 1. Kiểm tra `client_id` có trong `self.client_keys` và `tgs_id == self.config.tgs_id`.
        # 2. Sinh khóa phiên `K_{c,tgs}` bằng `secrets.token_bytes(32).hex()`.
        # 3. Tạo đối tượng `TGT`, ký bằng `self.tgs_secret_key` (`_sign_ticket_payload`).
        # 4. Tạo gói trả về AS_REP (gồm `tgt` và `session_key_c_tgs` bảo vệ bằng khóa dài hạn của Client).
        """
        raise NotImplementedError("TODO (Nhuan): Cài đặt process_as_req() cho AS.")


class TicketGrantingServer:
    """Thành phần TGS (Ticket-Granting Server): Kiểm tra TGT và cấp Service Ticket."""

    def __init__(
        self,
        config: KerberosConfig | None = None,
        tgs_secret_key: bytes | None = None,
        service_keys: dict[str, bytes] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config or load_kerberos_config()
        self.tgs_secret_key = tgs_secret_key or secrets.token_bytes(32)
        self.service_keys = service_keys or {}
        self.logger = logger or logging.getLogger("kerberos_tgs")

    def process_tgs_req(
        self,
        tgt: TGT,
        authenticator: dict[str, Any],
        target_service_id: str,
    ) -> dict[str, Any]:
        """Xử lý TGS_REQ: xác thực TGT, kiểm tra hết hạn/khóa phiên và cấp ServiceTicket.

        # TODO:
        # 1. Kiểm tra chữ ký `tgt.signature_hex` bằng `hmac.compare_digest` với `self.tgs_secret_key`.
        # 2. Kiểm tra `tgt.is_expired()` -> nếu hết hạn thì từ chối rõ ràng.
        # 3. Xác thực `authenticator` (MAC/timestamp) bằng `tgt.session_key_c_tgs_hex`.
        # 4. Kiểm tra `target_service_id` có trong `self.service_keys`.
        # 5. Sinh khóa phiên dịch vụ `K_{c,v}` (`secrets.token_bytes(32).hex()`), tạo và ký `ServiceTicket`.
        """
        raise NotImplementedError("TODO (Nhuan): Cài đặt process_tgs_req() cho TGS.")


class ServiceServer:
    """Thành phần Service Server (APP_SERVER_01): Xác minh ServiceTicket và phục vụ Client."""

    def __init__(
        self,
        service_id: str = "APP_SERVER_01",
        service_secret_key: bytes | None = None,
        config: KerberosConfig | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config or load_kerberos_config()
        self.service_id = service_id
        self.service_secret_key = service_secret_key or secrets.token_bytes(32)
        self.logger = logger or logging.getLogger("kerberos_service")

    def process_ap_req(
        self,
        ticket: ServiceTicket,
        authenticator: dict[str, Any],
    ) -> dict[str, Any]:
        """Xử lý AP_REQ: kiểm tra ServiceTicket, hạn dùng, khóa phiên và trả về AP_REP.

        # TODO:
        # 1. Kiểm tra `ticket.service_id == self.service_id` và chữ ký `ticket.signature_hex`
        #    bằng `hmac.compare_digest` với `self.service_secret_key`.
        # 2. Kiểm tra `ticket.is_expired()` -> nếu vé hết hạn thì từ chối truy cập.
        # 3. Kiểm tra `authenticator` (client_id, timestamp, MAC) bằng `ticket.session_key_c_v_hex`.
        # 4. Nếu `self.config.require_mutual_ap_rep` bật, tạo phản hồi xác thực lẫn nhau AP_REP.
        """
        raise NotImplementedError("TODO (Nhuan): Cài đặt process_ap_req() cho ServiceServer.")
