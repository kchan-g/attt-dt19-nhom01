"""Mô phỏng giao thức Kerberos đơn giản hóa (AS, TGS, Service Server).

Module cài đặt hoàn chỉnh luồng xác thực dựa trên vé (Ticket-based Authentication) cho ĐT19:
- W1-06: Thiết kế 3 thành phần `AuthenticationServer` (AS), `TicketGrantingServer` (TGS),
  `ServiceServer` (APP_SERVER_01) và cấu trúc vé `TGT`, `ServiceTicket`.
- W2-04: Hoàn thiện luồng cấp phát TGT (`AS_REQ -> AS_REP`), Service Ticket (`TGS_REQ -> TGS_REP`),
  xác thực dịch vụ (`AP_REQ -> AP_REP`), kiểm tra khóa phiên (`K_{c,tgs}`, `K_{c,v}`) và
  minh họa từ chối vé hết hạn.
- W3-05: Chuẩn hóa docstring và chú thích phục vụ giải thích mã khi vấn đáp.

Lưu ý học thuật:
    Tất cả khóa KDC và khóa dài hạn nạp từ `data/demo_keys/` CHỈ DÙNG ĐỂ DEMO.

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
from src.key_generator import generate_all_demo_keys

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
    """Ticket-Granting Ticket do AS cấp và bảo vệ toàn vẹn bằng khóa bí mật của TGS."""

    client_id: str
    tgs_id: str
    realm: str
    session_key_c_tgs_hex: str
    issued_at: float
    lifetime_seconds: int
    signature_hex: str = ""

    def is_expired(self, now: float | None = None) -> bool:
        """Kiểm tra vé TGT đã hết hạn hay chưa."""
        current = time.time() if now is None else float(now)
        return current > (self.issued_at + self.lifetime_seconds)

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
        current = time.time() if now is None else float(now)
        return current > (self.issued_at + self.lifetime_seconds)

    def to_dict(self) -> dict[str, Any]:
        """Chuyển ServiceTicket sang dictionary."""
        return asdict(self)


def _create_krb_logger(log_file: Path) -> logging.Logger:
    """Tạo logger ghi nhật ký cấp phát và xác thực vé Kerberos ra tệp."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"kerberos_sim.{log_file}")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.FileHandler(log_file, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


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


def load_kerberos_keys(
    keys_file: Path | str | None = None,
    config_path: Path | str | None = None,
) -> dict[str, Any]:
    """Đọc bộ khóa KDC và khóa dài hạn từ `data/demo_keys/kerberos_keys.json`.

    Ghi chú: Bộ khóa này CHỈ DÙNG ĐỂ DEMO cục bộ, không hard-code khóa bí mật.
    """
    cfg = load_kerberos_config(config_path)
    target = Path(keys_file) if keys_file is not None else cfg.kerberos_keys_file
    if not target.is_file():
        generated = generate_all_demo_keys(config_path=config_path, output_dir=target.parent)
        target = generated["kerberos_keys"]

    try:
        with target.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if "kdc_services" not in payload or "client_keys" not in payload:
            raise ValueError("Tệp khóa Kerberos thiếu 'kdc_services' hoặc 'client_keys'.")
        return payload
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Không thể nạp khóa Kerberos từ {target}: {exc}") from exc


def _sign_ticket_payload(secret_key: bytes, payload: dict[str, Any]) -> str:
    """Tạo chữ ký HMAC-SHA256 bảo vệ tính toàn vẹn của vé TGT/ServiceTicket."""
    body = {k: v for k, v in payload.items() if k != "signature_hex"}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hmac.new(secret_key, canonical, hashlib.sha256).hexdigest()


def create_authenticator(
    client_id: str,
    session_key_hex: str,
    timestamp: float | None = None,
) -> dict[str, Any]:
    """Tạo Authenticator (client_id + timestamp + HMAC) chứng minh quyền sở hữu khóa phiên."""
    ts = time.time() if timestamp is None else float(timestamp)
    key_bytes = bytes.fromhex(session_key_hex)
    msg = f"AUTH|{client_id}|{int(ts)}".encode("utf-8")
    mac = hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()
    return {"client_id": client_id, "timestamp": ts, "mac_hex": mac}


def verify_authenticator(
    authenticator: dict[str, Any],
    session_key_hex: str,
    expected_client_id: str,
    max_clock_skew_seconds: int = 300,
    now: float | None = None,
) -> bool:
    """Xác minh Authenticator bằng khóa phiên và kiểm tra lệch đồng hồ hợp lệ."""
    try:
        if not isinstance(authenticator, dict):
            return False
        auth_client = str(authenticator.get("client_id", "")).strip()
        auth_ts = float(authenticator.get("timestamp"))
        auth_mac = str(authenticator.get("mac_hex", "")).strip()
        if not auth_client or auth_client != expected_client_id or not auth_mac:
            return False

        current = time.time() if now is None else float(now)
        if abs(current - auth_ts) > max_clock_skew_seconds:
            return False

        key_bytes = bytes.fromhex(session_key_hex)
        msg = f"AUTH|{auth_client}|{int(auth_ts)}".encode("utf-8")
        expected_mac = hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_mac.lower(), auth_mac.lower())
    except (TypeError, ValueError):
        return False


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
        self.logger = logger or _create_krb_logger(self.config.log_file)

    def process_as_req(
        self,
        client_id: str,
        tgs_id: str | None = None,
        now: float | None = None,
        lifetime_override: int | None = None,
    ) -> dict[str, Any]:
        """Xử lý yêu cầu AS_REQ và cấp TGT + khóa phiên `K_{c,tgs}`."""
        try:
            target_tgs = tgs_id or self.config.tgs_id
            if not client_id or client_id not in self.client_keys:
                self.logger.warning("KRB_AS_FAIL | client_id=%r | reason=unknown_client", client_id)
                return {"success": False, "message": "Client không tồn tại trong cơ sở dữ liệu AS."}
            if target_tgs != self.config.tgs_id:
                self.logger.warning("KRB_AS_FAIL | client_id=%s | reason=invalid_tgs", client_id)
                return {"success": False, "message": "TGS đích không hợp lệ."}

            issued_at = time.time() if now is None else float(now)
            lifetime = int(lifetime_override) if lifetime_override is not None else self.config.tgt_lifetime_seconds
            session_key_c_tgs_hex = secrets.token_bytes(32).hex()

            tgt = TGT(
                client_id=client_id,
                tgs_id=target_tgs,
                realm=self.config.realm,
                session_key_c_tgs_hex=session_key_c_tgs_hex,
                issued_at=issued_at,
                lifetime_seconds=lifetime,
            )
            tgt.signature_hex = _sign_ticket_payload(self.tgs_secret_key, tgt.to_dict())

            # Bảo vệ khóa phiên trả về cho Client bằng MAC dẫn xuất từ khóa dài hạn K_c
            client_long_term_key = self.client_keys[client_id]
            key_proof_mac = hmac.new(
                client_long_term_key,
                f"AS_REP|{client_id}|{session_key_c_tgs_hex}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()

            self.logger.info("KRB_AS_OK | client_id=%s | issued_tgt_lifetime=%ss", client_id, lifetime)
            return {
                "success": True,
                "message": "AS cấp phát TGT thành công.",
                "tgt": tgt,
                "session_key_c_tgs_hex": session_key_c_tgs_hex,
                "key_proof_mac": key_proof_mac,
            }
        except Exception as exc:
            self.logger.error("KRB_AS_ERROR | error=%s", type(exc).__name__)
            return {"success": False, "message": "Lỗi nội bộ tại AuthenticationServer."}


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
        self.logger = logger or _create_krb_logger(self.config.log_file)

    def process_tgs_req(
        self,
        tgt: TGT,
        authenticator: dict[str, Any],
        target_service_id: str,
        now: float | None = None,
        lifetime_override: int | None = None,
    ) -> dict[str, Any]:
        """Xử lý TGS_REQ: xác thực TGT, kiểm tra hết hạn/khóa phiên và cấp ServiceTicket."""
        try:
            current = time.time() if now is None else float(now)
            expected_sig = _sign_ticket_payload(self.tgs_secret_key, tgt.to_dict())
            if not hmac.compare_digest(expected_sig.lower(), tgt.signature_hex.lower()):
                self.logger.warning("KRB_TGS_REJECT | client_id=%s | reason=invalid_tgt_sig", tgt.client_id)
                return {"success": False, "message": "Từ chối: chữ ký TGT không hợp lệ."}

            if tgt.is_expired(now=current):
                self.logger.warning("KRB_TGS_REJECT | client_id=%s | reason=tgt_expired", tgt.client_id)
                return {"success": False, "message": "Từ chối: vé TGT đã hết hạn."}

            if not verify_authenticator(
                authenticator=authenticator,
                session_key_hex=tgt.session_key_c_tgs_hex,
                expected_client_id=tgt.client_id,
                max_clock_skew_seconds=self.config.max_clock_skew_seconds,
                now=current,
            ):
                self.logger.warning("KRB_TGS_REJECT | client_id=%s | reason=bad_authenticator", tgt.client_id)
                return {"success": False, "message": "Từ chối: Authenticator hoặc khóa phiên TGT không hợp lệ."}

            if target_service_id not in self.service_keys:
                self.logger.warning("KRB_TGS_REJECT | service_id=%s | reason=unknown_service", target_service_id)
                return {"success": False, "message": f"Dịch vụ '{target_service_id}' không tồn tại."}

            lifetime = (
                int(lifetime_override)
                if lifetime_override is not None
                else self.config.service_ticket_lifetime_seconds
            )
            session_key_c_v_hex = secrets.token_bytes(32).hex()
            service_ticket = ServiceTicket(
                client_id=tgt.client_id,
                service_id=target_service_id,
                realm=self.config.realm,
                session_key_c_v_hex=session_key_c_v_hex,
                issued_at=current,
                lifetime_seconds=lifetime,
            )
            service_ticket.signature_hex = _sign_ticket_payload(
                self.service_keys[target_service_id],
                service_ticket.to_dict(),
            )

            self.logger.info(
                "KRB_TGS_OK | client_id=%s | service_id=%s | lifetime=%ss",
                tgt.client_id,
                target_service_id,
                lifetime,
            )
            return {
                "success": True,
                "message": "TGS cấp phát Service Ticket thành công.",
                "service_ticket": service_ticket,
                "session_key_c_v_hex": session_key_c_v_hex,
            }
        except Exception as exc:
            self.logger.error("KRB_TGS_ERROR | error=%s", type(exc).__name__)
            return {"success": False, "message": "Lỗi nội bộ tại TicketGrantingServer."}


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
        self.logger = logger or _create_krb_logger(self.config.log_file)

    def process_ap_req(
        self,
        ticket: ServiceTicket,
        authenticator: dict[str, Any],
        now: float | None = None,
    ) -> dict[str, Any]:
        """Xử lý AP_REQ: kiểm tra ServiceTicket, hạn dùng, khóa phiên và trả về AP_REP."""
        try:
            current = time.time() if now is None else float(now)
            if ticket.service_id != self.service_id:
                self.logger.warning("KRB_AP_REJECT | service_id=%s | reason=wrong_service", ticket.service_id)
                return {"success": False, "message": "Từ chối: Service Ticket không dành cho máy chủ này."}

            expected_sig = _sign_ticket_payload(self.service_secret_key, ticket.to_dict())
            if not hmac.compare_digest(expected_sig.lower(), ticket.signature_hex.lower()):
                self.logger.warning("KRB_AP_REJECT | client_id=%s | reason=invalid_ticket_sig", ticket.client_id)
                return {"success": False, "message": "Từ chối: chữ ký Service Ticket không hợp lệ."}

            if ticket.is_expired(now=current):
                self.logger.warning("KRB_AP_REJECT | client_id=%s | reason=ticket_expired", ticket.client_id)
                return {"success": False, "message": "Từ chối: Service Ticket đã hết hạn."}

            if not verify_authenticator(
                authenticator=authenticator,
                session_key_hex=ticket.session_key_c_v_hex,
                expected_client_id=ticket.client_id,
                max_clock_skew_seconds=self.config.max_clock_skew_seconds,
                now=current,
            ):
                self.logger.warning("KRB_AP_REJECT | client_id=%s | reason=bad_authenticator", ticket.client_id)
                return {"success": False, "message": "Từ chối: Authenticator hoặc khóa phiên dịch vụ không hợp lệ."}

            ap_rep: dict[str, Any] | None = None
            if self.config.require_mutual_ap_rep:
                key_bytes = bytes.fromhex(ticket.session_key_c_v_hex)
                ap_rep_mac = hmac.new(
                    key_bytes,
                    f"AP_REP|{self.service_id}|{ticket.client_id}|{int(current)}".encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                ap_rep = {"service_id": self.service_id, "timestamp": current, "mac_hex": ap_rep_mac}

            self.logger.info("KRB_AP_OK | client_id=%s | service_id=%s", ticket.client_id, self.service_id)
            return {
                "success": True,
                "message": f"Xác thực Kerberos thành công tới dịch vụ {self.service_id}.",
                "ap_rep": ap_rep,
            }
        except Exception as exc:
            self.logger.error("KRB_AP_ERROR | error=%s", type(exc).__name__)
            return {"success": False, "message": "Lỗi nội bộ tại ServiceServer."}


def run_kerberos_demo(client_id: str = "alice", simulate_expired: bool = False) -> dict[str, Any]:
    """Chạy trọn vẹn luồng Kerberos (AS -> TGS -> ServiceServer) phục vụ demo và kiểm thử."""
    cfg = load_kerberos_config()
    keys_payload = load_kerberos_keys(cfg.kerberos_keys_file)
    kdc = keys_payload["kdc_services"]
    client_keys = {
        uid: bytes.fromhex(info["long_term_key_hex"])
        for uid, info in keys_payload["client_keys"].items()
    }
    tgs_secret = bytes.fromhex(kdc["tgs"]["tgs_secret_key_hex"])
    app_secret = bytes.fromhex(kdc["app_server"]["service_secret_key_hex"])

    as_srv = AuthenticationServer(config=cfg, client_keys=client_keys, tgs_secret_key=tgs_secret)
    tgs_srv = TicketGrantingServer(
        config=cfg,
        tgs_secret_key=tgs_secret,
        service_keys={cfg.app_server_id: app_secret},
    )
    app_srv = ServiceServer(service_id=cfg.app_server_id, service_secret_key=app_secret, config=cfg)

    now = time.time()
    as_rep = as_srv.process_as_req(client_id=client_id, now=now)
    if not as_rep["success"]:
        return {"step": "AS_REQ", "success": False, "detail": as_rep}

    tgt: TGT = as_rep["tgt"]
    auth_tgs = create_authenticator(client_id, as_rep["session_key_c_tgs_hex"], timestamp=now)
    tgs_rep = tgs_srv.process_tgs_req(tgt=tgt, authenticator=auth_tgs, target_service_id=cfg.app_server_id, now=now)
    if not tgs_rep["success"]:
        return {"step": "TGS_REQ", "success": False, "detail": tgs_rep}

    service_ticket: ServiceTicket = tgs_rep["service_ticket"]
    check_time = now + cfg.service_ticket_lifetime_seconds + 30 if simulate_expired else now
    auth_ap = create_authenticator(client_id, tgs_rep["session_key_c_v_hex"], timestamp=check_time)
    ap_rep = app_srv.process_ap_req(ticket=service_ticket, authenticator=auth_ap, now=check_time)
    return {
        "step": "AP_REQ",
        "success": bool(ap_rep["success"]),
        "simulate_expired": simulate_expired,
        "as_ok": True,
        "tgs_ok": True,
        "ap_rep": ap_rep,
    }
