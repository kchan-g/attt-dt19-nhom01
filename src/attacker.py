"""Mô hình kẻ tấn công nghe lén và phát lại (Sniffing & Replay Attack) cho V1, V2, V3.

Module cài đặt hoàn chỉnh kênh truyền giả lập Dolev–Yao cho đồ án ĐT19:
- W1-07: Thiết kế kênh truyền giả lập cho phép nghe lén (`intercept`), lưu gói tin
  (`store_packet`) và phát lại (`replay`) áp dụng chung cho V1, V2, V3.
- W2-05: Hoàn thiện thực thi tấn công qua cả hàm xử lý trực tiếp (`handler`) lẫn
  kết nối TCP socket thật, ghi log sự kiện ra `evidence/logs/attacker_replay.log`
  và lưu gói tin bắt được vào `evidence/captures/captured_packets.json`.

Author: Hung (Nhóm 01 - ĐT19)
Tasks: W1-07, W2-05
"""

from __future__ import annotations

import copy
import json
import logging
import socket
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from src.config_loader import PROJECT_ROOT, load_settings, resolve_project_path

__author__ = "Hung"


@dataclass
class CapturedPacket:
    """Bản ghi một gói tin bị nghe lén trên kênh truyền."""

    protocol: str
    captured_at: float
    source: str
    destination: str
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Chuyển gói tin đã bắt sang dictionary để lưu log/evidence."""
        return asdict(self)


def _create_attacker_logger(log_file: Path) -> logging.Logger:
    """Tạo logger ghi lại quá trình nghe lén và phát lại gói tin."""
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"attacker_replay.{log_file}")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.FileHandler(log_file, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def _recv_line(conn: socket.socket, max_bytes: int) -> bytes:
    """Đọc một dòng JSON kết thúc bằng `\\n` từ socket."""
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


class SnifferAttacker:
    """Kẻ tấn công giả lập trên kênh truyền (Sniffing, Lưu gói tin, Replay Attack)."""

    def __init__(
        self,
        capture_file: Path | str | None = None,
        log_file: Path | str | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        settings = load_settings()
        captures_dir = resolve_project_path("evidence/captures", PROJECT_ROOT)
        logs_dir = resolve_project_path(settings["paths"]["logs_dir"], PROJECT_ROOT)
        self.capture_file = Path(capture_file) if capture_file else captures_dir / "captured_packets.json"
        resolved_log = Path(log_file) if log_file else logs_dir / "attacker_replay.log"
        self.max_message_bytes = int(settings["network"]["max_message_bytes"])
        self.socket_timeout = float(settings["network"]["socket_timeout_seconds"])
        self.logger = logger or _create_attacker_logger(resolved_log)
        self.captured_packets: list[CapturedPacket] = []

    def intercept(
        self,
        packet: dict[str, Any],
        protocol: str,
        source: str = "client",
        destination: str = "server",
    ) -> dict[str, Any]:
        """Nghe lén (sniff) một gói tin đi qua kênh truyền mà không làm thay đổi gói gốc."""
        if not isinstance(packet, dict):
            raise ValueError("Gói tin nghe lén phải là dictionary.")

        snapshot = copy.deepcopy(packet)
        captured = CapturedPacket(
            protocol=protocol,
            captured_at=time.time(),
            source=source,
            destination=destination,
            payload=snapshot,
        )
        self.store_packet(captured)
        self.logger.info(
            "SNIFF | protocol=%s | %s -> %s | keys=%s",
            protocol,
            source,
            destination,
            sorted(snapshot.keys()),
        )
        return packet

    def store_packet(self, captured: CapturedPacket) -> None:
        """Lưu gói tin đã bắt vào bộ nhớ và xuất ra tệp JSON trong `evidence/captures/`."""
        self.captured_packets.append(captured)
        try:
            self.capture_file.parent.mkdir(parents=True, exist_ok=True)
            serialized = [pkt.to_dict() for pkt in self.captured_packets]
            self.capture_file.write_text(
                json.dumps(serialized, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            self.logger.warning("STORE_PACKET_ERROR | file=%s | error=%s", self.capture_file, exc)

    def replay(
        self,
        target_host: str | None = None,
        target_port: int | None = None,
        packet_index: int = -1,
        handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        payload_override: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Phát lại (Replay) gói tin đã bắt tới Server mục tiêu (áp dụng chung V1, V2, V3)."""
        if not self.captured_packets and payload_override is None:
            return {"success": False, "message": "Chưa có gói tin nào bị bắt để phát lại."}

        try:
            if payload_override is not None:
                payload = copy.deepcopy(payload_override)
                proto = str(payload.get("protocol", "UNKNOWN"))
            else:
                captured = self.captured_packets[packet_index]
                payload = copy.deepcopy(captured.payload)
                proto = captured.protocol

            if handler is not None:
                response = handler(payload)
            elif target_host is not None and target_port is not None:
                with socket.create_connection((target_host, target_port), timeout=self.socket_timeout) as conn:
                    conn.settimeout(self.socket_timeout)
                    raw_out = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
                    conn.sendall(raw_out)
                    raw_in = _recv_line(conn, self.max_message_bytes)
                    response = json.loads(raw_in.decode("utf-8").strip())
            else:
                return {"success": False, "message": "Cần cung cấp `handler` hoặc `(target_host, target_port)`."}

            replayed_ok = bool(response.get("success", False) or response.get("status") == "AUTH_OK")
            self.logger.info(
                "REPLAY | protocol=%s | target=%s | replay_accepted=%s | msg=%s",
                proto,
                f"{target_host}:{target_port}" if target_host else "direct_handler",
                replayed_ok,
                response.get("message", ""),
            )
            return response
        except (IndexError, OSError, ValueError, json.JSONDecodeError) as exc:
            self.logger.warning("REPLAY_ERROR | error=%s", exc)
            return {"success": False, "message": f"Lỗi khi phát lại gói tin: {exc}"}
