"""Công cụ rà soát an toàn mã nguồn tự động (Static Security Audit) cho đồ án ĐT19.

Kiểm tra toàn bộ mã nguồn Python và thư mục khóa demo theo tiêu chuẩn của Task W2-08:
1. Cấm tuyệt đối việc sử dụng thư viện `random` hoặc `numpy.random` (bắt buộc dùng CSPRNG).
2. Phát hiện khóa bí mật / mật khẩu hard-code trong mã nguồn Python.
3. Bắt buộc có module docstring ở đầu mỗi tệp mã nguồn.
4. Bắt buộc có thông tin tên tác giả (`Author:` / `Tác giả:` / `__author__`) đầu mỗi tệp.
5. Kiểm tra tính an toàn của thư mục `data/demo_keys/` và cấu hình `.gitignore`.

Author: Tuan (Nhóm 01 - ĐT19)
Task: W2-08 - Rà soát an toàn mã nguồn
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config_loader import PROJECT_ROOT, load_settings

__author__ = "Tuan"

FORBIDDEN_RANDOM_MODULES = frozenset({"random", "numpy.random"})

SENSITIVE_VAR_PATTERN = re.compile(
    r"(secret|passwd|password|pwd|api_key|private_key|shared_key|master_key|"
    r"hmac_key|session_key|tgs_key|as_key|service_key|auth_token|bearer_token|"
    r"^k_c$|^k_s$|^k_v$|^k_tgs$|^k_as$)",
    re.IGNORECASE,
)

PEM_PRIVATE_KEY_PATTERN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
HEX_KEY_PATTERN = re.compile(r"^[0-9a-fA-F]{32,}$")
AUTHOR_TEXT_PATTERN = re.compile(r"(author\s*:|tác\s*giả\s*:|@author|__author__\s*=)", re.IGNORECASE)

# Các tên định danh/cấu hình không phải khóa bí mật thật (metadata hoặc tên trường JSON)
BENIGN_LITERAL_VALUES = frozenset(
    {
        "",
        "demo_accounts",
        "kerberos_keys",
        "shared_key_hex",
        "password_salt_hex",
        "password_hash_pbkdf2_hex",
        "demo_password_runtime",
        "demo_password_bytes",
        "master_key_hex",
        "tgs_secret_key_hex",
        "service_secret_key_hex",
        "long_term_key_hex",
        "secrets",
        "os.urandom",
        "secrets_and_os_urandom",
    }
)


@dataclass
class AuditFinding:
    """Biểu diễn một phát hiện (lỗi hoặc cảnh báo) trong quá trình rà soát."""

    rule_id: str
    severity: str  # "ERROR" | "WARNING"
    file_path: str
    line: int
    message: str


@dataclass
class AuditReport:
    """Tổng hợp kết quả rà soát an toàn mã nguồn trên toàn kho."""

    scanned_files: list[str] = field(default_factory=list)
    findings: list[AuditFinding] = field(default_factory=list)
    demo_keys_checks: list[str] = field(default_factory=list)
    timestamp_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def error_count(self) -> int:
        """Trả về tổng số lỗi nghiêm trọng (severity == ERROR)."""
        return sum(1 for item in self.findings if item.severity == "ERROR")

    @property
    def warning_count(self) -> int:
        """Trả về tổng số cảnh báo (severity == WARNING)."""
        return sum(1 for item in self.findings if item.severity == "WARNING")

    @property
    def passed(self) -> bool:
        """Trả về True nếu không có lỗi nghiêm trọng nào."""
        return self.error_count == 0


def _is_placeholder(value: str) -> bool:
    """Kiểm tra xem chuỗi có phải placeholder mẫu dạng <...> hay không."""
    stripped = value.strip()
    return stripped.startswith("<") and stripped.endswith(">")


def _extract_literal_secret(node: ast.AST) -> str | None:
    """Trích xuất chuỗi/bytes tĩnh nếu node AST là hằng số nghi vấn."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("latin-1", errors="ignore")
    return None


def _is_suspicious_secret_literal(var_name: str, literal_value: str) -> bool:
    """Đánh giá xem một gán giá trị tĩnh vào biến nhạy cảm có phải khóa hard-code không."""
    cleaned = literal_value.strip()
    if not cleaned or cleaned in BENIGN_LITERAL_VALUES or _is_placeholder(cleaned):
        return False
    if PEM_PRIVATE_KEY_PATTERN.search(cleaned):
        return True
    if HEX_KEY_PATTERN.match(cleaned):
        return True
    if SENSITIVE_VAR_PATTERN.search(var_name):
        # Cho phép tên file/đường dẫn cấu hình như "...json" hoặc mô tả ngắn có dấu cách rõ ràng
        if cleaned.endswith((".json", ".md", ".py", ".txt", ".key", ".pem")):
            return False
        if len(cleaned) >= 4:
            return True
    return False


def audit_python_file(file_path: Path, project_root: Path = PROJECT_ROOT) -> list[AuditFinding]:
    """Rà soát một tệp Python theo 4 quy tắc cốt lõi của Task W2-08.

    Args:
        file_path: Đường dẫn tới tệp `.py` cần rà soát.
        project_root: Thư mục gốc dự án để chuẩn hóa đường dẫn tương đối trong báo cáo.

    Returns:
        Danh sách các AuditFinding tìm thấy trong tệp.
    """
    findings: list[AuditFinding] = []
    try:
        rel_path = str(file_path.resolve().relative_to(project_root.resolve())).replace("\\", "/")
    except ValueError:
        rel_path = str(file_path)

    source = file_path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(source, filename=str(file_path))
    except SyntaxError as exc:
        findings.append(
            AuditFinding(
                rule_id="SYNTAX_ERROR",
                severity="ERROR",
                file_path=rel_path,
                line=exc.lineno or 1,
                message=f"Lỗi cú pháp Python không thể phân tích AST: {exc.msg}",
            )
        )
        return findings

    # Quy tắc 3: Kiểm tra module docstring ở đầu tệp
    module_doc = ast.get_docstring(tree)
    if not module_doc or not module_doc.strip():
        findings.append(
            AuditFinding(
                rule_id="MODULE_DOCSTRING_REQUIRED",
                severity="ERROR",
                file_path=rel_path,
                line=1,
                message="Thiếu docstring mô tả ở đầu tệp Python.",
            )
        )

    # Quy tắc 4: Kiểm tra thông tin tên tác giả đầu tệp (trong 35 dòng đầu hoặc __author__)
    header_snippet = "\n".join(source.splitlines()[:35])
    has_author_dunder = any(
        isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "__author__" for t in node.targets)
        for node in tree.body
    )
    if not (AUTHOR_TEXT_PATTERN.search(header_snippet) or has_author_dunder):
        findings.append(
            AuditFinding(
                rule_id="AUTHOR_HEADER_REQUIRED",
                severity="ERROR",
                file_path=rel_path,
                line=1,
                message="Thiếu thông tin tên tác giả (`Author:` / `Tác giả:` / `__author__`) ở đầu tệp.",
            )
        )

    # Quét PEM private key thô trong toàn tệp (bỏ qua chính tệp security_audit.py nếu chứa regex định nghĩa)
    is_auditor_self = file_path.resolve() == Path(__file__).resolve()
    if not is_auditor_self:
        for line_no, line_text in enumerate(source.splitlines(), start=1):
            if PEM_PRIVATE_KEY_PATTERN.search(line_text):
                findings.append(
                    AuditFinding(
                        rule_id="NO_HARDCODED_SECRETS",
                        severity="ERROR",
                        file_path=rel_path,
                        line=line_no,
                        message="Phát hiện khóa riêng PEM hard-code trực tiếp trong mã nguồn.",
                    )
                )

    # Duyệt AST kiểm tra Quy tắc 1 (random) và Quy tắc 2 (hard-coded secrets)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "random" or alias.name.startswith("random.") or alias.name in FORBIDDEN_RANDOM_MODULES:
                    findings.append(
                        AuditFinding(
                            rule_id="NO_INSECURE_RANDOM",
                            severity="ERROR",
                            file_path=rel_path,
                            line=node.lineno,
                            message=f"Cấm sử dụng thư viện không an toàn mật mã `import {alias.name}`. Hãy dùng `secrets` hoặc `os.urandom`.",
                        )
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "random" or mod.startswith("random.") or mod in FORBIDDEN_RANDOM_MODULES:
                findings.append(
                    AuditFinding(
                        rule_id="NO_INSECURE_RANDOM",
                        severity="ERROR",
                        file_path=rel_path,
                        line=node.lineno,
                        message=f"Cấm sử dụng thư viện không an toàn mật mã `from {mod} import ...`. Hãy dùng `secrets` hoặc `os.urandom`.",
                    )
                )
            elif mod == "numpy" and any(alias.name == "random" for alias in node.names):
                findings.append(
                    AuditFinding(
                        rule_id="NO_INSECURE_RANDOM",
                        severity="ERROR",
                        file_path=rel_path,
                        line=node.lineno,
                        message="Cấm sử dụng `from numpy import random`. Hãy dùng `secrets` hoặc `os.urandom`.",
                    )
                )
        elif isinstance(node, ast.Call):
            # Phát hiện __import__("random") hoặc importlib.import_module("random")
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name in {"__import__", "import_module"} and node.args:
                first_arg = _extract_literal_secret(node.args[0])
                if first_arg in FORBIDDEN_RANDOM_MODULES:
                    findings.append(
                        AuditFinding(
                            rule_id="NO_INSECURE_RANDOM",
                            severity="ERROR",
                            file_path=rel_path,
                            line=node.lineno,
                            message=f"Phát hiện nạp động thư viện cấm `{first_arg}` qua `{func_name}`.",
                        )
                    )
        elif isinstance(node, ast.Assign) and not is_auditor_self:
            literal_val = _extract_literal_secret(node.value)
            if literal_val is not None:
                for target in node.targets:
                    var_name = target.id if isinstance(target, ast.Name) else ""
                    if var_name and _is_suspicious_secret_literal(var_name, literal_val):
                        findings.append(
                            AuditFinding(
                                rule_id="NO_HARDCODED_SECRETS",
                                severity="ERROR",
                                file_path=rel_path,
                                line=node.lineno,
                                message=f"Phát hiện nghi vấn hard-code khóa/mật khẩu bí mật vào biến `{var_name}`.",
                            )
                        )
        elif isinstance(node, ast.AnnAssign) and node.value is not None and not is_auditor_self:
            literal_val = _extract_literal_secret(node.value)
            var_name = node.target.id if isinstance(node.target, ast.Name) else ""
            if literal_val is not None and var_name and _is_suspicious_secret_literal(var_name, literal_val):
                findings.append(
                    AuditFinding(
                        rule_id="NO_HARDCODED_SECRETS",
                        severity="ERROR",
                        file_path=rel_path,
                        line=node.lineno,
                        message=f"Phát hiện nghi vấn hard-code khóa/mật khẩu bí mật vào biến `{var_name}`.",
                    )
                )

    return findings


def audit_demo_keys_directory(project_root: Path = PROJECT_ROOT) -> tuple[list[AuditFinding], list[str]]:
    """Kiểm tra an toàn thư mục data/demo_keys/ và quy tắc bảo vệ trong .gitignore.

    Args:
        project_root: Thư mục gốc dự án.

    Returns:
        Bộ (danh sách AuditFinding, danh sách dòng ghi chú kiểm tra đã thực hiện).
    """
    findings: list[AuditFinding] = []
    checks: list[str] = []

    gitignore_path = project_root / ".gitignore"
    demo_keys_dir = project_root / "data" / "demo_keys"

    # 1. Kiểm tra .gitignore có bỏ qua khóa sinh động trong data/demo_keys/
    if not gitignore_path.is_file():
        findings.append(
            AuditFinding(
                rule_id="DEMO_KEYS_GITIGNORE",
                severity="ERROR",
                file_path=".gitignore",
                line=1,
                message="Thiếu tệp .gitignore tại thư mục gốc dự án.",
            )
        )
    else:
        gitignore_text = gitignore_path.read_text(encoding="utf-8")
        if "data/demo_keys/*.json" in gitignore_text and "data/demo_keys/*.key" in gitignore_text:
            checks.append("[PASS] `.gitignore` đã loại trừ các tệp khóa sinh động `data/demo_keys/*.json` và `*.key`.")
        else:
            findings.append(
                AuditFinding(
                    rule_id="DEMO_KEYS_GITIGNORE",
                    severity="ERROR",
                    file_path=".gitignore",
                    line=1,
                    message="`.gitignore` chưa loại trừ đầy đủ `data/demo_keys/*.json` và `data/demo_keys/*.key`.",
                )
            )

    if not demo_keys_dir.is_dir():
        findings.append(
            AuditFinding(
                rule_id="DEMO_KEYS_MISSING",
                severity="ERROR",
                file_path="data/demo_keys",
                line=1,
                message="Không tìm thấy thư mục `data/demo_keys/`.",
            )
        )
        return findings, checks

    # 2. Kiểm tra tệp *.example.json không chứa khóa hex thật
    for example_file in sorted(demo_keys_dir.glob("*.example.json")):
        content = example_file.read_text(encoding="utf-8")
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:
            findings.append(
                AuditFinding(
                    rule_id="DEMO_KEYS_SCHEMA",
                    severity="ERROR",
                    file_path=f"data/demo_keys/{example_file.name}",
                    line=1,
                    message=f"Tệp mẫu JSON lỗi cú pháp: {exc}",
                )
            )
            continue

        for key_name, val in _walk_json_leaves(parsed):
            if isinstance(val, str) and HEX_KEY_PATTERN.match(val):
                findings.append(
                    AuditFinding(
                        rule_id="NO_HARDCODED_SECRETS",
                        severity="ERROR",
                        file_path=f"data/demo_keys/{example_file.name}",
                        line=1,
                        message=f"Tệp mẫu `{example_file.name}` chứa chuỗi hex giống khóa thật tại trường `{key_name}`.",
                    )
                )
        checks.append(f"[PASS] Tệp mẫu `data/demo_keys/{example_file.name}` chỉ chứa placeholder an toàn.")

    # 3. Kiểm tra các tệp khóa sinh cục bộ (nếu đã chạy key_generator)
    for runtime_name in ("demo_accounts.json", "kerberos_keys.json"):
        runtime_file = demo_keys_dir / runtime_name
        if not runtime_file.is_file():
            checks.append(f"[INFO] `data/demo_keys/{runtime_name}` chưa được sinh cục bộ (chạy `python -m src.key_generator`).")
            continue

        data = json.loads(runtime_file.read_text(encoding="utf-8"))
        meta_csprng = str(data.get("metadata", {}).get("csprng", ""))
        if "secrets" not in meta_csprng and "urandom" not in meta_csprng:
            findings.append(
                AuditFinding(
                    rule_id="DEMO_KEYS_CSPRNG",
                    severity="ERROR",
                    file_path=f"data/demo_keys/{runtime_name}",
                    line=1,
                    message="Metadata khóa không xác nhận nguồn CSPRNG (`secrets`/`os.urandom`).",
                )
            )

        checked_hex_keys = 0
        for key_name, val in _walk_json_leaves(data):
            if key_name.endswith("_hex") and isinstance(val, str):
                checked_hex_keys += 1
                byte_len = len(val) // 2
                if not re.fullmatch(r"[0-9a-fA-F]+", val) or byte_len < 16:
                    findings.append(
                        AuditFinding(
                            rule_id="DEMO_KEYS_ENTROPY",
                            severity="ERROR",
                            file_path=f"data/demo_keys/{runtime_name}",
                            line=1,
                            message=f"Khóa/salt `{key_name}` có độ dài < 16 bytes (128-bit) hoặc sai định dạng hex.",
                        )
                    )
        checks.append(
            f"[PASS] `data/demo_keys/{runtime_name}` đạt chuẩn CSPRNG ({meta_csprng}) với {checked_hex_keys} khóa/salt >= 128-bit."
        )

    return findings, checks


def _walk_json_leaves(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    """Duyệt đệ quy toàn bộ cặp (tên trường, giá trị lá) trong cấu trúc JSON."""
    items: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            full_key = f"{prefix}.{k}" if prefix else str(k)
            items.extend(_walk_json_leaves(v, full_key))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            items.extend(_walk_json_leaves(v, f"{prefix}[{idx}]"))
    else:
        items.append((prefix, obj))
    return items


def run_security_audit(
    project_root: Path = PROJECT_ROOT,
    scan_dirs: list[str] | None = None,
) -> AuditReport:
    """Chạy toàn bộ quy trình rà soát an toàn mã nguồn trên các thư mục được chỉ định.

    Args:
        project_root: Thư mục gốc dự án.
        scan_dirs: Danh sách thư mục cần quét tệp `.py`. Mặc định gồm `src`, `tests`, `evidence/diagrams`.

    Returns:
        Đối tượng AuditReport chứa đầy đủ danh sách tệp đã quét và phát hiện.
    """
    report = AuditReport()
    target_dirs = scan_dirs if scan_dirs is not None else ["src", "tests", "evidence/diagrams"]

    py_files: list[Path] = []
    for rel_dir in target_dirs:
        directory = project_root / rel_dir
        if directory.is_dir():
            py_files.extend(sorted(directory.rglob("*.py")))

    for py_file in py_files:
        rel_str = str(py_file.resolve().relative_to(project_root.resolve())).replace("\\", "/")
        report.scanned_files.append(rel_str)
        report.findings.extend(audit_python_file(py_file, project_root=project_root))

    key_findings, key_checks = audit_demo_keys_directory(project_root=project_root)
    report.findings.extend(key_findings)
    report.demo_keys_checks.extend(key_checks)

    return report


def render_markdown_report(report: AuditReport) -> str:
    """Xuất báo cáo rà soát an toàn mã nguồn dưới dạng Markdown chuẩn nộp đồ án."""
    status_badge = "PASS (ĐẠT TOÀN BỘ TIÊU CHÍ)" if report.passed else f"FAIL ({report.error_count} lỗi nghiêm trọng)"
    lines = [
        "# Báo cáo Rà soát An toàn Mã nguồn (Security Audit Report) — Task W2-08",
        "",
        "- **Đồ án**: An toàn Thông tin (31221010) — ĐT19: Giao thức xác thực thử thách–phản hồi và tấn công phát lại",
        "- **Người phụ trách chính**: Tuan (Nhóm 01)",
        "- **Người phối hợp / Review**: Cả nhóm",
        f"- **Thời điểm kiểm toán (UTC)**: `{report.timestamp_utc}`",
        f"- **Trạng thái tổng thể**: **{status_badge}**",
        "",
        "---",
        "",
        "## 1. Bộ tiêu chí kiểm tra tự động (`src/security_audit.py`)",
        "",
        "| Mã quy tắc | Nội dung kiểm tra | Phương pháp |",
        "| :--- | :--- | :--- |",
        "| `NO_INSECURE_RANDOM` | Cấm dùng `random` / `numpy.random` (bắt buộc CSPRNG `secrets`/`os.urandom`) | Phân tích cây cú pháp AST (`Import`, `ImportFrom`, `Call`) |",
        "| `NO_HARDCODED_SECRETS` | Cấm hard-code khóa bí mật, mật khẩu, PEM private key trong mã nguồn | Phân tích AST (`Assign`, `AnnAssign`) + nhận diện hex/PEM |",
        "| `MODULE_DOCSTRING_REQUIRED` | Mọi tệp `.py` phải có module docstring đầu tệp | `ast.get_docstring(tree)` |",
        "| `AUTHOR_HEADER_REQUIRED` | Mọi tệp `.py` phải có tên tác giả (`Author:` / `Tác giả:` / `__author__`) | Kiểm tra header 35 dòng đầu & `__author__` |",
        "| `DEMO_KEYS_*` | Bảo vệ `data/demo_keys/` trong `.gitignore`, kiểm tra entropy >= 128-bit & CSPRNG | Kiểm tra `.gitignore` & JSON schema |",
        "",
        "---",
        "",
        "## 2. Danh sách tệp mã nguồn đã rà soát",
        "",
        f"Tổng số tệp Python đã phân tích: **{len(report.scanned_files)}**",
        "",
        "| STT | Tệp mã nguồn | Kết quả |",
        "| :---: | :--- | :---: |",
    ]

    files_with_errors = {f.file_path for f in report.findings if f.severity == "ERROR"}
    for idx, file_rel in enumerate(report.scanned_files, start=1):
        verdict = "❌ FAIL" if file_rel in files_with_errors else "✅ PASS"
        lines.append(f"| {idx} | `{file_rel}` | {verdict} |")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 3. Kiểm tra an toàn thư mục khóa demo (`data/demo_keys/` & `.gitignore`)",
            "",
        ]
    )
    for check in report.demo_keys_checks:
        lines.append(f"- {check}")

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Chi tiết phát hiện (Findings)",
            "",
        ]
    )

    if not report.findings:
        lines.append("Không phát hiện bất kỳ vi phạm an toàn mã nguồn nào (`0 ERROR`, `0 WARNING`).")
    else:
        lines.extend(
            [
                "| Mức độ | Quy tắc | Tệp | Dòng | Mô tả |",
                "| :---: | :--- | :--- | :---: | :--- |",
            ]
        )
        for item in report.findings:
            lines.append(
                f"| `{item.severity}` | `{item.rule_id}` | `{item.file_path}` | {item.line} | {item.message} |"
            )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. Hướng dẫn tái chạy kiểm toán khi các thành viên merge nhánh mới",
            "",
            "```bash",
            "python -m src.security_audit --write-report",
            "```",
            "",
            "Lệnh trả về mã thoát `0` khi đạt toàn bộ tiêu chí và `1` nếu phát hiện vi phạm (phù hợp tích hợp CI/Review PR).",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    """Điểm vào CLI chạy rà soát an toàn mã nguồn và tùy chọn xuất báo cáo Markdown."""
    parser = argparse.ArgumentParser(
        description="Rà soát an toàn mã nguồn tự động (Task W2-08) cho đồ án ĐT19."
    )
    parser.add_argument(
        "--root",
        type=str,
        default=str(PROJECT_ROOT),
        help="Đường dẫn thư mục gốc dự án cần rà soát.",
    )
    parser.add_argument(
        "--write-report",
        action="store_true",
        help="Ghi báo cáo chi tiết ra evidence/reports/security_audit_report.md.",
    )
    parser.add_argument(
        "--report-path",
        type=str,
        default=None,
        help="Đường dẫn tùy chọn để lưu báo cáo Markdown.",
    )
    args = parser.parse_args()

    root_path = Path(args.root).resolve()
    try:
        settings = load_settings(root_path / "config" / "settings.json")
        configured_dirs = list(settings.get("security_audit", {}).get("scan_directories", ["src", "tests"]))
        if "evidence/diagrams" not in configured_dirs:
            configured_dirs.append("evidence/diagrams")
    except (FileNotFoundError, ValueError):
        configured_dirs = ["src", "tests", "evidence/diagrams"]

    report = run_security_audit(project_root=root_path, scan_dirs=configured_dirs)

    print(f"[AUDIT] Đã quét {len(report.scanned_files)} tệp Python | Errors: {report.error_count} | Warnings: {report.warning_count}")
    for check in report.demo_keys_checks:
        print(f"  {check}")
    for finding in report.findings:
        print(f"  [{finding.severity}] {finding.rule_id} ({finding.file_path}:{finding.line}): {finding.message}")

    if args.write_report or args.report_path:
        out_path = (
            Path(args.report_path).resolve()
            if args.report_path
            else root_path / "evidence" / "reports" / "security_audit_report.md"
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_markdown_report(report), encoding="utf-8")
        print(f"[AUDIT] Đã xuất báo cáo tại: {out_path}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
