"""Kiểm thử đơn vị cho công cụ rà soát an toàn mã nguồn src/security_audit.py.

Đảm bảo công cụ phát hiện chính xác các lỗi bị cấm theo Task W2-08:
- Dùng thư viện `random` / `numpy.random`
- Hard-code khóa bí mật / mật khẩu
- Thiếu module docstring
- Thiếu thông tin tác giả đầu tệp

Author: Tuan (Nhóm 01 - ĐT19)
Task: W2-08 - Rà soát an toàn mã nguồn
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.config_loader import PROJECT_ROOT
from src.security_audit import audit_python_file, run_security_audit

__author__ = "Tuan"


class TestSecurityAudit(unittest.TestCase):
    """Kiểm thử bộ phát hiện vi phạm an toàn mã nguồn bằng AST."""

    def test_detect_forbidden_random_import(self) -> None:
        """Phải gắn cờ ERROR khi tệp sử dụng `import random` hoặc `from random import ...`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "bad_random.py"
            sample.write_text(
                '"""Module thử nghiệm.\n\nAuthor: Tester\n"""\n'
                "import random\n"
                "from random import randint\n"
                "x = randint(1, 100)\n",
                encoding="utf-8",
            )
            findings = audit_python_file(sample, project_root=Path(tmpdir))
            rules = [f.rule_id for f in findings]
            self.assertEqual(rules.count("NO_INSECURE_RANDOM"), 2)

    def test_detect_hardcoded_secret_key(self) -> None:
        """Phải phát hiện khóa bí mật hoặc mật khẩu bị hard-code trực tiếp."""
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "bad_secret.py"
            sample.write_text(
                '"""Module thử nghiệm.\n\nAuthor: Tester\n"""\n'
                'SHARED_KEY = "deadbeefcafebabe0123456789abcdef"\n'
                'ADMIN_PASSWORD = "SuperSecretValue123"\n',
                encoding="utf-8",
            )
            findings = audit_python_file(sample, project_root=Path(tmpdir))
            rules = [f.rule_id for f in findings]
            self.assertGreaterEqual(rules.count("NO_HARDCODED_SECRETS"), 2)

    def test_detect_missing_docstring_and_author(self) -> None:
        """Phải báo lỗi nếu thiếu docstring đầu tệp và thiếu tên tác giả."""
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "no_meta.py"
            sample.write_text("value = 42\n", encoding="utf-8")
            findings = audit_python_file(sample, project_root=Path(tmpdir))
            rules = {f.rule_id for f in findings}
            self.assertIn("MODULE_DOCSTRING_REQUIRED", rules)
            self.assertIn("AUTHOR_HEADER_REQUIRED", rules)

    def test_current_repository_passes_full_audit(self) -> None:
        """Toàn bộ kho mã hiện tại phải vượt qua 100% tiêu chí an toàn của W2-08."""
        report = run_security_audit(project_root=PROJECT_ROOT)
        self.assertTrue(
            report.passed,
            msg=f"Phát hiện lỗi kiểm toán: {report.findings}",
        )
        self.assertGreaterEqual(len(report.scanned_files), 5)


if __name__ == "__main__":
    unittest.main()
