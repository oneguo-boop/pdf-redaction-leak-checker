#!/usr/bin/env python3
"""Unit tests for audit_pdf_redaction.py (single-file, batch directory, --terms-file, --strict)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parent / "audit_pdf_redaction.py"

CLEAN_PDF = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n%%EOF\n"
LEAK_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj\n<< /Type /Catalog /Author (Jane Doe) >>\nendobj\n"
    b"2 0 obj\n<< /Length 42 >>\nstream\nBT (SSN 123-45-6789 Marcus Vance) Tj ET\nendstream\nendobj\n"
    b"%%EOF\n"
    b"% incremental update tail\n"
    b"%%EOF\n"
)


class AuditPdfRedactionTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_single_clean_pdf_backwards_compatible_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "clean.pdf"
            p.write_bytes(CLEAN_PDF)
            res = self.run_cli(str(p), "--no-pdftotext", "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["verdict"], "RAW_STREAM_CLEAN_CMAP_UNVERIFIED")
            self.assertTrue(data["raw_stream_clean"])
            self.assertNotIn("files", data)

    def test_leaking_pdf_and_terms_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "leak.pdf"
            p.write_bytes(LEAK_PDF)
            tf = Path(td) / "terms.txt"
            tf.write_text("# comment line\nMarcus Vance\n", encoding="utf-8")
            res = self.run_cli(str(p), "--terms-file", str(tf), "--no-pdftotext", "--json")
            self.assertEqual(res.returncode, 1)
            data = json.loads(res.stdout)
            self.assertEqual(data["verdict"], "LEAKS_DETECTED")
            self.assertEqual(data["revisions_eof_count"], 2)
            self.assertEqual(data["pii_counts"]["ssn"], 1)
            self.assertEqual(len(data["term_matches"]), 1)

    def test_batch_directory_mode_and_strict_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "batch"
            d.mkdir()
            (d / "01_clean.pdf").write_bytes(CLEAN_PDF)
            (d / "02_clean.pdf").write_bytes(CLEAN_PDF)
            res_ok = self.run_cli(str(d), "--no-pdftotext", "--json")
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            payload = json.loads(res_ok.stdout)
            self.assertEqual(payload["summary"]["total"], 2)
            self.assertEqual(payload["summary"]["leaks_detected"], 0)
            self.assertTrue(payload["summary"]["passed"])

            res_strict = self.run_cli(str(d), "--no-pdftotext", "--strict", "--json")
            self.assertEqual(res_strict.returncode, 1)

            (d / "03_leak.pdf").write_bytes(LEAK_PDF)
            res_fail = self.run_cli(str(d), "--no-pdftotext", "--json")
            self.assertEqual(res_fail.returncode, 1)
            payload2 = json.loads(res_fail.stdout)
            self.assertEqual(payload2["summary"]["total"], 3)
            self.assertEqual(payload2["summary"]["leaks_detected"], 1)
            self.assertFalse(payload2["summary"]["passed"])


if __name__ == "__main__":
    unittest.main()
