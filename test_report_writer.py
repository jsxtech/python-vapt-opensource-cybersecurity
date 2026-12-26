import json
import os
import tempfile
import unittest
from pathlib import Path

from report_writer import report_url, write_report


class ReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "report.json"

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_replace_public_file_with_private_report(self):
        self.path.write_text("old")
        self.path.chmod(0o644)
        write_report(self.path, {"results": []})
        self.assertEqual(json.loads(self.path.read_text()), {"results": []})
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_failed_serialization_preserves_previous_report(self):
        self.path.write_text("old")
        circular = []
        circular.append(circular)
        with self.assertRaises(ValueError):
            write_report(self.path, circular)
        self.assertEqual(self.path.read_text(), "old")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_symlink_cannot_overwrite_another_file(self):
        other = self.path.with_name("other")
        other.write_text("keep")
        self.path.symlink_to(other)
        with self.assertRaises(OSError):
            write_report(self.path, {})
        self.assertEqual(other.read_text(), "keep")

    def test_directory_syntax_does_not_replace_file(self):
        self.path.write_text("old")
        for suffix in ("/", "/."):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                write_report(str(self.path) + suffix, {})
            self.assertEqual(self.path.read_text(), "old")

    def test_nonfinite_numbers_preserve_previous_report(self):
        self.path.write_text("old")
        for value in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                write_report(self.path, {"value": value})
            self.assertEqual(self.path.read_text(), "old")
            self.assertEqual(list(self.path.parent.iterdir()), [self.path])


class ReportUrlTests(unittest.TestCase):
    def test_strip_sensitive_url_parts(self):
        url = "https://user:pass@[::1]:8443/path?token=secret#private"
        self.assertEqual(report_url(url), "https://[::1]:8443/path")

    def test_missing_or_malformed_url(self):
        for url in (None, "user:pass@host", "http://[bad"):
            with self.subTest(url=url):
                self.assertIsNone(report_url(url))
