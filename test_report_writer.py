import json
import os
import tempfile
import unittest
from pathlib import Path

from report_writer import write_report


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
