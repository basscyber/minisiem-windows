import unittest
from pathlib import Path

from scripts.audit_python_licenses import (
    _classify,
    normalize_name,
    parse_lock_text,
)


class PythonLicenseAuditTests(unittest.TestCase):
    def test_normalize_name_uses_pep_503_separators(self):
        self.assertEqual(normalize_name("Flask_SQLAlchemy"), "flask-sqlalchemy")
        self.assertEqual(normalize_name("jaraco.context"), "jaraco-context")

    def test_parse_lock_extracts_exact_pins_and_ignores_hash_lines(self):
        lock = """\
flask==3.1.3 \\
    --hash=sha256:aaaaaaaa
Flask-SocketIO==5.7.0 \\
    --hash=sha256:bbbbbbbb
"""
        self.assertEqual(
            parse_lock_text(lock),
            [("flask", "3.1.3"), ("Flask-SocketIO", "5.7.0")],
        )

    def test_parse_lock_rejects_duplicate_normalized_names(self):
        with self.assertRaises(ValueError):
            parse_lock_text("Flask==3.1.3\nflask_sqlalchemy==3.1.1\nFLASK.SQLALCHEMY==3.1.1\n")

    def test_reviewed_wheel_license_texts_are_retained(self):
        root = Path(__file__).resolve().parents[1]
        required = {
            "blinker-1.9.0-MIT.txt": "Copyright 2010 Jason Kirtland",
            "flask-socketio-5.7.0-MIT.txt": "Copyright (c) 2014 Miguel Grinberg",
            "pallets-BSD-3-Clause.txt": "Copyright 2010 Pallets",
            "h11-0.16.0-MIT.txt": "Nathaniel J. Smith",
            "itsdangerous-2.2.0-BSD-3-Clause.txt": "Copyright 2011 Pallets",
            "jaraco-classes-3.4.0-MIT.txt": "Permission is hereby granted",
            "jinja2-3.1.6-BSD-3-Clause.txt": "Copyright 2007 Pallets",
            "openpyxl-et-xmlfile-MIT.txt": "Copyright (c) 2010 openpyxl",
            "psutil-7.2.2-BSD-3-Clause.txt": "BSD 3-Clause License",
            "python-engineio-socketio-MIT.txt": "Copyright (c) 2015 Miguel Grinberg",
            "pywin32-ctypes-0.2.3-BSD-3-Clause.txt": "Copyright (c) 2014, Enthought, Inc.",
            "et-xmlfile-2.0.0-Python-License.txt": "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2",
        }
        license_dir = root / "licenses" / "python"
        for filename, marker in required.items():
            with self.subTest(filename=filename):
                text = (license_dir / filename).read_text(encoding="utf-8")
                self.assertIn(marker, text)

    def test_project_license_is_mit_and_documented(self):
        root = Path(__file__).resolve().parents[1]
        text = (root / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License\n\nCopyright (c) 2026 basscyber\n"))
        self.assertIn("Permission is hereby granted, free of charge", text)
        self.assertIn('THE SOFTWARE IS PROVIDED "AS IS"', text)
        # The staging repository has README_PUBLIC.md; the snapshot renames it.
        readme = root / "README_PUBLIC.md"
        if not readme.exists():
            readme = root / "README.md"
        self.assertIn("[MIT License](LICENSE)", readme.read_text(encoding="utf-8"))

    def test_python_license_file_index_records_distribution_hashes(self):
        root = Path(__file__).resolve().parents[1]
        index = (root / "licenses" / "python" / "LICENSE_FILE_INDEX.md").read_text(encoding="utf-8")
        self.assertIn("9eb73a1f38597a4aa17025d2ae1be3839624c795e985d4f0e9769ce29faca467", index)
        self.assertIn("4ccdaaebc0f44b83720ec0399bb7ab329adce067dd62f73c5535a2dc05628ab2", index)
        self.assertIn("dfa83b3e2709adfcdb838d9ad55823ca674abb780e60563d9dd9544ccbf785e9", index)

    def test_evidence_classification_does_not_claim_approval(self):
        self.assertEqual(
            _classify("MIT", None, [], []),
            "SPDX expression in metadata",
        )
        self.assertIn(
            "manual review",
            _classify(None, None, [], []),
        )


if __name__ == "__main__":
    unittest.main()
