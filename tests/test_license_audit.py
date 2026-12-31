import unittest
from pathlib import Path

from scripts.audit_python_licenses import (
    _classify,
    normalize_name,
    parse_lock_text,
)


ROOT = Path(__file__).resolve().parents[1]
UPDATE_HINT = "Update licenses/ from the CI license artifacts; see 'Updating this inventory'."


def _locked(filename):
    text = (ROOT / filename).read_text(encoding="utf-8")
    return {normalize_name(name): version for name, version in parse_lock_text(text)}


def _table_rows(path, heading):
    """Return the body cells of the first table below a level-two heading."""
    section = path.read_text(encoding="utf-8").split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in section.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines[2:]]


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
            "flask-socketio-MIT.txt": "Copyright (c) 2014 Miguel Grinberg",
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

    def test_inventory_lists_exactly_the_locked_versions(self):
        inventory = ROOT / "licenses" / "PYTHON_DEPENDENCY_AUDIT.md"
        shared = _table_rows(inventory, "Shared runtime packages")
        specific = _table_rows(inventory, "Platform-specific packages")
        totals = {row[0]: int(row[1]) for row in _table_rows(inventory, "Environment results")}
        for platform, lock in (("Linux", "requirements-lock.txt"), ("Windows", "requirements-lock-windows.txt")):
            with self.subTest(platform=platform):
                rows = [row[:2] for row in shared] + [row[1:3] for row in specific if row[0] == platform]
                documented = {normalize_name(name): version for name, version in rows}
                self.assertEqual(len(documented), len(rows), "a package is listed twice")
                self.assertEqual(documented, _locked(lock), UPDATE_HINT)
                self.assertEqual(totals[platform], len(rows), UPDATE_HINT)

    def test_license_file_index_matches_the_locked_versions(self):
        index = ROOT / "licenses" / "python" / "LICENSE_FILE_INDEX.md"
        locked = {**_locked("requirements-lock.txt"), **_locked("requirements-lock-windows.txt")}
        rows = (_table_rows(index, "Legacy License field or classifier-only packages")
                + _table_rows(index, "SPDX packages with a retained license text"))
        self.assertGreater(len(rows), 10)
        for name, version, _evidence, wheel_file, _digest in rows:
            with self.subTest(package=name):
                self.assertEqual(version, locked.get(normalize_name(name)), UPDATE_HINT)
                if wheel_file != "None":
                    self.assertIn(f"-{version}.dist-info/", wheel_file, UPDATE_HINT)

    def test_license_file_index_lists_every_retained_text(self):
        index = ROOT / "licenses" / "python" / "LICENSE_FILE_INDEX.md"
        listed = {row[0].strip("`") for row in _table_rows(index, "Text files retained in this repository")}
        self.assertEqual(listed, {path.name for path in index.parent.glob("*.txt")})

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
