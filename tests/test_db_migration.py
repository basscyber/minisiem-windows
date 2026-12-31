import io
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from contextlib import closing
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts.migrate_legacy_db import inspect_database, main, migrate_database


class LegacyDatabaseMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="mini-siem-db-migration-")
        self.root = Path(self.temp.name)
        self.source = self.root / "legacy.db"
        with closing(sqlite3.connect(self.source)) as connection:
            connection.execute("CREATE TABLE sample (id INTEGER PRIMARY KEY, value TEXT)")
            connection.execute("INSERT INTO sample(value) VALUES ('preserve me')")
            connection.execute("PRAGMA user_version=7")
            connection.commit()

    def tearDown(self):
        self.temp.cleanup()

    def test_cli_default_is_side_effect_free_dry_run(self):
        local_app_data = self.root / "LocalAppData"
        output = io.StringIO()
        with patch.dict(os.environ, {"LOCALAPPDATA": str(local_app_data)}):
            with patch.object(sys, "argv", ["migrate_legacy_db.py", str(self.source)]):
                with redirect_stdout(output):
                    self.assertEqual(main(), 0)
        self.assertFalse(local_app_data.exists())
        self.assertIn("DRY RUN ONLY", output.getvalue())

    def test_inspect_is_read_only(self):
        before = self.source.read_bytes()
        info = inspect_database(self.source)
        self.assertEqual(info["integrity"], "ok")
        self.assertEqual(info["user_version"], 7)
        self.assertIn("sample", info["tables"])
        self.assertEqual(self.source.read_bytes(), before)

    def test_migration_copies_consistent_snapshot_and_preserves_source(self):
        source_bytes = self.source.read_bytes()
        destination = self.root / "new" / "lsmon.db"
        migrated, backup = migrate_database(self.source, destination)
        self.assertEqual(migrated, destination.resolve())
        self.assertIsNone(backup)
        self.assertTrue(self.source.exists())
        self.assertEqual(self.source.read_bytes(), source_bytes)
        with closing(sqlite3.connect(destination)) as connection:
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 7)
            self.assertEqual(
                connection.execute("SELECT value FROM sample").fetchone()[0],
                "preserve me",
            )

    def test_existing_destination_is_not_overwritten_by_default(self):
        destination = self.root / "new.db"
        with closing(sqlite3.connect(destination)) as connection:
            connection.execute("CREATE TABLE existing (value TEXT)")
            connection.commit()
        with self.assertRaises(FileExistsError):
            migrate_database(self.source, destination)
        with closing(sqlite3.connect(destination)) as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='existing'"
                ).fetchone()[0],
                "existing",
            )

    def test_overwrite_creates_backup_and_preserves_old_destination(self):
        destination = self.root / "new.db"
        with closing(sqlite3.connect(destination)) as connection:
            connection.execute("CREATE TABLE old_data (value TEXT)")
            connection.execute("INSERT INTO old_data VALUES ('keep backup')")
            connection.commit()
        migrated, backup = migrate_database(self.source, destination, overwrite=True)
        self.assertEqual(migrated, destination.resolve())
        self.assertIsNotNone(backup)
        self.assertTrue(backup.exists())
        with closing(sqlite3.connect(backup)) as connection:
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(
                connection.execute("SELECT value FROM old_data").fetchone()[0],
                "keep backup",
            )
        with closing(sqlite3.connect(destination)) as connection:
            self.assertEqual(
                connection.execute("SELECT value FROM sample").fetchone()[0],
                "preserve me",
            )

    def test_overwrite_rejects_dangling_backup_symlink(self):
        destination = self.root / "existing.db"
        with closing(sqlite3.connect(destination)) as connection:
            connection.execute("CREATE TABLE old_data (value TEXT)")
            connection.execute("INSERT INTO old_data VALUES ('preserve original')")
            connection.commit()

        backup_path = destination.with_name(
            destination.name + ".bak-20261229T123456Z"
        )
        victim = self.root / "backup-symlink-target.db"
        try:
            backup_path.symlink_to(victim)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")

        with patch("scripts.migrate_legacy_db.datetime") as fake_datetime:
            fake_datetime.now.return_value = datetime(
                2026, 12, 29, 12, 34, 56, tzinfo=timezone.utc
            )
            with self.assertRaises(FileExistsError):
                migrate_database(self.source, destination, overwrite=True)

        self.assertTrue(backup_path.is_symlink())
        self.assertFalse(victim.exists())
        with closing(sqlite3.connect(destination)) as connection:
            self.assertEqual(
                connection.execute("SELECT value FROM old_data").fetchone()[0],
                "preserve original",
            )

    def test_dangling_fixed_name_symlink_is_not_followed(self):
        destination = self.root / "new.db"
        legacy_temp_link = destination.with_name(destination.name + ".migrating")
        victim = self.root / "unexpected-target.db"
        try:
            legacy_temp_link.symlink_to(victim)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")

        migrated, backup = migrate_database(self.source, destination)
        self.assertEqual(migrated, destination.resolve())
        self.assertIsNone(backup)
        self.assertTrue(legacy_temp_link.is_symlink())
        self.assertFalse(victim.exists())
        self.assertTrue(destination.exists())

    def test_corrupt_source_is_rejected_without_creating_destination(self):
        corrupt = self.root / "corrupt.db"
        corrupt.write_bytes(b"not a sqlite database")
        destination = self.root / "should-not-exist.db"
        with self.assertRaises(sqlite3.DatabaseError):
            migrate_database(corrupt, destination)
        self.assertFalse(destination.exists())
        self.assertFalse(destination.with_name(destination.name + ".migrating").exists())


if __name__ == "__main__":
    unittest.main()
