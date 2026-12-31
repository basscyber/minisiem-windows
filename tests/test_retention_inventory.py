import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from scripts.inspect_retention import inspect_retention


class RetentionInventoryTests(unittest.TestCase):
    def test_reports_cleanup_candidates_without_modifying_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "mini-siem.db"
            with closing(sqlite3.connect(db_path)) as db:
                db.execute("CREATE TABLE process_history (id INTEGER PRIMARY KEY, start_time TEXT, is_active INTEGER)")
                db.execute("INSERT INTO process_history(start_time, is_active) VALUES (?, ?)", ("2026-01-01 00:00:00", 0))
                db.execute("INSERT INTO process_history(start_time, is_active) VALUES (?, ?)", ("2026-01-01 00:00:00", 1))
                db.execute("INSERT INTO process_history(start_time, is_active) VALUES (?, ?)", ("2026-12-01 00:00:00", 0))
                db.execute("CREATE TABLE process_connections (id INTEGER PRIMARY KEY, process_history_id INTEGER, last_seen TEXT)")
                db.execute("INSERT INTO process_connections(process_history_id, last_seen) VALUES (?, ?)", (1, "2026-12-20 00:00:00"))
                db.execute("INSERT INTO process_connections(process_history_id, last_seen) VALUES (?, ?)", (2, "2026-01-02 00:00:00"))
                db.execute("CREATE TABLE file_events (id INTEGER PRIMARY KEY, timestamp TEXT)")
                db.execute("INSERT INTO file_events(timestamp) VALUES (?)", ("2026-01-01 00:00:00",))
                db.execute("INSERT INTO file_events(timestamp) VALUES (?)", ("2026-12-01 00:00:00",))
                db.commit()

            before = db_path.read_bytes()
            report = inspect_retention(
                db_path,
                90,
                now=datetime(2026, 12, 28, tzinfo=timezone.utc),
            )
            after = db_path.read_bytes()

            self.assertEqual(before, after)
            self.assertTrue(report["matches_current_cleanup_predicates"])
            self.assertFalse(report["deletion_performed"])
            processes = next(item for item in report["tables"] if item["table"] == "process_history")
            connections = next(item for item in report["tables"] if item["table"] == "process_connections")
            files = next(item for item in report["tables"] if item["table"] == "file_events")
            self.assertEqual(processes["eligible_rows"], 1)
            self.assertEqual(processes["total_rows"], 3)
            self.assertEqual(connections["eligible_rows"], 1)
            self.assertEqual(connections["total_rows"], 2)
            self.assertEqual(files["eligible_rows"], 1)
            self.assertEqual(files["total_rows"], 2)

    def test_skips_missing_tables_without_failing(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "empty.db"
            sqlite3.connect(db_path).close()
            report = inspect_retention(db_path, 90)
            self.assertTrue(all(item["status"] in {"table_missing", "required_table_missing"} for item in report["tables"]))

    def test_invalid_retention_window_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "empty.db"
            sqlite3.connect(db_path).close()
            with self.assertRaises(ValueError):
                inspect_retention(db_path, 0)


if __name__ == "__main__":
    unittest.main()
