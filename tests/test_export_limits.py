import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ExportBoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.export_source = (ROOT / "app" / "blueprints" / "export.py").read_text(encoding="utf-8")
        cls.reports_source = (ROOT / "app" / "blueprints" / "reports.py").read_text(encoding="utf-8")

    def test_export_row_and_filter_budgets_are_explicit(self):
        self.assertIn("MAX_EXPORT_ROWS = 5000", self.export_source)
        self.assertIn("MAX_EXPORT_FILTER_LENGTH = 200", self.export_source)

    def test_process_connection_exports_are_bounded(self):
        self.assertGreaterEqual(
            self.export_source.count(".order_by(ProcessConnection.last_seen.desc()).limit(MAX_EXPORT_ROWS).all()"),
            2,
        )

    def test_pid_history_lookup_is_bounded(self):
        self.assertIn(
            ".order_by(ProcessHistory.start_time.desc()).limit(MAX_EXPORT_ROWS).all()",
            self.export_source,
        )

    def test_file_event_filter_and_query_are_bounded(self):
        self.assertIn('path_contains = request.args.get("path_contains", "").strip()', self.export_source)
        self.assertIn("if len(path_contains) > MAX_EXPORT_FILTER_LENGTH", self.export_source)
        self.assertIn('return jsonify({"error": "path_filter_too_long"}), 400', self.export_source)
        self.assertIn(".order_by(FileEvent.timestamp.desc()).limit(MAX_EXPORT_ROWS).all()", self.export_source)

    def test_reports_do_not_collect_unused_network_snapshot(self):
        self.assertNotIn('"network": shared_state.get_network_data()', self.reports_source)


if __name__ == "__main__":
    unittest.main()
