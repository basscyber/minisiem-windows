import re
import unittest
from pathlib import Path

from flask import Flask

from app.blueprints.api import (
    _optional_positive_int_arg, _validated_choice_arg,
    _validated_datetime_range, _bounded_text_arg, api_bp,
)


ROOT = Path(__file__).resolve().parents[1]


class QueryBoundRegressionTests(unittest.TestCase):
    def test_positive_integer_query_filter_rejects_invalid_or_nonpositive_values(self):
        app = Flask(__name__)
        with app.test_request_context("/"):
            self.assertIsNone(_optional_positive_int_arg("pid"))
        with app.test_request_context("/?pid=42"):
            self.assertEqual(_optional_positive_int_arg("pid"), 42)
        with app.test_request_context("/?pid=2147483647"):
            self.assertEqual(_optional_positive_int_arg("pid"), 2147483647)
        for raw in ("", "not-a-number", "0", "-1", "1.5", "2147483648", "999999999999999999999999999"):
            with self.subTest(pid=raw), app.test_request_context("/?pid=" + raw):
                with self.assertRaisesRegex(ValueError, "invalid_pid_filter"):
                    _optional_positive_int_arg("pid")

    def test_choice_query_filter_rejects_unknown_values(self):
        app = Flask(__name__)
        allowed = {"read", "write", "create", "delete", "rename"}
        with app.test_request_context("/?operation=WRITE"):
            self.assertEqual(_validated_choice_arg("operation", allowed), "write")
        with app.test_request_context("/"):
            self.assertEqual(_validated_choice_arg("operation", allowed), "")
        with app.test_request_context("/?operation=unknown"):
            with self.assertRaisesRegex(ValueError, "invalid_operation_filter"):
                _validated_choice_arg("operation", allowed)

    def test_file_event_route_returns_400_for_filters_that_would_be_dropped(self):
        app = Flask(__name__)
        app.register_blueprint(api_bp, url_prefix="/api/v1")
        client = app.test_client()
        for query, error in (
            ("pid=invalid", "invalid_pid_filter"),
            ("pid=0", "invalid_pid_filter"),
            ("pid=-1", "invalid_pid_filter"),
            ("operation=unknown", "invalid_operation_filter"),
        ):
            with self.subTest(query=query):
                response = client.get("/api/v1/siem/files/events?" + query)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.get_json()["error"], error)

    def test_iso_datetime_filters_reject_invalid_ranges_and_timezones(self):
        app = Flask(__name__)
        with app.test_request_context("/?start=2026-01-01T00:00:00"):
            self.assertEqual(_validated_datetime_range()[0].year, 2026)
        with app.test_request_context("/?start=bad-date"):
            with self.assertRaisesRegex(ValueError, "invalid_datetime_filter"):
                _validated_datetime_range()
        with app.test_request_context("/?start=2026-02-01&end=2026-01-01"):
            with self.assertRaisesRegex(ValueError, "start_must_not_exceed_end"):
                _validated_datetime_range()
        with app.test_request_context("/?start=2026-01-01&end=2026-01-02T00:00:00%2B00:00"):
            with self.assertRaisesRegex(ValueError, "datetime_filters_must_use_compatible_timezones"):
                _validated_datetime_range()

    def test_aware_datetime_filters_are_normalized_to_utc_naive(self):
        app = Flask(__name__)
        with app.test_request_context(
            "/?start=2026-01-01T00:00:00%2B02:00&end=2026-01-01T01:00:00%2B02:00"
        ):
            start, end = _validated_datetime_range()
        self.assertIsNone(start.tzinfo)
        self.assertIsNone(end.tzinfo)
        self.assertEqual((start.year, start.month, start.day, start.hour), (2025, 12, 31, 22))
        self.assertEqual((end.year, end.month, end.day, end.hour), (2025, 12, 31, 23))

    def test_text_filters_are_length_bounded(self):
        app = Flask(__name__)
        with app.test_request_context("/?process_name=short"):
            self.assertEqual(_bounded_text_arg("process_name"), "short")
        with app.test_request_context("/?process_name=" + ("x" * 257)):
            with self.assertRaisesRegex(ValueError, "process_name_filter_too_long"):
                _bounded_text_arg("process_name")

    def test_list_routes_reject_invalid_filters_before_querying_database(self):
        app = Flask(__name__)
        app.register_blueprint(api_bp, url_prefix="/api/v1")
        client = app.test_client()
        cases = (
            ("/api/v1/siem/processes/list?pid=invalid", "invalid_pid_filter"),
            ("/api/v1/siem/processes/list?pid=0", "invalid_pid_filter"),
            ("/api/v1/siem/processes/list?status=unknown", "invalid_status_filter"),
            ("/api/v1/siem/processes/list?start=bad-date", "invalid_datetime_filter"),
            ("/api/v1/siem/processes/list?start=2026-02-01&end=2026-01-01", "start_must_not_exceed_end"),
            ("/api/v1/siem/files/list?pid=invalid", "invalid_pid_filter"),
            ("/api/v1/siem/files/list?operation=unknown", "invalid_operation_filter"),
            ("/api/v1/siem/files/list?end=bad-date", "invalid_datetime_filter"),
        )
        for path, error in cases:
            with self.subTest(path=path):
                response = client.get(path)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.get_json()["error"], error)

    def test_process_history_active_only_rejects_unknown_boolean(self):
        app = Flask(__name__)
        app.register_blueprint(api_bp, url_prefix="/api/v1")
        response = app.test_client().get(
            "/api/v1/siem/processes/history?active_only=sometimes"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "invalid_active_only_filter")

    def test_siem_path_identifiers_reject_database_integer_overflow(self):
        app = Flask(__name__)
        app.register_blueprint(api_bp, url_prefix="/api/v1")
        client = app.test_client()
        paths = (
            "/api/v1/siem/correlation/2147483648",
            "/api/v1/siem/processes/2147483648/connections",
            "/api/v1/siem/processes/2147483648/details",
            "/api/v1/siem/files/2147483648/details",
        )
        for path in paths:
            with self.subTest(path=path):
                response = client.get(path)
                self.assertEqual(response.status_code, 400)

    def test_pid_correlation_bounds_history_connections_and_file_events(self):
        source = (ROOT / "app" / "blueprints" / "api.py").read_text(encoding="utf-8")
        match = re.search(
            r"def siem_correlation_by_pid\(pid\):(.*?)(?=\n@api_bp\.route|\Z)",
            source,
            re.S,
        )
        self.assertIsNotNone(match)
        body = match.group(1)
        self.assertIsNotNone(re.search(r"ProcessHistory\.query.*?\.limit\(500\)\.all\(\)", body, re.S))
        self.assertIsNotNone(re.search(r"ProcessConnection\.query.*?\.limit\(500\)\.all\(\)", body, re.S))
        self.assertIsNotNone(re.search(r"FileEvent\.query.*?\.limit\(500\)\.all\(\)", body, re.S))

    def test_process_detail_connection_rows_are_bounded(self):
        source = (ROOT / "app" / "blueprints" / "api.py").read_text(encoding="utf-8")
        match = re.search(
            r"def siem_process_details\(process_history_id\):(.*?)(?=\n@api_bp\.route|\Z)",
            source,
            re.S,
        )
        self.assertIsNotNone(match)
        self.assertIn(".limit(500).all()", match.group(1))

    def test_pid_connection_export_bounds_history_and_connection_rows(self):
        source = (ROOT / "app" / "blueprints" / "export.py").read_text(encoding="utf-8")
        match = re.search(
            r"def export_connections_by_pid\(pid\):(.*?)(?=\n@export_bp\.route|\Z)",
            source,
            re.S,
        )
        self.assertIsNotNone(match)
        body = match.group(1)
        self.assertGreaterEqual(body.count(".limit(MAX_EXPORT_ROWS).all()"), 2)

    def test_reports_do_not_load_unused_full_network_snapshot(self):
        source = (ROOT / "app" / "blueprints" / "reports.py").read_text(encoding="utf-8")
        match = re.search(r"def _get_snapshot\(\):(.*?)(?=\n#|\Z)", source, re.S)
        self.assertIsNotNone(match)
        self.assertNotIn("get_network_data", match.group(1))
        self.assertIn("get_processes()[:50]", match.group(1))
        self.assertIn("get_alerts(100)", match.group(1))


if __name__ == "__main__":
    unittest.main()
