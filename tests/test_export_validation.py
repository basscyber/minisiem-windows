"""Validation tests for export query parameters; invalid filters must fail closed."""
import unittest

from flask import Flask

from app.blueprints.export import _parse_iso_datetime, _validated_export_options, export_bp


class ExportFilterValidationTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)

    def _validate(self, query, formats=None):
        with self.app.test_request_context("/export/processes/all?" + query):
            return _validated_export_options(formats or {"json", "csv", "xlsx", "pdf"})

    def test_default_format_and_missing_dates_are_accepted(self):
        with self.app.test_request_context("/export/processes/all"):
            self.assertEqual(
                _validated_export_options({"json", "csv"}),
                ("json", None, None, None),
            )

    def test_invalid_date_is_rejected_instead_of_dropped(self):
        _fmt, _start, _end, error = self._validate("start=not-a-date")
        self.assertIsNotNone(error)
        self.assertEqual(error[1], 400)
        self.assertEqual(error[0].get_json()["error"], "invalid_datetime_filter")

    def test_reversed_range_is_rejected(self):
        _fmt, _start, _end, error = self._validate(
            "start=2026-12-02T00%3A00%3A00&end=2026-12-01T00%3A00%3A00"
        )
        self.assertIsNotNone(error)
        self.assertEqual(error[1], 400)
        self.assertEqual(error[0].get_json()["error"], "start_must_not_exceed_end")

    def test_incompatible_timezone_range_is_rejected(self):
        _fmt, _start, _end, error = self._validate(
            "start=2026-12-01T00%3A00%3A00&end=2026-12-02T00%3A00%3A00%2B00%3A00"
        )
        self.assertIsNotNone(error)
        self.assertEqual(error[1], 400)
        self.assertEqual(
            error[0].get_json()["error"],
            "datetime_filters_must_use_compatible_timezones",
        )

    def test_unsupported_format_is_rejected(self):
        _fmt, _start, _end, error = self._validate("format=xml")
        self.assertIsNotNone(error)
        self.assertEqual(error[1], 400)
        self.assertEqual(error[0].get_json()["error"], "unsupported_export_format")

    def test_full_export_format_allowlist_can_be_narrower(self):
        _fmt, _start, _end, error = self._validate("format=csv", {"json", "xlsx"})
        self.assertIsNotNone(error)
        self.assertEqual(error[1], 400)

    def test_datetime_length_is_bounded(self):
        with self.assertRaises(ValueError):
            _parse_iso_datetime("2" * 65)

    def test_pid_export_rejects_values_outside_database_integer_range(self):
        app = Flask(__name__)
        app.register_blueprint(export_bp, url_prefix="/export")
        response = app.test_client().get("/export/connections/by-pid/2147483648")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "invalid_pid_filter")

    def test_file_event_export_rejects_oversized_pid_filter(self):
        app = Flask(__name__)
        app.register_blueprint(export_bp, url_prefix="/export")
        response = app.test_client().get("/export/files/events?pid=2147483648")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "invalid_pid_filter")

    def test_single_process_export_rejects_oversized_record_identifier(self):
        app = Flask(__name__)
        app.register_blueprint(export_bp, url_prefix="/export")
        response = app.test_client().get("/export/processes/2147483648")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "invalid_process_history_id")

    def test_aware_export_range_is_normalized_to_utc_naive(self):
        fmt, start, end, error = self._validate(
            "start=2026-01-01T00%3A00%3A00%2B02%3A00&end=2026-01-01T01%3A00%3A00%2B02%3A00"
        )
        self.assertIsNone(error)
        self.assertEqual(fmt, "json")
        self.assertIsNone(start.tzinfo)
        self.assertIsNone(end.tzinfo)
        self.assertEqual((start.year, start.month, start.day, start.hour), (2025, 12, 31, 22))
        self.assertEqual((end.year, end.month, end.day, end.hour), (2025, 12, 31, 23))

    def test_valid_iso_datetime_is_parsed(self):
        self.assertIsNotNone(_parse_iso_datetime("2026-12-01T10:30:00+00:00"))


if __name__ == "__main__":
    unittest.main()
