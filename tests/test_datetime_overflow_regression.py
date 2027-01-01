"""Regression tests for F-01: extreme datetimes with offsets must fail closed.

Before the fix, converting year 1 at +14:00 (or year 9999 at -14:00) to UTC
raised OverflowError, which was not caught and produced an HTTP 500 with a
traceback in the application log.
"""
import logging
import unittest

from flask import Flask

from app.blueprints import api as api_module
from app.blueprints import export as export_module

EXTREME_OFFSET_CASES = [
    ("0001-01-01T00:00:00+14:00", None),
    ("9999-12-31T23:59:59-14:00", None),
]
VALID_EXTREME_CASES = [
    "0001-01-01T00:00:00-14:00",  # converts to year 1 14:00 UTC: representable
    "9999-12-31T23:59:59+00:00",
    "0001-01-01T00:00:00",        # naive: no conversion performed
]


class ExportDatetimeOverflowTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)

    def _validate(self, query):
        with self.app.test_request_context("/export/processes/all?" + query):
            return export_module._validated_export_options({"json", "csv"})

    def test_extreme_offset_start_or_end_returns_400_not_exception(self):
        for raw, _ in EXTREME_OFFSET_CASES:
            for param in ("start", "end"):
                with self.subTest(raw=raw, param=param):
                    query = f"{param}={raw.replace('+', '%2B')}"
                    _fmt, _start, _end, error = self._validate(query)
                    self.assertIsNotNone(error)
                    response, status = error
                    self.assertEqual(status, 400)
                    self.assertEqual(response.get_json(), {"error": "invalid_datetime_filter"})

    def test_extreme_offset_range_pair_returns_400(self):
        query = "start=0001-01-01T00%3A00%3A00%2B14%3A00&end=0001-01-02T00%3A00%3A00%2B14%3A00"
        _fmt, _start, _end, error = self._validate(query)
        self.assertEqual(error[1], 400)

    def test_representable_extreme_values_are_still_accepted(self):
        for raw in VALID_EXTREME_CASES:
            with self.subTest(raw=raw):
                query = f"start={raw.replace('+', '%2B')}"
                _fmt, start, _end, error = self._validate(query)
                self.assertIsNone(error)
                self.assertIsNotNone(start)

    def test_invalid_extreme_rejection_does_not_log_internal_details(self):
        with self.assertNoLogs(level=logging.WARNING):
            self._validate("start=0001-01-01T00%3A00%3A00%2B14%3A00")


class ApiDatetimeOverflowTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)

    def _range(self, query):
        with self.app.test_request_context("/api/v1/siem/processes/list?" + query):
            return api_module._validated_datetime_range()

    def test_extreme_offset_raises_only_the_fixed_validation_error(self):
        for query in (
            "start=0001-01-01T00%3A00%3A00%2B14%3A00",
            "end=9999-12-31T23%3A59%3A59-14%3A00",
        ):
            with self.subTest(query=query):
                with self.assertRaises(ValueError) as ctx:
                    self._range(query)
                self.assertEqual(str(ctx.exception), "invalid_datetime_filter")
                self.assertIsNone(ctx.exception.__cause__)

    def test_representable_extreme_values_are_still_normalized(self):
        start, end = self._range(
            "start=0001-01-01T00%3A00%3A00-14%3A00&end=9999-12-31T23%3A59%3A59%2B00%3A00"
        )
        self.assertIsNone(start.tzinfo)
        self.assertEqual((start.year, start.month, start.day, start.hour), (1, 1, 1, 14))
        self.assertEqual(end.year, 9999)

    def test_invalid_extreme_rejection_does_not_log_internal_details(self):
        with self.assertNoLogs(level=logging.WARNING):
            with self.assertRaises(ValueError):
                self._range("start=0001-01-01T00%3A00%3A00%2B14%3A00")


if __name__ == "__main__":
    unittest.main()
