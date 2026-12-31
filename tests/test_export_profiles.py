"""Tests for privacy-aware export profiles and response size budgets."""
import unittest

from flask import Flask

from app.blueprints.export import _validated_export_profile, _rows_to_csv_response
from app.blueprints.reports import reports_bp
from app.export_profiles import (
    MAX_EXPORT_CELL_CHARS,
    MAX_EXPORT_RESPONSE_BYTES,
    ExportLimitExceeded,
    apply_export_profile,
    apply_export_row_profile,
    encode_json_with_budget,
    enforce_export_budget,
    validate_export_profile,
)


class ExportProfileTests(unittest.TestCase):
    def test_forensic_profile_is_the_default_and_preserves_values(self):
        record = {"username": "alice", "file_path": "C:/private/report.txt"}
        self.assertEqual(validate_export_profile(None), "forensic")
        self.assertIs(apply_export_profile(record), record)

    def test_redacted_profile_removes_direct_identifiers_recursively(self):
        record = {
            "process": {"username": "alice", "pid": 123, "process_name": "python.exe"},
            "connections": [{"remote_ip": "192.0.2.10", "remote_port": 443}],
            "file_events": [{
                "file_path": "C:/private/secret.txt",
                "user": "alice",
                "hash_before": "a" * 64,
                "hash_after": "b" * 64,
                "operation": "write",
            }],
            "alerts": [{"description": "host-specific details", "severity": "high"}],
        }
        redacted = apply_export_profile(record, "redacted")
        self.assertEqual(redacted["process"]["username"], "[REDACTED]")
        self.assertEqual(redacted["process"]["pid"], 123)
        self.assertEqual(redacted["process"]["process_name"], "python.exe")
        self.assertEqual(redacted["connections"][0]["remote_ip"], "[REDACTED]")
        self.assertEqual(redacted["file_events"][0]["file_path"], "[REDACTED]")
        self.assertEqual(redacted["file_events"][0]["hash_before"], "[REDACTED]")
        self.assertEqual(redacted["alerts"][0]["description"], "[REDACTED]")
        self.assertEqual(record["process"]["username"], "alice")

    def test_csv_and_xlsx_header_names_are_normalized_for_redaction(self):
        headers = ["PID", "Remote IP", "User", "Path", "HashBefore", "HashAfter"]
        rows = [[123, "192.0.2.10", "alice", "C:/secret", "abc", "def"]]
        redacted = apply_export_row_profile(headers, rows, "redacted")
        self.assertEqual(redacted, [[123, "[REDACTED]", "[REDACTED]",
                                     "[REDACTED]", "[REDACTED]", "[REDACTED]"]])
        self.assertEqual(rows[0][1], "192.0.2.10")

    def test_unknown_profile_is_rejected(self):
        self.assertIsNone(validate_export_profile("public"))
        self.assertIsNone(validate_export_profile(" "))
        self.assertEqual(validate_export_profile("REDACTED"), "redacted")

    def test_single_field_character_limit_is_enforced(self):
        with self.assertRaises(ExportLimitExceeded):
            enforce_export_budget({"description": "x" * (MAX_EXPORT_CELL_CHARS + 1)})

    def test_aggregate_response_budget_is_enforced(self):
        repeated = "x" * 8000
        with self.assertRaises(ExportLimitExceeded):
            enforce_export_budget([repeated for _ in range(600)])

    def test_json_encoding_is_bounded_and_utf8_safe(self):
        payload = {"name": "telemetría", "data": [{"user": "[REDACTED]"}]}
        encoded = encode_json_with_budget(payload)
        self.assertIn("telemetría".encode("utf-8"), encoded)
        self.assertLessEqual(len(encoded), MAX_EXPORT_RESPONSE_BYTES)

    def test_export_blueprint_profile_validation_rejects_unknown_value(self):
        app = Flask(__name__)
        with app.test_request_context("/export/processes/all?profile=shareable"):
            profile, error = _validated_export_profile()
        self.assertIsNone(profile)
        self.assertEqual(error[1], 400)
        self.assertEqual(error[0].get_json()["error"], "invalid_export_profile")

    def test_csv_response_rejects_oversized_cell_with_http_413(self):
        app = Flask(__name__)
        with app.test_request_context("/export/processes/all"):
            response = _rows_to_csv_response(
                ["Value"], ["x" * (MAX_EXPORT_CELL_CHARS + 1)], "test.csv"
            )
        self.assertEqual(response[1], 413)
        self.assertEqual(response[0].get_json()["error"], "export_too_large")

    def test_reports_reject_unknown_profile_before_reading_snapshot(self):
        app = Flask(__name__)
        app.register_blueprint(reports_bp, url_prefix="/reports")
        response = app.test_client().get("/reports/csv/system?profile=unknown")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["error"], "invalid_export_profile")

    def test_redacted_profile_is_minimization_not_anonymization(self):
        result = apply_export_profile(
            {"pid": 321, "process_name": "agent.exe", "username": "alice"},
            "redacted",
        )
        self.assertEqual(result["pid"], 321)
        self.assertEqual(result["process_name"], "agent.exe")
        self.assertEqual(result["username"], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
