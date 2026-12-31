"""Tests for CSV/XLSX formula neutralization at row-writing boundaries."""
import csv
import io
import unittest

from app.security_exports import (
    append_safe_xlsx_rows,
    neutralize_row,
    write_safe_csv_rows,
)


class FakeWorksheet:
    def __init__(self):
        self.rows = []

    def append(self, row):
        self.rows.append(row)


class SecurityExportTests(unittest.TestCase):
    def test_neutralize_row_preserves_non_string_types(self):
        self.assertEqual(
            neutralize_row(["=1+1", 12, -4.5, None, "  @SUM(A1:A2)"]),
            ["'=1+1", 12, -4.5, None, "'  @SUM(A1:A2)"],
        )

    def test_csv_writer_neutralizes_formula_cells(self):
        output = io.StringIO()
        writer = csv.writer(output)
        write_safe_csv_rows(writer, [["=HYPERLINK(\"https://evil\")", "normal", 10]])
        output.seek(0)
        row = next(csv.reader(output))
        self.assertEqual(row, ["'=HYPERLINK(\"https://evil\")", "normal", "10"])

    def test_xlsx_writer_appends_neutralized_values(self):
        worksheet = FakeWorksheet()
        append_safe_xlsx_rows(worksheet, [["+cmd|' /C calc'!A0", "safe", 7]])
        self.assertEqual(
            worksheet.rows,
            [["'+cmd|' /C calc'!A0", "safe", 7]],
        )


if __name__ == "__main__":
    unittest.main()
