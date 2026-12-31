import unittest
from datetime import datetime, timezone

from app.security_pdf import MAX_CELL_CHARS, MAX_CELL_LINES, MAX_COLUMNS, _wrap, build_table_pdf


class SecurityPdfTests(unittest.TestCase):
    def test_generates_valid_pdf_structure_and_escapes_literals(self):
        pdf = build_table_pdf(
            "Alert (test) \\ report",
            ["Name", "Description"],
            [["worker", "safe ) ( \\ payload"], ["proceso", "Conexión caída"]],
            generated_at=datetime(2026, 12, 28, tzinfo=timezone.utc),
        )
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"/Type /Catalog", pdf)
        self.assertIn(b"/Type /Pages", pdf)
        self.assertIn(b"startxref", pdf)
        self.assertTrue(pdf.rstrip().endswith(b"%%EOF"))
        self.assertIn(b"\\(test\\)", pdf)
        self.assertIn(b"\\\\ report", pdf)

    def test_long_report_is_paginated_and_repeats_table_header(self):
        rows = [[f"process-{i}", "description"] for i in range(400)]
        pdf = build_table_pdf("Long report", ["Process", "Description"], rows)
        self.assertGreaterEqual(pdf.count(b"/Type /Page /Parent"), 2)
        self.assertGreaterEqual(pdf.count(b"(Process) Tj"), 2)

    def test_cells_and_columns_are_bounded(self):
        lines = _wrap("x" * 100000, 3)
        self.assertLessEqual(len(lines), MAX_CELL_LINES)
        self.assertLessEqual(sum(len(line) for line in lines), MAX_CELL_CHARS)
        pdf = build_table_pdf(
            "bounded",
            [f"column-{index}" for index in range(MAX_COLUMNS + 5)],
            [["x" * 100000 for _ in range(MAX_COLUMNS + 5)]],
        )
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertLess(len(pdf), 100000)

    def test_report_is_capped_and_notes_truncation(self):
        rows = [[str(i)] for i in range(1002)]
        pdf = build_table_pdf("Capped report", ["ID"], rows)
        self.assertIn(b"Note: output truncated to first 1000 rows", pdf)


if __name__ == "__main__":
    unittest.main()
