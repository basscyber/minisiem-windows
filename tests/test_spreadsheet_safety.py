import unittest

from app.spreadsheet_safety import neutralize_spreadsheet_value


class SpreadsheetSafetyTests(unittest.TestCase):
    def test_formula_prefixes_are_neutralized(self):
        for value in ("=1+1", "+SUM(A1:A2)", "-2+3", "@SUM(A1:A2)"):
            with self.subTest(value=value):
                self.assertEqual(neutralize_spreadsheet_value(value), "'" + value)

    def test_leading_whitespace_and_controls_are_detected(self):
        for value in (" =1+1", "\t=1+1", "\r=1+1", "\n=1+1", "\ufeff=1+1", "\x01=1+1"):
            with self.subTest(value=repr(value)):
                self.assertEqual(neutralize_spreadsheet_value(value), "'" + value)

    def test_regular_text_is_unchanged(self):
        for value in ("normal text", " process.exe", "127.0.0.1", ""):
            with self.subTest(value=value):
                self.assertEqual(neutralize_spreadsheet_value(value), value)

    def test_non_string_values_keep_their_types(self):
        for value in (None, 0, -3, 2.5, True):
            with self.subTest(value=value):
                self.assertIs(neutralize_spreadsheet_value(value), value)

    def test_only_the_original_value_is_preserved_after_prefix(self):
        value = "  =HYPERLINK(\"https://example.invalid\",\"open\")"
        self.assertEqual(neutralize_spreadsheet_value(value), "'" + value)


if __name__ == "__main__":
    unittest.main()
