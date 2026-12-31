"""Safe row-writing helpers for CSV and XLSX exports."""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

from app.spreadsheet_safety import neutralize_spreadsheet_value


def neutralize_row(values: Iterable[Any]) -> list[Any]:
    """Neutralize every cell while preserving non-string data types."""
    return [neutralize_spreadsheet_value(value) for value in values]


def write_safe_csv_rows(writer, rows: Iterable[Sequence[Any]]) -> None:
    """Write CSV rows after neutralizing spreadsheet formula prefixes."""
    for row in rows:
        writer.writerow(neutralize_row(row))


def append_safe_xlsx_rows(worksheet, rows: Iterable[Sequence[Any]]) -> None:
    """Append XLSX rows as literal text where a cell could be a formula."""
    for row in rows:
        worksheet.append(neutralize_row(row))


class SafeCSVWriter:
    """Drop-in writerow adapter that neutralizes every cell."""
    def __init__(self, writer) -> None:
        self._writer = writer

    def writerow(self, row) -> None:
        write_safe_csv_rows(self._writer, [row])
