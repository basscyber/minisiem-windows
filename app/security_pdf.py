"""Minimal table-oriented PDF generation using only the Python standard library.

The exporter uses built-in PDF Type 1 fonts and WinAnsi text encoding. This
avoids ReportLab's transitive Pillow dependency while retaining basic PDF
exports. Unsupported glyphs are replaced rather than corrupting the file.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable, Sequence

PAGE_WIDTH = 842.0   # A4 landscape, points
PAGE_HEIGHT = 595.0
MARGIN = 28.0
MAX_ROWS = 1000
MAX_COLUMNS = 20
MAX_CELL_CHARS = 512
MAX_CELL_LINES = 8


def _pdf_literal(value: object) -> str:
    text = "" if value is None else str(value)
    if len(text) > MAX_CELL_CHARS:
        text = text[:MAX_CELL_CHARS - 3] + "..."
    raw = text.encode("cp1252", errors="replace")
    out = []
    for byte in raw:
        if byte in (40, 41, 92):
            out.append("\\" + chr(byte))
        elif byte < 32 or byte > 126:
            out.append(f"\\{byte:03o}")
        else:
            out.append(chr(byte))
    return "(" + "".join(out) + ")"


def _wrap(value: object, max_chars: int) -> list[str]:
    text = "" if value is None else str(value)
    text = " ".join(text.replace("\r", " ").replace("\n", " ").split())
    truncated = len(text) > MAX_CELL_CHARS
    if truncated:
        text = text[:MAX_CELL_CHARS]
    if not text:
        return [""]
    words = text.split(" ")
    lines: list[str] = []
    current = ""
    for word in words:
        while len(word) > max_chars:
            if current:
                lines.append(current)
                current = ""
            lines.append(word[:max_chars])
            word = word[max_chars:]
        candidate = word if not current else current + " " + word
        if len(candidate) > max_chars:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    if len(lines) > MAX_CELL_LINES:
        lines = lines[:MAX_CELL_LINES]
        truncated = True
    if truncated and lines:
        lines[-1] = lines[-1][:max(0, max_chars - 3)] + "..."
    return lines or [""]


def build_table_pdf(
    title: str,
    headers: Sequence[object],
    rows: Iterable[Sequence[object]],
    *,
    generated_at: datetime | None = None,
) -> bytes:
    """Build a paginated landscape table PDF, capped at 1000 data rows."""
    safe_headers = list(headers[:MAX_COLUMNS]) or ["No columns"]
    row_iter = iter(rows)
    safe_rows: list[list[object]] = []
    for _ in range(MAX_ROWS):
        try:
            row_values = []
            for value in next(row_iter):
                if len(row_values) >= len(safe_headers):
                    break
                row_values.append(value)
            safe_rows.append(row_values)
        except StopIteration:
            break
    truncated = False
    if len(safe_rows) == MAX_ROWS:
        try:
            next(row_iter)
            truncated = True
        except StopIteration:
            pass
    columns = len(safe_headers)
    if truncated:
        safe_rows.append(["Note: output truncated to first 1000 rows"] + [""] * (columns - 1))
    table_width = PAGE_WIDTH - 2 * MARGIN
    col_width = table_width / columns
    font_size = max(4.5, min(7.0, col_width * 0.42))
    char_width = max(1.0, font_size * 0.52)
    max_chars = max(3, int((col_width - 8) / char_width))
    timestamp = generated_at or datetime.now(timezone.utc)
    timestamp_text = timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")

    pages: list[str] = []
    commands: list[str] = []
    y = PAGE_HEIGHT - MARGIN

    def text(x: float, baseline: float, value: object, *, bold: bool = False, size: float | None = None) -> None:
        font = "F2" if bold else "F1"
        actual_size = size if size is not None else font_size
        commands.append(
            f"BT /{font} {actual_size:.2f} Tf 1 0 0 1 {x:.2f} {baseline:.2f} Tm "
            f"{_pdf_literal(value)} Tj ET"
        )

    def start_page(first: bool) -> None:
        nonlocal commands, y
        commands = []
        y = PAGE_HEIGHT - MARGIN
        if first:
            text(MARGIN, y, title, bold=True, size=14)
            y -= 17
            text(MARGIN, y, f"Generated: {timestamp_text}", size=8)
            y -= 18
        draw_header()

    def draw_header() -> None:
        nonlocal y
        header_height = 18.0
        commands.append(f"0.10 0.13 0.21 rg {MARGIN:.2f} {y-header_height+3:.2f} {table_width:.2f} {header_height:.2f} re f")
        for index, heading in enumerate(safe_headers):
            cell_x = MARGIN + index * col_width + 4
            text(cell_x, y - 9, _wrap(heading, max_chars)[0], bold=True, size=font_size)
        y -= header_height

    def finish_page() -> None:
        pages.append("\n".join(commands))

    start_page(True)
    for row in safe_rows:
        values = (row + [""] * columns)[:columns]
        wrapped = [_wrap(value, max_chars) for value in values]
        line_count = max(len(lines) for lines in wrapped)
        row_height = max(13.0, line_count * (font_size + 2.0) + 4.0)
        if y - row_height < MARGIN + 16:
            finish_page()
            start_page(False)
        for index, lines in enumerate(wrapped):
            cell_x = MARGIN + index * col_width + 4
            for line_no, line in enumerate(lines):
                text(cell_x, y - font_size - 2 - line_no * (font_size + 2), line)
        commands.append(f"0.65 G {MARGIN:.2f} {y-row_height:.2f} m {PAGE_WIDTH-MARGIN:.2f} {y-row_height:.2f} l S")
        y -= row_height
    finish_page()

    objects: list[bytes] = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    page_ids = [5 + 2 * index for index in range(len(pages))]
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    for index, page_content in enumerate(pages):
        page_id = page_ids[index]
        stream_id = page_id + 1
        stream = page_content.encode("ascii")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH:.0f} {PAGE_HEIGHT:.0f}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {stream_id} 0 R >>".encode("ascii")
        )
        objects.append(b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream")

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{index} 0 obj\n".encode("ascii"))
        output.extend(obj)
        output.extend(b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(output)
