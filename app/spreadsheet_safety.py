"""Spreadsheet export safety helpers.

Apply to every untrusted text cell before CSV or XLSX serialization.
This does not replace output encoding or authorization at export endpoints.
"""
from __future__ import annotations

import unicodedata

_FORMULA_PREFIXES = ("=", "+", "-", "@")


def neutralize_spreadsheet_value(value):
    """Prefix formula-like text with an apostrophe; preserve non-string types.

    Leading whitespace/control characters and a UTF-8 BOM are ignored only
    for detection. The original string is retained after the protective prefix.
    """
    if not isinstance(value, str):
        return value
    index = 0
    while index < len(value):
        char = value[index]
        if char.isspace() or unicodedata.category(char).startswith("C"):
            index += 1
            continue
        break
    probe = value[index:]
    if probe.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value
