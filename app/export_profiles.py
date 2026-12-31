"""Privacy profiles and conservative size budgets for telemetry exports.

The redacted profile removes direct host/user/path/network identifiers. It is
data minimization, not anonymization: process names, PIDs, timestamps and
traffic volumes can still be identifying when correlated with other data.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Sequence

MAX_EXPORT_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_EXPORT_CELL_CHARS = 16 * 1024
REDACTED = "[REDACTED]"
PROFILES = frozenset({"forensic", "redacted"})

_SENSITIVE_KEYS = frozenset({
    "username", "user", "remote_ip", "source_ip", "ip_address",
    "file_path", "path", "hash_before", "hash_after", "hostname",
    "description", "message", "note",
})
_SENSITIVE_HEADERS = frozenset({
    "user", "username", "remoteip", "sourceip", "ipaddress",
    "filepath", "path", "hashbefore", "hashafter", "hostname",
    "description", "message", "note",
})


class ExportLimitExceeded(ValueError):
    """Raised when an export exceeds the configured preflight budget."""


def validate_export_profile(value: str | None) -> str | None:
    profile = (value or "forensic").strip().lower()
    return profile if profile in PROFILES else None


def apply_export_profile(value: Any, profile: str = "forensic") -> Any:
    """Apply the selected profile; redacted results are recursively detached."""
    if profile == "forensic":
        return value
    if profile != "redacted":
        raise ValueError("unsupported export profile")
    if isinstance(value, dict):
        return {
            key: REDACTED if str(key).strip().lower() in _SENSITIVE_KEYS
            else apply_export_profile(item, profile)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [apply_export_profile(item, profile) for item in value]
    if isinstance(value, tuple):
        return tuple(apply_export_profile(item, profile) for item in value)
    return value


def apply_export_row_profile(
    headers: Sequence[object],
    rows: Iterable[Sequence[object]],
    profile: str = "forensic",
) -> list[list[object]]:
    if profile == "forensic":
        return rows if isinstance(rows, list) else [list(row) for row in rows]
    if profile != "redacted":
        raise ValueError("unsupported export profile")
    sensitive_indexes = {
        index for index, header in enumerate(headers)
        if "".join(ch for ch in str(header).strip().lower() if ch.isalnum()) in _SENSITIVE_HEADERS
    }
    return [
        [REDACTED if index in sensitive_indexes else value
         for index, value in enumerate(row)]
        for row in rows
    ]


def _estimate(value: Any) -> int:
    if isinstance(value, str):
        if len(value) > MAX_EXPORT_CELL_CHARS:
            raise ExportLimitExceeded(
                f"An export field exceeds {MAX_EXPORT_CELL_CHARS} characters."
            )
        # CSV quoting can approximately double text; the fixed overhead
        # accounts for delimiters, JSON syntax, and per-cell metadata.
        return len(value.encode("utf-8")) * 2 + 16
    if value is None or isinstance(value, (bool, int, float)):
        return 32
    if isinstance(value, dict):
        return 16 + sum(_estimate(str(k)) + _estimate(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return 16 + sum(_estimate(item) for item in value)
    return _estimate(str(value))


def enforce_export_budget(*values: Any) -> None:
    estimate = sum(_estimate(value) for value in values)
    if estimate > MAX_EXPORT_RESPONSE_BYTES:
        raise ExportLimitExceeded(
            f"Export exceeds the {MAX_EXPORT_RESPONSE_BYTES}-byte response budget."
        )


def encode_json_with_budget(payload: Any) -> bytes:
    enforce_export_budget(payload)
    rendered = json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"), default=str
    ).encode("utf-8")
    if len(rendered) > MAX_EXPORT_RESPONSE_BYTES:
        raise ExportLimitExceeded(
            f"Export exceeds the {MAX_EXPORT_RESPONSE_BYTES}-byte response budget."
        )
    return rendered
