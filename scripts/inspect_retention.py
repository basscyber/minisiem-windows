"""Read-only inventory of rows targeted by Mini-SIEM's current retention cleanup.

The report mirrors the existing cleanup route's predicates but never deletes,
updates, vacuums, checkpoints, or migrates the database.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


RETENTION_TARGETS = (
    ("process_history", "start_time", "is_active = 0"),
    ("file_events", "timestamp", None),
)


def inspect_retention(database: Path, days: int, *, now: datetime | None = None) -> dict[str, Any]:
    if days < 1 or days > 36500:
        raise ValueError("days must be between 1 and 36500")
    if not database.is_file():
        raise FileNotFoundError(database)

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    cutoff = (current - timedelta(days=days)).isoformat(sep=" ")

    # mode=ro plus query_only protects the source DB. closing() is important
    # on Windows, where an open SQLite handle prevents temporary-file cleanup.
    uri = database.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as connection:
        connection.execute("PRAGMA query_only = ON")
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        results: list[dict[str, Any]] = []

        for table, time_column, predicate in RETENTION_TARGETS:
            if table not in tables:
                results.append({
                    "table": table,
                    "time_column": time_column,
                    "status": "table_missing",
                    "eligible_rows": None,
                    "total_rows": None,
                })
                continue
            columns = {
                row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')
            }
            if time_column not in columns:
                results.append({
                    "table": table,
                    "time_column": time_column,
                    "status": "column_missing",
                    "eligible_rows": None,
                    "total_rows": None,
                })
                continue

            where = f'"{time_column}" IS NOT NULL AND "{time_column}" < ?'
            if predicate:
                where += f" AND ({predicate})"
            eligible = connection.execute(
                f'SELECT COUNT(*) FROM "{table}" WHERE {where}', (cutoff,)
            ).fetchone()[0]
            total = connection.execute(
                f'SELECT COUNT(*) FROM "{table}"'
            ).fetchone()[0]
            results.append({
                "table": table,
                "time_column": time_column,
                "status": "reported",
                "eligible_rows": eligible,
                "total_rows": total,
                "retention_note": predicate or "all rows older than cutoff",
            })

        # The existing cleanup removes every connection belonging to a
        # qualifying inactive process, regardless of connection.last_seen.
        if "process_connections" not in tables or "process_history" not in tables:
            results.append({
                "table": "process_connections",
                "time_column": "process_history.start_time",
                "status": "required_table_missing",
                "eligible_rows": None,
                "total_rows": None,
            })
        else:
            eligible_connections = connection.execute(
                """
                SELECT COUNT(*)
                FROM process_connections AS c
                JOIN process_history AS p ON p.id = c.process_history_id
                WHERE p.start_time IS NOT NULL
                  AND p.start_time < ?
                  AND p.is_active = 0
                """,
                (cutoff,),
            ).fetchone()[0]
            total_connections = connection.execute(
                "SELECT COUNT(*) FROM process_connections"
            ).fetchone()[0]
            results.append({
                "table": "process_connections",
                "time_column": "process_history.start_time",
                "status": "reported",
                "eligible_rows": eligible_connections,
                "total_rows": total_connections,
                "retention_note": "all connections belonging to eligible inactive process records",
            })

    return {
        "mode": "read_only_inventory",
        "database": str(database.resolve()),
        "retention_days": days,
        "cutoff_utc_naive": cutoff,
        "matches_current_cleanup_predicates": True,
        "deletion_performed": False,
        "tables": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="Path to the SQLite database")
    parser.add_argument("--days", type=int, default=30, help="Proposed retention window (default: 30)")
    args = parser.parse_args()
    try:
        report = inspect_retention(args.db, args.days)
    except (OSError, sqlite3.Error, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
