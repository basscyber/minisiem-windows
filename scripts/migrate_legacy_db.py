"""Explicit, non-destructive migration of a legacy SQLite database.

Stop the Mini-SIEM service before applying a migration to an existing destination.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def inspect_database(source: Path) -> dict:
    source = Path(source).expanduser().resolve(strict=True)
    if not source.is_file():
        raise ValueError("Source must be a regular SQLite database file")
    uri = source.as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as connection:
        connection.execute("PRAGMA query_only=ON")
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise sqlite3.DatabaseError(f"Source integrity_check failed: {integrity}")
        tables = [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            )
        ]
        page_count = connection.execute("PRAGMA page_count").fetchone()[0]
        user_version = connection.execute("PRAGMA user_version").fetchone()[0]
    return {
        "source": str(source),
        "integrity": integrity,
        "page_count": page_count,
        "user_version": user_version,
        "tables": tables,
    }


def migrate_database(source: Path, destination: Path, *, overwrite: bool = False) -> tuple[Path, Path | None]:
    source = Path(source).expanduser().resolve(strict=True)
    destination_input = Path(destination).expanduser()
    if destination_input.is_symlink():
        raise ValueError("Destination must not be a symbolic link")
    destination = destination_input.resolve()
    if not source.is_file():
        raise ValueError("Source must be a regular SQLite database file")
    if source == destination:
        raise ValueError("Source and destination must be different files")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and not overwrite:
        raise FileExistsError(f"Destination already exists: {destination}")

    source_info = inspect_database(source)
    temp_path: Path | None = None
    backup_path = None
    try:
        # Create an unpredictable temporary file atomically in the destination
        # directory. A fixed, pre-existing dangling symlink must never be
        # followed when SQLite opens its migration workspace.
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".migrating",
            dir=destination.parent,
        )
        temp_path = Path(temporary_name)
        os.close(descriptor)

        source_uri = source.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(source_uri, uri=True, timeout=5)) as source_connection:
            source_connection.execute("PRAGMA query_only=ON")
            with closing(sqlite3.connect(temp_path, timeout=5)) as destination_connection:
                source_connection.backup(destination_connection)
                destination_connection.commit()
                integrity = destination_connection.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0]
                copied_pages = destination_connection.execute(
                    "PRAGMA page_count"
                ).fetchone()[0]
                copied_version = destination_connection.execute(
                    "PRAGMA user_version"
                ).fetchone()[0]
                if integrity != "ok":
                    raise sqlite3.DatabaseError(
                        f"Destination integrity_check failed: {integrity}"
                    )
                if copied_pages != source_info["page_count"]:
                    raise sqlite3.DatabaseError("SQLite page count mismatch after backup")
                if copied_version != source_info["user_version"]:
                    raise sqlite3.DatabaseError("SQLite user_version mismatch after backup")

        if destination.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup_path = destination.with_name(destination.name + ".bak-" + stamp)
            # Path.exists() follows symlinks and returns False for a dangling
            # symlink. lexists() treats any existing directory entry as a collision.
            if os.path.lexists(backup_path):
                raise FileExistsError(f"Backup path already exists: {backup_path}")
            try:
                previous_uri = destination.as_uri() + "?mode=ro"
                with closing(sqlite3.connect(previous_uri, uri=True, timeout=5)) as previous_connection:
                    previous_connection.execute("PRAGMA query_only=ON")
                    with closing(sqlite3.connect(backup_path, timeout=5)) as backup_connection:
                        previous_connection.backup(backup_connection)
                        backup_connection.commit()
                        backup_integrity = backup_connection.execute(
                            "PRAGMA integrity_check"
                        ).fetchone()[0]
                        if backup_integrity != "ok":
                            raise sqlite3.DatabaseError(
                                f"Existing destination backup failed integrity_check: {backup_integrity}"
                            )
            except Exception:
                backup_path.unlink(missing_ok=True)
                raise

        os.replace(temp_path, destination)
        # The source is deliberately never renamed, truncated or deleted.
        return destination, backup_path
    except Exception:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inspect or explicitly copy a legacy Mini-SIEM SQLite database."
    )
    parser.add_argument("source", type=Path, help="Existing legacy lsmon.db path")
    parser.add_argument(
        "--destination",
        type=Path,
        help="Destination SQLite path (default: %LOCALAPPDATA%/MiniSIEM/lsmon.db)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Perform the migration. Without this flag the command is a read-only dry run.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow replacing an existing destination after creating a timestamped backup.",
    )
    args = parser.parse_args()

    if args.overwrite and not args.apply:
        parser.error("--overwrite requires --apply")

    if args.destination is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            parser.error("LOCALAPPDATA is not set; provide --destination explicitly")
        destination = Path(local_app_data) / "MiniSIEM" / "lsmon.db"
    else:
        destination = args.destination

    info = inspect_database(args.source)
    info["destination"] = str(destination.expanduser().resolve())
    info["mode"] = "apply" if args.apply else "dry-run"
    if not args.apply:
        print(json.dumps(info, indent=2, ensure_ascii=False))
        print("DRY RUN ONLY: no destination directory or database file was created or changed.")
        return 0

    target, backup = migrate_database(
        args.source, destination, overwrite=args.overwrite
    )
    print(json.dumps({
        "status": "success",
        "source_preserved": str(Path(args.source).resolve()),
        "destination": str(target),
        "previous_destination_backup": str(backup) if backup else None,
        "integrity": "ok",
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
