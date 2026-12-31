#!/usr/bin/env python3
"""Inventory installed Python package license metadata for a hash-locked environment.

This report is evidence collection, not a legal determination. Missing or
legacy metadata is explicitly marked for manual review.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as metadata
import json
import re
import sys
import zipfile
from pathlib import Path

_PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", re.MULTILINE)
_NAME_RE = re.compile(r"[-_.]+")


def normalize_name(name: str) -> str:
    return _NAME_RE.sub("-", name).lower()


def parse_lock_text(text: str) -> list[tuple[str, str]]:
    packages = []
    seen = set()
    for name, version in _PIN_RE.findall(text):
        key = normalize_name(name)
        if key in seen:
            raise ValueError(f"duplicate locked distribution: {name}")
        seen.add(key)
        packages.append((name, version))
    return packages


def _license_files(dist: metadata.Distribution) -> list[dict[str, str]]:
    results = []
    for item in dist.files or ():
        relative = str(item).replace("\\", "/")
        basename = relative.rsplit("/", 1)[-1]
        if not re.match(r"(?i)^(license|licence|copying|notice)([._-].*)?$", basename):
            continue
        try:
            path = Path(dist.locate_file(item))
            if not path.is_file():
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            results.append({"path": relative, "sha256": digest})
        except OSError:
            continue
    return sorted(results, key=lambda value: value["path"].lower())


def _classify(expression: str | None, legacy: str | None, classifiers: list[str], files: list[dict[str, str]]) -> str:
    if expression and expression.strip():
        return "SPDX expression in metadata"
    if legacy and legacy.strip() and legacy.strip().lower() not in {"unknown", "license"}:
        return "legacy License field; verify text"
    if classifiers:
        return "license classifier only; verify text"
    if files:
        return "license file found; parse and verify"
    return "no usable license metadata/file; blocking manual review"


def audit(lock_path: Path) -> dict:
    locked = parse_lock_text(lock_path.read_text(encoding="utf-8"))
    installed = {normalize_name(dist.metadata.get("Name", "")): dist for dist in metadata.distributions()}
    packages = []
    missing = []
    for name, version in sorted(locked, key=lambda item: normalize_name(item[0])):
        dist = installed.get(normalize_name(name))
        if dist is None:
            missing.append(name)
            continue
        actual_version = dist.version
        meta = dist.metadata
        expression = meta.get("License-Expression")
        legacy = meta.get("License")
        classifiers = sorted(
            value for value in (meta.get_all("Classifier") or [])
            if value.startswith("License ::")
        )
        files = _license_files(dist)
        packages.append({
            "name": name,
            "locked_version": version,
            "installed_version": actual_version,
            "version_matches": actual_version == version,
            "license_expression": expression,
            "legacy_license_field": legacy,
            "license_classifiers": classifiers,
            "license_files": files,
            "evidence_status": _classify(expression, legacy, classifiers, files),
            "manual_review_required": True,
        })
    return {
        "schema_version": 1,
        "lock_file": lock_path.name,
        "locked_package_count": len(locked),
        "audited_package_count": len(packages),
        "missing_installed_packages": missing,
        "version_mismatches": [
            {"name": p["name"], "locked": p["locked_version"], "installed": p["installed_version"]}
            for p in packages if not p["version_matches"]
        ],
        "packages": packages,
        "notice": "Metadata and bundled license-file hashes are inventory evidence only; review each exact distribution and its license text before redistribution.",
    }


def write_license_archive(report: dict, output_path: Path) -> None:
    installed = {
        normalize_name(dist.metadata.get("Name", "")): dist
        for dist in metadata.distributions()
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for package in report["packages"]:
            dist = installed[normalize_name(package["name"])]
            files = {
                str(item).replace("\\", "/"): item
                for item in (dist.files or ())
            }
            for entry in package["license_files"]:
                item = files.get(entry["path"])
                if item is None:
                    raise ValueError(f"license file disappeared from {package['name']}: {entry['path']}")
                path = Path(dist.locate_file(item))
                data = path.read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                if digest != entry["sha256"]:
                    raise ValueError(f"license file hash changed for {package['name']}: {entry['path']}")
                archive.writestr(
                    f"{package['name']}=={package['locked_version']}/{entry['path']}",
                    data,
                )
        archive.writestr(
            "README.txt",
            "License files extracted from hash-locked installed Python distributions. "
            "The archive is evidence for manual review, not a legal determination. "
            "Packages without a bundled wheel license file are not represented here.\n",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", required=True, type=Path, help="hash-locked requirements file")
    parser.add_argument("--output", type=Path, help="JSON report path (default: stdout)")
    parser.add_argument("--license-archive", type=Path, help="ZIP all license-like files included in installed distributions")
    args = parser.parse_args()
    report = audit(args.lock)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    if args.license_archive:
        write_license_archive(report, args.license_archive)
    if report["missing_installed_packages"] or report["version_mismatches"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
