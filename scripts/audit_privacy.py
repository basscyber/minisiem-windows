"""Block personal-data indicators in tracked files and in new commit metadata.

Findings show a location and a category, never the matched value, because CI
logs are public. This is a review gate, not proof that the repository contains
no personal information: it does not check names or look at image contents.

    python scripts/audit_privacy.py
"""
from __future__ import annotations

import argparse
import re
import struct
import subprocess
from pathlib import Path

# Commit metadata is checked after this commit. Earlier history cannot be fixed
# without rewriting the public branch.
BASELINE = "1a45ac624d4128168b0468f65ec85d3d250b1c86"

EMAIL = re.compile(r"(?i)(?<![A-Z0-9._%+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![A-Z0-9._-])")
PROFILES = (
    re.compile(r"(?i)\b[A-Z]:[\\/]+Users[\\/]+([^\\/\s\"'<>]+)"),
    re.compile(r"(?i)(?:/home/|/Users/)([A-Za-z0-9._-]+)"),
)
SAFE_EMAIL_DOMAINS = {"example.com", "example.net", "example.org", "users.noreply.github.com"}
# GitHub's own addresses: web merges and Dependabot sign-offs.
SAFE_EMAILS = {"noreply@github.com", "support@github.com"}
SAFE_PROFILE_NAMES = {
    "public", "default", "default user", "all users", "runner", "runneradmin",
    "ubuntu", "root", "vscode", "actions", "administrator",
}
PRIVATE_SUFFIXES = {".db", ".sqlite", ".sqlite3", ".log", ".pem", ".key", ".pfx", ".p12", ".bak", ".env"}
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
# Pixel and rendering chunks only: no text, EXIF, timestamps or private chunks.
SAFE_PNG_CHUNKS = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"sRGB", b"gAMA", b"cHRM", b"pHYs", b"sBIT"}


def is_safe_email(value: str) -> bool:
    value = value.lower()
    return value in SAFE_EMAILS or value.rsplit("@", 1)[-1] in SAFE_EMAIL_DOMAINS


def png_has_only_safe_chunks(data: bytes) -> bool:
    """Return True only for a complete PNG without metadata or trailing data."""
    if not data.startswith(PNG_SIGNATURE):
        return False
    offset = len(PNG_SIGNATURE)
    while offset + 12 <= len(data):
        length, kind = struct.unpack(">I4s", data[offset:offset + 8])
        if kind not in SAFE_PNG_CHUNKS:
            return False
        offset += length + 12
        if kind == b"IEND":
            return offset == len(data)
    return False


def scan_file(path: str, data: bytes) -> list[str]:
    name = path.rsplit("/", 1)[-1].lower()
    if any(name.endswith(suffix) for suffix in PRIVATE_SUFFIXES):
        return [f"{path}: private file type"]
    if b"\x00" in data:
        return [] if png_has_only_safe_chunks(data) else [f"{path}: binary file or image with metadata"]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [f"{path}: not UTF-8 text"]
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        # Third-party license texts must keep their authors' addresses.
        if not path.startswith("licenses/") and any(not is_safe_email(m) for m in EMAIL.findall(line)):
            findings.append(f"{path}:{number}: email address")
        if any(m.lower() not in SAFE_PROFILE_NAMES for pattern in PROFILES for m in pattern.findall(line)):
            findings.append(f"{path}:{number}: user profile path")
    return findings


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True, encoding="utf-8",
    ).stdout


def audit_files(root: Path) -> tuple[int, list[str]]:
    files = [name for name in _git(root, "ls-files", "-z").split("\0") if name]
    if not files:
        raise ValueError("no tracked files found")
    return len(files), [finding for name in files for finding in scan_file(name, (root / name).read_bytes())]


def audit_commits(root: Path, baseline: str, head: str) -> tuple[int, list[str]]:
    # Fails if the history is shallow or the baseline is not part of it.
    _git(root, "merge-base", "--is-ancestor", baseline, head)
    log = _git(root, "log", "--format=%H%x1f%ae%x1f%ce%x1f%B%x1e", f"{baseline}..{head}")
    commits = [record.strip("\n").split("\x1f") for record in log.split("\x1e") if record.strip()]
    findings = []
    for sha, author, committer, message in commits:
        for role, value in (("author", author), ("committer", committer)):
            if not is_safe_email(value):
                findings.append(f"commit {sha[:12]}: {role} email is not a GitHub noreply address")
        if any(not is_safe_email(value) for value in EMAIL.findall(message)):
            findings.append(f"commit {sha[:12]}: email address in the message")
    return len(commits), findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--head", default="HEAD", help="last commit to check (default: HEAD)")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    file_count, findings = audit_files(root)
    commit_count, commit_findings = audit_commits(root, BASELINE, args.head)
    findings += commit_findings
    print(f"Checked {file_count} tracked files and {commit_count} commits.")
    for finding in findings:
        print(f"  {finding}")
    print("FAIL: review the locations above." if findings else "PASS: no personal-data indicators found.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
