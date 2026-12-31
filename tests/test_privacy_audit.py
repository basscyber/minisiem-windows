import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.audit_privacy import audit_commits, audit_files, scan_file

ROOT = Path(__file__).resolve().parents[1]
NOREPLY = "1+someone@users.noreply.github.com"
# Built in parts so that this file passes the audit it tests.
PERSONAL = "someone" + "@" + "mail.test"


class PrivacyAuditTests(unittest.TestCase):
    def test_text_findings_never_include_the_value(self):
        profile = "C:" + "\\Users\\" + "someone\\x"
        findings = scan_file("README.md", f"ok\n{PERSONAL}\n{profile}\n".encode())
        self.assertEqual(findings, ["README.md:2: email address", "README.md:3: user profile path"])

    def test_safe_and_license_addresses_are_accepted(self):
        self.assertEqual(scan_file("README.md", f"a@example.com {NOREPLY}".encode()), [])
        self.assertEqual(scan_file("licenses/x.txt", PERSONAL.encode()), [])

    def test_private_files_and_images_with_metadata_are_blocked(self):
        self.assertTrue(scan_file("data/lsmon.db", b""))
        self.assertTrue(scan_file("app/blob.bin", b"\x00\x01"))
        image = (ROOT / "docs" / "images" / "dashboard.png").read_bytes()
        self.assertEqual(scan_file("a.png", image), [])
        self.assertTrue(scan_file("a.png", image[:33] + b"\x00\x00\x00\x00tEXt\x00\x00\x00\x00" + image[33:]))

    def test_commit_metadata_after_the_baseline_is_checked(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
            repo = Path(directory)

            def git(*args):
                return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

            def commit(author, committer=NOREPLY, message="change"):
                git("-c", "user.name=t", "-c", f"user.email={committer}", "-c", "commit.gpgsign=false",
                    "commit", "--allow-empty", "-qm", message, f"--author=t <{author}>")
                return git("rev-parse", "HEAD")

            git("init", "-q")
            baseline = commit(PERSONAL)
            commit(NOREPLY)
            self.assertEqual(audit_commits(repo, baseline, "HEAD"), (1, []))
            for arguments, expected in (
                ((PERSONAL,), "author email"),
                ((NOREPLY, PERSONAL), "committer email"),
                ((NOREPLY, NOREPLY, f"x\n\nCo-authored-by: t <{PERSONAL}>"), "email address in the message"),
            ):
                with self.subTest(expected=expected):
                    parent = git("rev-parse", "HEAD")
                    commit(*arguments)
                    count, findings = audit_commits(repo, parent, "HEAD")
                    self.assertEqual((count, len(findings)), (1, 1))
                    self.assertIn(expected, findings[0])
                    self.assertNotIn(PERSONAL, findings[0])
            with self.assertRaises(subprocess.CalledProcessError):
                audit_commits(repo, "0" * 40, "HEAD")

    def test_an_empty_file_list_is_an_error(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
            subprocess.run(["git", "init", "-q"], cwd=directory, check=True)
            with self.assertRaises(ValueError):
                audit_files(Path(directory))

    def test_ci_runs_every_audit_unconditionally(self):
        workflow = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/audit_privacy.py", workflow)
        self.assertRegex(workflow, r"pip-audit[^\n]* -r requirements-lock\.txt")
        self.assertRegex(workflow, r"pip-audit[^\n]* -r requirements-lock-windows\.txt")
        self.assertNotIn("hashFiles(", workflow)


if __name__ == "__main__":
    unittest.main()
