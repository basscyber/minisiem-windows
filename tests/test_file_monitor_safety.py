"""Safety tests for opt-in file monitoring boundaries."""
import os
import stat
import unittest
from unittest.mock import patch

from app.services.file_monitor_thread import FileMonitorThread, _sha256_of_file


class FileMonitorPathSafetyTests(unittest.TestCase):
    def test_snapshot_prunes_symlink_directories_and_files(self):
        walk_result = [(
            "/watch",
            ["linked-dir", "normal-dir"],
            ["linked-file", "normal.txt"],
        )]
        regular_stat = os.stat_result((
            stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 12, 1.0, 1.0, 1.0
        ))

        def is_link(path):
            return path in {
                os.path.join("/watch", "linked-dir"),
                os.path.join("/watch", "linked-file"),
            }

        monitor = FileMonitorThread(watch_paths=["/watch"])
        with patch("app.services.file_monitor_thread.os.path.isdir", return_value=True), \
             patch("app.services.file_monitor_thread.os.walk", return_value=walk_result), \
             patch("app.services.file_monitor_thread._is_link_or_junction", side_effect=is_link), \
             patch("app.services.file_monitor_thread.os.stat", return_value=regular_stat):
            snapshot = monitor._take_snapshot()

        self.assertEqual(list(snapshot), [os.path.join("/watch", "normal.txt")])
        self.assertEqual(walk_result[0][1], ["normal-dir"])

    def test_snapshot_rejects_symlink_or_junction_watch_root(self):
        monitor = FileMonitorThread(watch_paths=["/watch-link"])
        with patch("app.services.file_monitor_thread._is_link_or_junction", return_value=True), \
             patch("app.services.file_monitor_thread.os.path.isdir", return_value=True), \
             patch("app.services.file_monitor_thread.os.walk") as walk:
            self.assertIsNone(monitor._take_snapshot())
        walk.assert_not_called()

    def test_snapshot_returns_incomplete_when_scan_budget_is_exceeded(self):
        walk_result = [(
            "/watch",
            [],
            ["first.txt", "second.txt"],
        )]
        regular_stat = os.stat_result((
            stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 12, 1.0, 1.0, 1.0
        ))
        monitor = FileMonitorThread(watch_paths=["/watch"], max_files_per_scan=1)
        with patch("app.services.file_monitor_thread.os.path.isdir", return_value=True), \
             patch("app.services.file_monitor_thread.os.walk", return_value=walk_result), \
             patch("app.services.file_monitor_thread._is_link_or_junction", return_value=False), \
             patch("app.services.file_monitor_thread.os.stat", return_value=regular_stat):
            snapshot = monitor._take_snapshot()
        self.assertIsNone(snapshot)

    def test_snapshot_at_exact_budget_is_complete_if_no_more_files(self):
        walk_result = [(
            "/watch",
            [],
            ["only.txt"],
        )]
        regular_stat = os.stat_result((
            stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 12, 1.0, 1.0, 1.0
        ))
        monitor = FileMonitorThread(watch_paths=["/watch"], max_files_per_scan=1)
        with patch("app.services.file_monitor_thread.os.path.isdir", return_value=True), \
             patch("app.services.file_monitor_thread.os.walk", return_value=walk_result), \
             patch("app.services.file_monitor_thread._is_link_or_junction", return_value=False), \
             patch("app.services.file_monitor_thread.os.stat", return_value=regular_stat):
            snapshot = monitor._take_snapshot()
        self.assertEqual(list(snapshot), [os.path.join("/watch", "only.txt")])

    def test_run_preserves_previous_baseline_when_snapshot_is_incomplete(self):
        monitor = FileMonitorThread(app=object(), watch_paths=["/watch"])
        previous = {"/watch/known.txt": {"mtime": 1.0, "size": 10}}
        monitor._prev_snapshot = dict(previous)

        def incomplete_once():
            monitor._stop_event.set()
            return None

        monitor._take_snapshot = incomplete_once
        with patch("app.services.file_monitor_thread.shared_state.update_thread_status"), \
             patch("app.services.file_monitor_thread.shared_state.add_log"):
            monitor.run()

        self.assertEqual(monitor._prev_snapshot, previous)
        self.assertFalse(monitor._first_scan_done)

    def test_snapshot_is_incomplete_when_walk_reports_access_error(self):
        monitor = FileMonitorThread(watch_paths=["/watch"])
        walk_result = [("/watch", [], [])]

        def walk_with_error(path, followlinks=False, onerror=None):
            onerror(PermissionError("access denied"))
            return walk_result

        with patch("app.services.file_monitor_thread.os.path.isdir", return_value=True), \
             patch("app.services.file_monitor_thread.os.walk", side_effect=walk_with_error):
            self.assertIsNone(monitor._take_snapshot())

    def test_snapshot_is_incomplete_when_file_stat_fails(self):
        monitor = FileMonitorThread(watch_paths=["/watch"])
        walk_result = [("/watch", [], ["unreadable.txt"])]
        with patch("app.services.file_monitor_thread.os.path.isdir", return_value=True), \
             patch("app.services.file_monitor_thread.os.walk", return_value=walk_result), \
             patch("app.services.file_monitor_thread._is_link_or_junction", return_value=False), \
             patch("app.services.file_monitor_thread.os.stat", side_effect=PermissionError("access denied")):
            self.assertIsNone(monitor._take_snapshot())

    def test_snapshot_is_incomplete_when_configured_root_is_unavailable(self):
        monitor = FileMonitorThread(watch_paths=["/watch"])
        with patch("app.services.file_monitor_thread.os.path.isdir", return_value=False):
            self.assertIsNone(monitor._take_snapshot())

    def test_hashing_refuses_symlink_before_opening_file(self):
        with patch("app.services.file_monitor_thread._is_link_or_junction", return_value=True), \
             patch("builtins.open") as open_file:
            self.assertIsNone(_sha256_of_file("/watch/link", 10))
        open_file.assert_not_called()

    def test_hashing_refuses_non_regular_file(self):
        non_regular_stat = os.stat_result((
            stat.S_IFIFO | 0o600, 0, 0, 1, 0, 0, 0, 1.0, 1.0, 1.0
        ))
        with patch("app.services.file_monitor_thread._is_link_or_junction", return_value=False), \
             patch("app.services.file_monitor_thread.os.stat", return_value=non_regular_stat), \
             patch("builtins.open") as open_file:
            self.assertIsNone(_sha256_of_file("/watch/pipe", 10))
        open_file.assert_not_called()


if __name__ == "__main__":
    unittest.main()
