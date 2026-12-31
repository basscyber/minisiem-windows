"""Tests for transactional background runtime lifecycle."""
import unittest

from app.security_runtime import RuntimeSupervisor


class FakeWorker:
    def __init__(self, name="worker", fail_start=False, stop_effective=True):
        self.name = name
        self.fail_start = fail_start
        self.stop_effective = stop_effective
        self.alive = False
        self.stopped = False
        self.joined = False

    def start(self):
        if self.fail_start:
            raise RuntimeError("start failed")
        self.alive = True

    def stop(self):
        self.stopped = True
        if self.stop_effective:
            self.alive = False

    def join(self, timeout=None):
        self.joined = True

    def is_alive(self):
        return self.alive


class FakeBroadcaster:
    def __init__(self, fail_start=False):
        self.fail_start = fail_start
        self.started = False
        self.stopped = False
        self.is_running = False
        self.is_current_thread = False

    def start(self):
        if self.fail_start:
            raise RuntimeError("broadcast start failed")
        self.started = True
        self.is_running = True

    def stop(self, timeout=5.0):
        self.stopped = True
        self.is_running = False
        return True


class RuntimeSupervisorTests(unittest.TestCase):
    def test_start_is_idempotent_and_stop_joins_workers(self):
        worker = FakeWorker()
        broadcaster = FakeBroadcaster()
        runtime = RuntimeSupervisor({"metrics": lambda: worker}, broadcaster=broadcaster)
        runtime.start()
        runtime.start()
        self.assertTrue(worker.alive)
        self.assertTrue(broadcaster.started)
        runtime.stop()
        self.assertTrue(worker.stopped)
        self.assertTrue(worker.joined)
        self.assertTrue(broadcaster.stopped)
        self.assertFalse(runtime.is_started)

    def test_worker_start_failure_rolls_back_already_started_workers(self):
        first = FakeWorker("first")
        second = FakeWorker("second", fail_start=True)
        runtime = RuntimeSupervisor({
            "first": lambda: first,
            "second": lambda: second,
        })
        with self.assertRaises(RuntimeError):
            runtime.start()
        self.assertTrue(first.stopped)
        self.assertTrue(first.joined)
        self.assertFalse(first.alive)
        self.assertFalse(runtime.is_started)

    def test_broadcaster_start_failure_rolls_back_workers(self):
        worker = FakeWorker()
        broadcaster = FakeBroadcaster(fail_start=True)
        runtime = RuntimeSupervisor({"metrics": lambda: worker}, broadcaster=broadcaster)
        with self.assertRaises(RuntimeError):
            runtime.start()
        self.assertTrue(broadcaster.stopped)
        self.assertTrue(worker.stopped)
        self.assertFalse(worker.alive)

    def test_stop_reports_workers_that_ignore_stop(self):
        worker = FakeWorker(stop_effective=False)
        runtime = RuntimeSupervisor({"stuck": lambda: worker})
        runtime.start()
        with self.assertRaisesRegex(RuntimeError, "stuck"):
            runtime.stop()
        self.assertTrue(worker.joined)
        self.assertTrue(runtime.is_started)


if __name__ == "__main__":
    unittest.main()
