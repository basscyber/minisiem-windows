"""Tests for the authenticated per-SID Socket.IO broadcaster."""
import threading
import time
import unittest

from app.security_broadcast import SecurityBroadcaster


class FakeSocketIO:
    def __init__(self):
        self.emitted = []
        self.lock = threading.Lock()

    def emit(self, event, payload, **kwargs):
        with self.lock:
            self.emitted.append((event, payload, kwargs))


class SecurityBroadcasterTests(unittest.TestCase):
    def test_emits_only_to_authenticated_sid_targets(self):
        socketio = FakeSocketIO()
        broadcaster = SecurityBroadcaster(
            socketio,
            lambda: {"metrics_update": {"cpu": 7}},
            lambda: ("sid-authorized", "", None, "sid-authorized"),
            interval_seconds=0.01,
        )
        broadcaster.start()
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            with socketio.lock:
                if socketio.emitted:
                    break
            time.sleep(0.005)
        self.assertTrue(broadcaster.stop(timeout=1))
        self.assertTrue(socketio.emitted)
        for event, payload, kwargs in socketio.emitted:
            self.assertEqual(event, "metrics_update")
            self.assertEqual(payload, {"cpu": 7})
            self.assertEqual(kwargs, {"to": "sid-authorized", "namespace": "/"})

    def test_sid_revoked_mid_cycle_does_not_receive_later_events(self):
        socketio = FakeSocketIO()
        calls = [0]

        def sid_provider():
            calls[0] += 1
            return ("sid-authorized",) if calls[0] <= 2 else ()

        broadcaster = SecurityBroadcaster(
            socketio,
            lambda: {"first": 1, "second": 2},
            sid_provider,
            interval_seconds=0.01,
        )
        broadcaster.start()
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            with socketio.lock:
                if socketio.emitted:
                    break
            time.sleep(0.005)
        self.assertTrue(broadcaster.stop(timeout=1))
        self.assertEqual(
            [(event, payload) for event, payload, _kwargs in socketio.emitted],
            [("first", 1)],
        )

    def test_stop_joins_worker_and_start_is_idempotent(self):
        socketio = FakeSocketIO()
        broadcaster = SecurityBroadcaster(
            socketio, lambda: {}, lambda: (), interval_seconds=0.01
        )
        broadcaster.start()
        first_thread = broadcaster._thread
        broadcaster.start()
        self.assertIs(broadcaster._thread, first_thread)
        self.assertTrue(broadcaster.stop(timeout=1))
        self.assertFalse(broadcaster.is_running)

    def test_rejects_non_positive_interval(self):
        with self.assertRaises(ValueError):
            SecurityBroadcaster(FakeSocketIO(), lambda: {}, lambda: (), interval_seconds=0)

class SharedStateHistoryTests(unittest.TestCase):
    def test_history_snapshot_is_bounded_and_detached(self):
        from app.services.shared_state import SharedState

        state = SharedState()
        for index in range(65):
            state.update_metrics({
                "cpu_percent": index,
                "ram_percent": index / 2,
                "net_sent_mb_s": index / 3,
                "net_recv_mb_s": index / 4,
            })

        snapshot = state.get_history(limit=30)
        self.assertEqual(set(snapshot), {"cpu", "ram", "net_sent", "net_recv"})
        for series in snapshot.values():
            self.assertEqual(len(series), 30)
        self.assertEqual(snapshot["cpu"][-1]["v"], 64)
        self.assertEqual(snapshot["ram"][-1]["v"], 32)
        self.assertAlmostEqual(snapshot["net_sent"][-1]["v"], 64 / 3)
        self.assertEqual(snapshot["net_recv"][-1]["v"], 16)

        snapshot["cpu"][-1]["v"] = -999
        self.assertEqual(state.get_history(limit=1)["cpu"][-1]["v"], 64)

    def test_history_limit_is_clamped_and_validated(self):
        from app.services.shared_state import SharedState

        state = SharedState()
        state.update_metrics({"cpu_percent": 12})
        self.assertEqual(state.get_history(limit=0)["cpu"], [])
        self.assertEqual(len(state.get_history(limit=999)["cpu"]), 1)
        with self.assertRaises(TypeError):
            state.get_history(limit="30")


if __name__ == "__main__":
    unittest.main()
