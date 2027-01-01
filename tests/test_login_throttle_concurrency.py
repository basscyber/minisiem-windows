"""Regression tests for F-02: the login throttle must never admit more than
LOGIN_MAX_FAILURES verifications per window, even under concurrency.

Before the fix, the lock was checked, then the password was verified (scrypt,
slow), then the failure was recorded. Concurrent requests all passed the check
before any failure was recorded, so more attempts than the limit were verified.
"""
import re
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from flask import Flask

from app.security_auth import hash_password
from app.security_flask import (
    LOGIN_LOCK_SECONDS,
    LOGIN_MAX_FAILURES,
    LoginThrottle,
    install_flask_security,
)

PASSWORD = "a" * 16
CONCURRENCY = 40
ROUNDS = 10


class FakeCredentialStore:
    def __init__(self):
        self.record = {
            "password_verifier": hash_password(PASSWORD),
            "session_secret": "s" * 48,
        }

    def load(self):
        return dict(self.record)


class LoginThrottleAdmitTests(unittest.TestCase):
    def test_sequential_admissions_stop_at_the_limit(self):
        throttle = LoginThrottle(clock=lambda: 1000.0)
        results = [throttle.admit("203.0.113.9") for _ in range(LOGIN_MAX_FAILURES + 3)]
        self.assertEqual(results.count(True), LOGIN_MAX_FAILURES)
        self.assertEqual(results[:LOGIN_MAX_FAILURES], [True] * LOGIN_MAX_FAILURES)

    def test_concurrent_admissions_never_exceed_the_limit(self):
        for _ in range(ROUNDS):
            throttle = LoginThrottle(clock=lambda: 1000.0)
            barrier = threading.Barrier(CONCURRENCY)

            def attempt():
                barrier.wait()
                return throttle.admit("127.0.0.1")

            with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
                results = list(pool.map(lambda _: attempt(), range(CONCURRENCY)))
            self.assertEqual(results.count(True), LOGIN_MAX_FAILURES)

    def test_lock_expires_after_lock_period_and_window_prunes(self):
        now = [1000.0]
        throttle = LoginThrottle(clock=lambda: now[0])
        for _ in range(LOGIN_MAX_FAILURES):
            self.assertTrue(throttle.admit("k"))
        self.assertFalse(throttle.admit("k"))
        now[0] += LOGIN_LOCK_SECONDS - 1
        self.assertFalse(throttle.admit("k"))
        now[0] += 2
        self.assertTrue(throttle.admit("k"))

    def test_clear_resets_the_counter_after_success(self):
        throttle = LoginThrottle(clock=lambda: 1000.0)
        for _ in range(LOGIN_MAX_FAILURES - 1):
            throttle.admit("k")
        throttle.clear("k")
        self.assertTrue(all(throttle.admit("k") for _ in range(LOGIN_MAX_FAILURES)))

    def test_keys_are_independent(self):
        throttle = LoginThrottle(clock=lambda: 1000.0)
        for _ in range(LOGIN_MAX_FAILURES):
            throttle.admit("a")
        self.assertFalse(throttle.admit("a"))
        self.assertTrue(throttle.admit("b"))


class LoginRouteConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.now = [1_800_000_000.0]
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True)
        install_flask_security(
            self.app, FakeCredentialStore(),
            start_collectors=lambda: None,
            stop_collectors=lambda: None,
            clock=lambda: self.now[0],
        )
        self.base = "http://localhost:5000"
        self.peer = {"REMOTE_ADDR": "127.0.0.1"}

    def _client_with_csrf(self):
        client = self.app.test_client()
        response = client.get("/auth/login", base_url=self.base, environ_overrides=self.peer)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return client, match.group(1).decode()

    def _post_login(self, client, token, password):
        return client.post(
            "/auth/login", base_url=self.base, environ_overrides=self.peer,
            data={"csrf_token": token, "password": password},
        ).status_code

    def test_simultaneous_wrong_passwords_verify_at_most_the_limit(self):
        clients = [self._client_with_csrf() for _ in range(CONCURRENCY)]
        barrier = threading.Barrier(CONCURRENCY)

        def attempt(item):
            client, token = item
            barrier.wait()
            return self._post_login(client, token, "x" * 20)

        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            statuses = list(pool.map(attempt, clients))

        self.assertEqual(statuses.count(401), LOGIN_MAX_FAILURES, statuses)
        self.assertEqual(statuses.count(429), CONCURRENCY - LOGIN_MAX_FAILURES, statuses)

    def test_correct_password_is_refused_while_locked(self):
        clients = [self._client_with_csrf() for _ in range(LOGIN_MAX_FAILURES + 1)]
        for client, token in clients[:LOGIN_MAX_FAILURES]:
            self.assertEqual(self._post_login(client, token, "x" * 20), 401)
        client, token = clients[-1]
        self.assertEqual(self._post_login(client, token, PASSWORD), 429)


if __name__ == "__main__":
    unittest.main()
