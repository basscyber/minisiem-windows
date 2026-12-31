"""Integration tests for the Flask local authentication boundary."""
import re
import unittest

from flask import Flask, jsonify
from flask_socketio import SocketIO

from app.security_auth import hash_password
from app.security_flask import install_flask_security


class FakeCredentialStore:
    def __init__(self, password="a" * 16):
        self.record = {
            "password_verifier": hash_password(password),
            "session_secret": "s" * 48,
        }

    def load(self):
        return dict(self.record)


class FlaskSecurityIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.now = [1_800_000_000.0]
        self.started, self.stopped = [], []
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True)
        install_flask_security(
            self.app, FakeCredentialStore(),
            start_collectors=lambda: self.started.append("started"),
            stop_collectors=lambda: self.stopped.append("stopped"),
            clock=lambda: self.now[0],
        )

        @self.app.get("/")
        def dashboard():
            return "private dashboard"

        @self.app.get("/api/v1/private")
        def private_api():
            return jsonify({"private": True})

        @self.app.post("/mutate")
        def mutate():
            return "changed"

        self.client = self.app.test_client()
        self.base = "http://localhost:5000"
        self.peer = {"REMOTE_ADDR": "127.0.0.1"}

    def _csrf(self):
        response = self.client.get("/auth/login", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(response.status_code, 200)
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def _login(self):
        return self.client.post(
            "/auth/login", base_url=self.base, environ_overrides=self.peer,
            data={"csrf_token": self._csrf(), "password": "a" * 16},
        )

    def test_csp_blocks_inline_style_attributes(self):
        response = self.client.get(
            "/auth/login", base_url=self.base, environ_overrides=self.peer
        )
        policy = response.headers.get("Content-Security-Policy", "")
        self.assertIn("style-src 'self' https://cdn.jsdelivr.net;", policy)
        self.assertIn("style-src-attr 'none';", policy)
        self.assertIn("form-action 'self';", policy)
        self.assertNotIn("'unsafe-inline'", policy.split("style-src ", 1)[1].split(";", 1)[0])

    def test_private_dashboard_redirects_and_does_not_start_collectors(self):
        response = self.client.get("/", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/auth/login", response.headers["Location"])
        self.assertEqual(self.started, [])

    def test_private_api_returns_401_before_login(self):
        response = self.client.get("/api/v1/private", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(response.status_code, 401)

    def test_login_requires_csrf(self):
        response = self.client.post(
            "/auth/login", base_url=self.base, environ_overrides=self.peer,
            data={"password": "a" * 16},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.started, [])

    def test_successful_login_starts_collectors_after_authentication(self):
        response = self._login()
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.started, ["started"])
        page = self.client.get("/", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"private dashboard", page.data)

    def test_wrong_password_does_not_start_collectors(self):
        token = self._csrf()
        response = self.client.post(
            "/auth/login", base_url=self.base, environ_overrides=self.peer,
            data={"csrf_token": token, "password": "b" * 16},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.started, [])

    def test_mutation_requires_csrf_after_login(self):
        self._login()
        denied = self.client.post("/mutate", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(denied.status_code, 403)
        token = self.client.get("/auth/csrf", base_url=self.base, environ_overrides=self.peer).get_json()["csrf_token"]
        allowed = self.client.post(
            "/mutate", base_url=self.base, environ_overrides=self.peer,
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(allowed.status_code, 200)

    def test_logout_requires_csrf_and_stops_collectors(self):
        self._login()
        denied = self.client.post("/auth/logout", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(denied.status_code, 403)
        token = self.client.get("/auth/csrf", base_url=self.base, environ_overrides=self.peer).get_json()["csrf_token"]
        response = self.client.post(
            "/auth/logout", base_url=self.base, environ_overrides=self.peer,
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.stopped, ["stopped"])

    def test_logout_revokes_a_replayed_signed_cookie(self):
        self._login()
        cookie = self.client.get_cookie("mini_siem_session")
        self.assertIsNotNone(cookie)
        token = self.client.get("/auth/csrf", base_url=self.base, environ_overrides=self.peer).get_json()["csrf_token"]
        self.client.post(
            "/auth/logout", base_url=self.base, environ_overrides=self.peer,
            headers={"X-CSRF-Token": token},
        )
        self.client.set_cookie("mini_siem_session", cookie.value, domain="localhost")
        replay = self.client.get("/", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(replay.status_code, 302)

    def test_idle_timeout_expires_session(self):
        self._login()
        self.now[0] += 16 * 60
        response = self.client.get("/", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(response.status_code, 302)

    def test_absolute_timeout_expires_session(self):
        self._login()
        self.now[0] += 8 * 60 * 60
        response = self.client.get("/", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(response.status_code, 302)

    def test_remote_peer_and_unapproved_host_are_rejected(self):
        remote = self.client.get("/", base_url=self.base, environ_overrides={"REMOTE_ADDR": "192.168.1.10"})
        self.assertEqual(remote.status_code, 403)
        wrong_host = self.client.get(
            "/", base_url="http://attacker.example:5000", environ_overrides=self.peer
        )
        self.assertEqual(wrong_host.status_code, 403)

    def test_cross_origin_is_rejected(self):
        response = self.client.get(
            "/auth/login", base_url=self.base, environ_overrides=self.peer,
            headers={"Origin": "http://attacker.example:5000"},
        )
        self.assertEqual(response.status_code, 403)

    def test_collector_start_failure_fails_closed(self):
        app = Flask("failing")
        app.config["TESTING"] = True

        def fail_start():
            raise RuntimeError("collector unavailable")

        install_flask_security(app, FakeCredentialStore(), start_collectors=fail_start)

        @app.get("/")
        def index():
            return "private"

        client = app.test_client()
        response = client.get("/auth/login", base_url=self.base, environ_overrides=self.peer)
        token = re.search(rb'name="csrf_token" value="([^"]+)"', response.data).group(1).decode()
        login = client.post(
            "/auth/login", base_url=self.base, environ_overrides=self.peer,
            data={"csrf_token": token, "password": "a" * 16},
        )
        self.assertEqual(login.status_code, 503)
        blocked = client.get("/", base_url=self.base, environ_overrides=self.peer)
        self.assertEqual(blocked.status_code, 302)



class FlaskSocketIOBindingTests(unittest.TestCase):
    def setUp(self):
        self.now = [1_800_000_000.0]
        self.started, self.stopped = [], []
        self.app = Flask("socket-binding")
        self.app.config.update(TESTING=True)
        self.socketio = SocketIO(
            cors_allowed_origins=["http://localhost:5000"],
            async_mode="threading",
        )

        @self.socketio.on("connect")
        def on_connect():
            return None

        @self.socketio.on("ping_operator")
        def ping_operator():
            return {"pong": True}

        self.socketio.init_app(self.app)
        install_flask_security(
            self.app, FakeCredentialStore(), socketio=self.socketio,
            start_collectors=lambda: self.started.append("started"),
            stop_collectors=lambda: self.stopped.append("stopped"),
            clock=lambda: self.now[0],
        )
        self.flask_client = self.app.test_client()
        self.base = "http://localhost:5000"
        self.peer = {"REMOTE_ADDR": "127.0.0.1"}

    def _login(self):
        page = self.flask_client.get(
            "/auth/login", base_url=self.base, environ_overrides=self.peer
        )
        token = re.search(
            rb'name="csrf_token" value="([^"]+)"', page.data
        ).group(1).decode()
        response = self.flask_client.post(
            "/auth/login", base_url=self.base, environ_overrides=self.peer,
            data={"csrf_token": token, "password": "a" * 16},
        )
        self.assertEqual(response.status_code, 303)

    def test_anonymous_socketio_connection_is_rejected(self):
        client = self.socketio.test_client(
            self.app, headers={"Origin": self.base, "Host": "localhost:5000"},
            flask_test_client=self.flask_client,
        )
        self.assertFalse(client.is_connected())

    def test_authenticated_sid_is_bound_and_events_are_authorized(self):
        self._login()
        client = self.socketio.test_client(
            self.app, headers={"Origin": self.base, "Host": "localhost:5000"},
            flask_test_client=self.flask_client,
        )
        self.assertTrue(client.is_connected())
        security = self.app.extensions["mini_siem_security"]
        self.assertEqual(len(security["authenticated_socket_sids"]()), 1)
        acknowledgement = client.emit("ping_operator", callback=True)
        self.assertEqual(acknowledgement, {"pong": True})
        client.disconnect()
        self.assertEqual(security["authenticated_socket_sids"](), ())

    def test_logout_revokes_and_disconnects_only_bound_socket_sid(self):
        self._login()
        client = self.socketio.test_client(
            self.app, headers={"Origin": self.base, "Host": "localhost:5000"},
            flask_test_client=self.flask_client,
        )
        self.assertTrue(client.is_connected())
        token = self.flask_client.get(
            "/auth/csrf", base_url=self.base, environ_overrides=self.peer
        ).get_json()["csrf_token"]
        self.flask_client.post(
            "/auth/logout", base_url=self.base, environ_overrides=self.peer,
            headers={"X-CSRF-Token": token},
        )
        self.assertFalse(client.is_connected())
        self.assertEqual(
            self.app.extensions["mini_siem_security"]["authenticated_socket_sids"](),
            (),
        )

    def test_socket_event_expiry_stops_runtime_and_disconnects_sid(self):
        self._login()
        client = self.socketio.test_client(
            self.app, headers={"Origin": self.base, "Host": "localhost:5000"},
            flask_test_client=self.flask_client,
        )
        self.assertTrue(client.is_connected())
        self.now[0] += 16 * 60
        client.emit("ping_operator")
        self.assertFalse(client.is_connected())
        self.assertEqual(self.stopped, ["stopped"])
        self.assertEqual(
            self.app.extensions["mini_siem_security"]["authenticated_socket_sids"](),
            (),
        )

    def test_late_unwrapped_handler_fails_startup_verification(self):
        @self.socketio.on("late_unprotected_event")
        def late_unprotected_event():
            return None

        verifier = self.app.extensions["mini_siem_security"]["assert_socketio_handlers_guarded"]
        with self.assertRaises(RuntimeError):
            verifier()

if __name__ == "__main__":
    unittest.main()
