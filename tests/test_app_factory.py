import logging
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import create_app, db
from app.security_auth import hash_password


class FakeCredentialStore:
    def __init__(self):
        self.record = {
            "password_verifier": hash_password("a" * 16),
            "session_secret": "s" * 64,
        }

    def load(self):
        return dict(self.record)


class BrokenCredentialStore:
    def load(self):
        raise RuntimeError("credential vault unavailable")


class AppFactoryIntegrationTests(unittest.TestCase):
    def test_credentials_fail_closed_before_data_directory_creation(self):
        with patch(
            "app.infraestructura.datos_usuario.directorio_datos_usuario"
        ) as data_dir:
            with self.assertRaisesRegex(RuntimeError, "credential vault unavailable"):
                create_app("testing", credential_store=BrokenCredentialStore())
        data_dir.assert_not_called()

    def test_login_starts_supervised_runtime_and_logout_stops_it(self):
        import app.services.socketio_events  # noqa: F401 — register real event handlers

        temp_root = tempfile.mkdtemp(prefix="mini-siem-factory-")
        data_path = Path(temp_root)
        app = None
        log_handlers = []
        try:
            with patch(
                "app.infraestructura.datos_usuario.directorio_datos_usuario",
                return_value=data_path,
            ):
                app = create_app("testing", credential_store=FakeCredentialStore())

            self.assertFalse(app.config["FILE_MONITOR_ENABLED"])
            self.assertEqual(app.config["FILE_MONITOR_PATHS"], [])
            self.assertFalse(app.extensions["mini_siem_runtime"].is_started)

            client = app.test_client()
            response = client.get("/")
            self.assertEqual(response.status_code, 302)
            self.assertIn("/auth/login", response.headers["Location"])

            api_response = client.get("/api/v1/metrics", headers={"Accept": "application/json"})
            self.assertEqual(api_response.status_code, 401)
            for protected_path in ("/reports/pdf/system", "/export/processes/all?format=csv"):
                protected = client.get(protected_path)
                self.assertIn(protected.status_code, (302, 401), protected_path)
                self.assertNotIn(b"CPU Usage", protected.data)
                if protected.status_code == 302:
                    self.assertIn("/auth/login", protected.headers["Location"])

            from app import socketio
            anonymous_socket = socketio.test_client(
                app,
                headers={"Origin": "http://localhost:5000", "Host": "localhost:5000"},
                flask_test_client=client,
            )
            self.assertFalse(anonymous_socket.is_connected())

            login_page = client.get("/auth/login")
            self.assertEqual(login_page.status_code, 200)
            token = re.search(
                r'name="csrf_token" value="([^"]+)"',
                login_page.get_data(as_text=True),
            ).group(1)
            login = client.post(
                "/auth/login",
                data={"csrf_token": token, "password": "a" * 16},
                follow_redirects=False,
            )
            self.assertEqual(login.status_code, 303)
            self.assertTrue(app.extensions["mini_siem_runtime"].is_started)
            self.assertFalse((data_path / "watched").exists())

            dashboard = client.get("/")
            self.assertEqual(dashboard.status_code, 200)
            self.assertIn("MODO SOLO LECTURA", dashboard.get_data(as_text=True))
            self.assertEqual(dashboard.headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(dashboard.headers["X-Frame-Options"], "DENY")
            # "no-referrer" would break browser logins by sending "Origin: null".
            self.assertEqual(login_page.headers["Referrer-Policy"], "same-origin")
            self.assertEqual(dashboard.headers["Referrer-Policy"], "same-origin")
            self.assertIn("no-store", dashboard.headers["Cache-Control"])
            csp = dashboard.headers["Content-Security-Policy"]
            for directive in ("default-src 'self'", "object-src 'none'", "base-uri 'self'", "frame-ancestors 'none'", "script-src-attr 'none'"):
                self.assertIn(directive, csp)
            script_src = next(part for part in csp.split(";") if part.strip().startswith("script-src "))
            self.assertNotIn("'unsafe-inline'", script_src)
            nonce = __import__("re").search(r'<script nonce="([^"]+)"', dashboard.get_data(as_text=True)).group(1)
            self.assertIn(f"'nonce-{nonce}'", script_src)
            csp = dashboard.headers["Content-Security-Policy"]
            self.assertIn("default-src 'self'", csp)
            self.assertIn("frame-ancestors 'none'", csp)
            self.assertIn("https://cdn.socket.io", csp)

            csrf_for_write = client.get("/auth/csrf").get_json()["csrf_token"]
            blocked_write = client.post(
                "/api/v1/security/blacklist",
                json={"ip": "203.0.113.9", "reason": "test"},
                headers={"X-CSRF-Token": csrf_for_write},
            )
            self.assertEqual(blocked_write.status_code, 403)

            # Retention configuration and destructive cleanup remain disabled
            # by the deny-by-default API mutation guard.
            blocked_retention_settings = client.post(
                "/api/v1/siem/retention/settings",
                json={"retention_days": 7, "auto_cleanup": True},
                headers={"X-CSRF-Token": csrf_for_write},
            )
            blocked_retention_cleanup = client.post(
                "/api/v1/siem/retention/cleanup",
                headers={"X-CSRF-Token": csrf_for_write},
            )
            self.assertEqual(blocked_retention_settings.status_code, 403)
            self.assertEqual(blocked_retention_cleanup.status_code, 403)

            pdf = client.get("/reports/pdf/system")
            self.assertEqual(pdf.status_code, 200)
            self.assertTrue(pdf.data.startswith(b"%PDF-1.4"))
            csv = client.get("/reports/csv/system")
            self.assertEqual(csv.status_code, 200)
            self.assertIn(b"CPU Usage", csv.data)
            xlsx = client.get("/reports/excel/full")
            self.assertEqual(xlsx.status_code, 200)
            self.assertTrue(xlsx.data.startswith(b"PK"))

            export_expectations = {
                "csv": b"PID",
                "xlsx": b"PK",
                "json": b"{",
                "pdf": b"%PDF-1.4",
            }
            for fmt, prefix in export_expectations.items():
                exported = client.get(f"/export/processes/all?format={fmt}")
                self.assertEqual(exported.status_code, 200, fmt)
                self.assertTrue(exported.data.startswith(prefix), fmt)

            socket_client = socketio.test_client(
                app,
                headers={"Origin": "http://localhost:5000", "Host": "localhost:5000"},
                flask_test_client=client,
            )
            self.assertTrue(socket_client.is_connected())
            security = app.extensions["mini_siem_security"]
            self.assertEqual(len(security["authenticated_socket_sids"]()), 1)
            socket_client.emit("request_logs", {"limit": 5})
            self.assertTrue(any(item["name"] == "logs_response" for item in socket_client.get_received()))

            logout_token = client.get("/auth/csrf").get_json()["csrf_token"]
            logout = client.post(
                "/auth/logout",
                headers={"X-CSRF-Token": logout_token},
                follow_redirects=False,
            )
            self.assertEqual(logout.status_code, 303)
            self.assertEqual(len(security["authenticated_socket_sids"]()), 0)
            self.assertFalse(app.extensions["mini_siem_runtime"].is_started)
        finally:
            if app is not None:
                try:
                    app.extensions["mini_siem_runtime"].stop()
                    with app.app_context():
                        db.session.remove()
                except Exception:
                    pass
            root_logger = logging.getLogger()
            for handler in list(root_logger.handlers):
                if isinstance(handler, logging.FileHandler) and temp_root in handler.baseFilename:
                    handler.close()
                    root_logger.removeHandler(handler)
                    log_handlers.append(handler)
            shutil.rmtree(temp_root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
