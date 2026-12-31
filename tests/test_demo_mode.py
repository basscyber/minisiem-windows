"""Demo mode must never read or persist real host telemetry."""
import ipaddress
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import db
from scripts.run_demo import create_demo_app

DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network(value)
    for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]


def csrf_from(html):
    return html.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]


class DemoModeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="mini-siem-demo-test-", ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        self.host_reads = []
        for target in ("psutil.Process", "psutil.process_iter", "psutil.net_connections",
                       "psutil.net_if_addrs", "psutil.virtual_memory", "platform.node"):
            patcher = patch(target, side_effect=AssertionError(f"demo mode read the host: {target}"))
            self.host_reads.append(patcher.start())
            self.addCleanup(patcher.stop)
        self.app, self.password = create_demo_app(Path(self.temp.name))
        self.addCleanup(self._close)

    def _close(self):
        self.app.extensions["mini_siem_runtime"].stop()
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def login(self):
        client = self.app.test_client()
        base = {"base_url": "http://127.0.0.1:5000"}
        page = client.get("/auth/login", **base).get_data(as_text=True)
        response = client.post("/auth/login", data={"csrf_token": csrf_from(page), "password": self.password}, **base)
        self.assertEqual(response.status_code, 303)
        return client, base

    def test_data_is_stored_only_in_the_supplied_directory(self):
        self.assertTrue(Path(self.app.config["MINISIEM_DATA_DIR"]).is_relative_to(Path(self.temp.name)))
        self.assertIn(Path(self.temp.name).name, self.app.config["SQLALCHEMY_DATABASE_URI"])

    def test_authentication_is_still_required(self):
        client = self.app.test_client()
        response = client.get("/api/v1/metrics", base_url="http://127.0.0.1:5000")
        self.assertEqual(response.status_code, 401)

    def test_panels_are_populated_without_reading_the_host(self):
        client, base = self.login()
        for path in ("metrics", "hardware", "network", "network/mac", "processes", "security/alerts",
                     "siem/processes/list", "siem/files/list", "siem/dashboard/widgets", "siem/threads/inspector"):
            with self.subTest(path=path):
                response = client.get(f"/api/v1/{path}", **base)
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.get_json())
        self.assertEqual(client.get("/api/v1/hardware", **base).get_json()["hostname"], "DEMO-WS01")
        self.assertEqual(client.get("/api/v1/processes/4120", **base).status_code, 404)
        for reader in self.host_reads:
            reader.assert_not_called()

    def test_remote_addresses_use_documentation_ranges(self):
        from app.models import ProcessConnection
        from app.services.shared_state import shared_state
        with self.app.app_context():
            addresses = [row.remote_ip for row in ProcessConnection.query.all()]
        addresses += [item["remote_ip"] for item in shared_state.network_connections]
        addresses += [item["source_ip"] for item in shared_state.security_alerts if item["source_ip"]]
        self.assertTrue(addresses)
        for value in addresses:
            address = ipaddress.ip_address(value)
            self.assertTrue(any(address in network for network in DOCUMENTATION_NETWORKS), value)

    def test_every_api_mutation_is_blocked_including_process_termination(self):
        client, base = self.login()
        token = client.get("/auth/csrf", **base).get_json()["csrf_token"]
        blocked = []
        for rule in self.app.url_map.iter_rules():
            if not rule.endpoint.startswith("api."):
                continue
            for method in sorted(rule.methods & {"POST", "PUT", "PATCH", "DELETE"}):
                values = {name: 4120 if name in ("pid", "alert_id") else "192.0.2.1" for name in rule.arguments}
                with self.app.test_request_context(**base):
                    path = self.app.url_for(rule.endpoint, _method=method, **values)
                path = path.replace("http://127.0.0.1:5000", "")
                with self.subTest(method=method, path=path):
                    response = client.open(path, method=method, json={"force": True},
                                           headers={"X-CSRF-Token": token}, **base)
                    self.assertEqual(response.status_code, 403)
                    self.assertIn("S0-01", response.get_json()["message"])
                blocked.append(f"{method} {path}")
        self.assertIn("POST /api/v1/processes/4120/kill", blocked)
        self.assertGreaterEqual(len(blocked), 15)


if __name__ == "__main__":
    unittest.main()
