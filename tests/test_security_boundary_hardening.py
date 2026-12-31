"""Unit tests for the local network boundary helper (stdlib only)."""
import unittest

from app.security_boundary import is_allowed_local_request


class LocalBoundaryTests(unittest.TestCase):
    def test_accepts_ipv4_loopback_and_exact_host(self):
        self.assertTrue(is_allowed_local_request(
            "127.0.0.1", "127.0.0.1:5000"
        ))

    def test_accepts_ipv6_loopback(self):
        self.assertTrue(is_allowed_local_request(
            "::1", "localhost:5000"
        ))

    def test_rejects_remote_client_even_with_allowed_host(self):
        self.assertFalse(is_allowed_local_request(
            "192.168.1.20", "127.0.0.1:5000"
        ))

    def test_rejects_missing_remote_address(self):
        self.assertFalse(is_allowed_local_request(
            None, "127.0.0.1:5000"
        ))

    def test_rejects_unapproved_host(self):
        self.assertFalse(is_allowed_local_request(
            "127.0.0.1", "evil.example:5000"
        ))

    def test_rejects_host_without_expected_port(self):
        self.assertFalse(is_allowed_local_request(
            "127.0.0.1", "localhost"
        ))

    def test_accepts_matching_http_origin(self):
        self.assertTrue(is_allowed_local_request(
            "127.0.0.1", "localhost:5000", "http://localhost:5000"
        ))

    def test_rejects_cross_origin(self):
        self.assertFalse(is_allowed_local_request(
            "127.0.0.1", "localhost:5000", "http://127.0.0.1:5000"
        ))

    def test_rejects_https_or_null_origin(self):
        self.assertFalse(is_allowed_local_request(
            "127.0.0.1", "localhost:5000", "https://localhost:5000"
        ))
        self.assertFalse(is_allowed_local_request(
            "127.0.0.1", "localhost:5000", "null"
        ))

    def test_can_require_origin_for_socket_handshake(self):
        self.assertFalse(is_allowed_local_request(
            "127.0.0.1", "localhost:5000", require_origin=True
        ))
        self.assertTrue(is_allowed_local_request(
            "127.0.0.1", "localhost:5000", "http://localhost:5000",
            require_origin=True
        ))


if __name__ == "__main__":
    unittest.main()
