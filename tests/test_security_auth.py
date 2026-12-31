"""Tests for framework-independent authentication primitives."""
import unittest

from app.security_auth import (
    csrf_token_matches,
    hash_password,
    new_csrf_token,
    new_session_secret,
    verify_password,
)


class AuthenticationPrimitiveTests(unittest.TestCase):
    def test_password_verifier_accepts_correct_password(self):
        password = "a" * 16
        self.assertTrue(verify_password(password, hash_password(password)))

    def test_password_verifier_rejects_wrong_password(self):
        verifier = hash_password("a" * 16)
        self.assertFalse(verify_password("a-different-passphrase-2026", verifier))

    def test_password_verifier_uses_unique_salts(self):
        password = "a" * 16
        self.assertNotEqual(hash_password(password), hash_password(password))

    def test_short_or_oversized_password_rejected(self):
        with self.assertRaises(ValueError):
            hash_password("too-short")
        with self.assertRaises(ValueError):
            hash_password("x" * 1025)

    def test_malformed_or_excessive_verifier_rejected(self):
        password = "a" * 16
        self.assertFalse(verify_password(password, "bad"))
        self.assertFalse(verify_password(password, "scrypt$999999999$8$1$00$00"))
        self.assertFalse(verify_password(password, "scrypt$16384$8$4$" + "00" * 16 + "$" + "00" * 32))
        self.assertFalse(verify_password(password, "scrypt$16384$8$1$" + "00" * 100000 + "$" + "00" * 32))

    def test_verification_rejects_oversized_password(self):
        self.assertFalse(verify_password("x" * 1025, "not-a-verifier"))

    def test_session_secret_and_csrf_token_are_random(self):
        self.assertNotEqual(new_session_secret(), new_session_secret())
        self.assertNotEqual(new_csrf_token(), new_csrf_token())

    def test_csrf_comparison(self):
        self.assertTrue(csrf_token_matches("token", "token"))
        self.assertFalse(csrf_token_matches("token", "other"))
        self.assertFalse(csrf_token_matches(None, "token"))


if __name__ == "__main__":
    unittest.main()
