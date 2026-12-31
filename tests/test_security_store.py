import json
import unittest

from app.security_store import SecurityStoreError, WindowsCredentialStore, _SERVICE, _USERNAME


class WinVaultKeyring:
    __module__ = "keyring.backends.Windows"

    def __init__(self):
        self.values = {}
        self._persist = 3

    @property
    def persist(self):
        return self._persist

    @persist.setter
    def persist(self, value):
        self._persist = 2 if value == "local machine" else value

    def get_password(self, service, username):
        return self.values.get((service, username))

    def set_password(self, service, username, value):
        self.values[(service, username)] = value


class WrongBackend:
    __module__ = "keyring.backends.null"


class SecurityStoreTests(unittest.TestCase):
    def setUp(self):
        self.backend = WinVaultKeyring()
        self.store = WindowsCredentialStore(self.backend, platform="win32")

    def test_refuses_non_windows(self):
        with self.assertRaises(SecurityStoreError):
            WindowsCredentialStore(self.backend, platform="linux")

    def test_refuses_non_native_backend(self):
        with self.assertRaises(SecurityStoreError):
            WindowsCredentialStore(WrongBackend(), platform="win32")

    def test_unprovisioned_load_fails_closed(self):
        with self.assertRaises(SecurityStoreError):
            self.store.load()

    def test_provision_and_read_back(self):
        self.store.provision("scrypt$verifier", "s" * 48)
        self.assertEqual(
            self.store.load(),
            {"password_verifier": "scrypt$verifier", "session_secret": "s" * 48},
        )
        self.assertTrue(self.store.is_provisioned())

    def test_refuses_overwrite(self):
        self.store.provision("scrypt$verifier", "s" * 48)
        with self.assertRaises(SecurityStoreError):
            self.store.provision("other", "t" * 48)

    def test_invalid_secret_rejected(self):
        with self.assertRaises(SecurityStoreError):
            self.store.provision("scrypt$verifier", "short")

    def test_corrupt_record_rejected(self):
        self.backend.values[(_SERVICE, _USERNAME)] = "{broken"
        with self.assertRaises(SecurityStoreError):
            self.store.load()

    def test_unknown_schema_rejected(self):
        self.backend.values[(_SERVICE, _USERNAME)] = json.dumps({
            "schema": 999, "password_verifier": "x", "session_secret": "s" * 48
        })
        with self.assertRaises(SecurityStoreError):
            self.store.load()

    @unittest.skipUnless(__import__("sys").platform == "win32", "native Windows vault smoke test")
    def test_native_windows_backend_is_selected_and_machine_local(self):
        native_store = WindowsCredentialStore()
        self.assertEqual(type(native_store._backend).__name__, "WinVaultKeyring")
        self.assertEqual(native_store._backend.persist, 2)


if __name__ == "__main__":
    unittest.main()
