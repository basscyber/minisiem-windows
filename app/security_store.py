"""Fail-closed Windows Credential Manager storage for Mini-SIEM.

Only the native Windows Credential Manager backend is accepted. This module
never falls back to plaintext files, environment variables, or alternate
keyring backends. It stores a password verifier and persistent Flask secret,
not the user's password.
"""
from __future__ import annotations

import json
import sys
from typing import Any

_SERVICE = "MiniSIEM.LocalOperator.v1"
_USERNAME = "operator"
_SCHEMA = 1
_MAX_RECORD_CHARS = 2048


class SecurityStoreError(RuntimeError):
    """Secure credential storage is unavailable or invalid."""


def _is_windows_vault_backend(backend: Any) -> bool:
    cls = type(backend)
    return cls.__name__ == "WinVaultKeyring" and cls.__module__ == "keyring.backends.Windows"


class WindowsCredentialStore:
    """Store one local operator record in the current user's Windows vault."""

    def __init__(self, backend: Any | None = None, platform: str | None = None):
        self._platform = sys.platform if platform is None else platform
        if self._platform != "win32":
            raise SecurityStoreError("Mini-SIEM credential storage is supported only on Windows")
        if backend is None:
            try:
                import keyring
                backend = keyring.get_keyring()
            except Exception as exc:
                raise SecurityStoreError("Windows Credential Manager is unavailable") from exc
        if not _is_windows_vault_backend(backend):
            raise SecurityStoreError("Refusing non-native or insecure credential storage backend")
        try:
            # The keyring backend defaults to ENTERPRISE persistence. Force
            # current-machine persistence so credentials do not roam.
            backend.persist = "local machine"
            if backend.persist != 2:  # CRED_PERSIST_LOCAL_MACHINE
                raise SecurityStoreError("Credential Manager persistence is not machine-local")
        except SecurityStoreError:
            raise
        except Exception as exc:
            raise SecurityStoreError("Unable to enforce machine-local credential persistence") from exc
        self._backend = backend

    @staticmethod
    def _encode(verifier: str, session_secret: str) -> str:
        if not isinstance(verifier, str) or not 1 <= len(verifier) <= 256:
            raise SecurityStoreError("Invalid password verifier")
        if not isinstance(session_secret, str) or not 40 <= len(session_secret) <= 256:
            raise SecurityStoreError("Invalid session signing secret")
        return json.dumps(
            {"schema": _SCHEMA, "password_verifier": verifier, "session_secret": session_secret},
            separators=(",", ":"),
            sort_keys=True,
        )

    @staticmethod
    def _decode(raw: str) -> dict[str, str]:
        if not isinstance(raw, str) or not 1 <= len(raw) <= _MAX_RECORD_CHARS:
            raise SecurityStoreError("Credential record is missing or malformed")
        try:
            data = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise SecurityStoreError("Credential record is malformed") from exc
        if not isinstance(data, dict) or set(data) != {
            "schema", "password_verifier", "session_secret"
        } or data.get("schema") != _SCHEMA:
            raise SecurityStoreError("Credential record schema is unsupported")
        verifier, secret = data.get("password_verifier"), data.get("session_secret")
        if not isinstance(verifier, str) or not 1 <= len(verifier) <= 256:
            raise SecurityStoreError("Credential record verifier is invalid")
        if not isinstance(secret, str) or not 40 <= len(secret) <= 256:
            raise SecurityStoreError("Credential record session secret is invalid")
        return {"password_verifier": verifier, "session_secret": secret}

    def is_provisioned(self) -> bool:
        try:
            return self._backend.get_password(_SERVICE, _USERNAME) is not None
        except Exception as exc:
            raise SecurityStoreError("Unable to query Windows Credential Manager") from exc

    def provision(self, verifier: str, session_secret: str) -> None:
        record = self._encode(verifier, session_secret)
        if self.is_provisioned():
            raise SecurityStoreError("Operator credentials already exist; refusing overwrite")
        try:
            self._backend.set_password(_SERVICE, _USERNAME, record)
            stored = self._backend.get_password(_SERVICE, _USERNAME)
        except Exception as exc:
            raise SecurityStoreError("Unable to persist credentials in Windows Credential Manager") from exc
        if stored != record:
            raise SecurityStoreError("Credential Manager read-back verification failed")

    def load(self) -> dict[str, str]:
        try:
            raw = self._backend.get_password(_SERVICE, _USERNAME)
        except Exception as exc:
            raise SecurityStoreError("Unable to read Windows Credential Manager") from exc
        if raw is None:
            raise SecurityStoreError("Operator is not provisioned; run the local bootstrap command")
        return self._decode(raw)
