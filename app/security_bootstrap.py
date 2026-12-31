"""One-time, no-echo first-run credential provisioning.

Run: python -m app.security_bootstrap
The password is never accepted as an argv value or written to disk in plaintext.
The application factory now loads these credentials before creating persistent state or starting collectors.
"""
from __future__ import annotations

import getpass
import sys

from app.security_auth import hash_password, new_session_secret
from app.security_store import SecurityStoreError, WindowsCredentialStore


def main() -> int:
    if sys.platform != "win32":
        print("ERROR: secure bootstrap is available only on Windows.", file=sys.stderr)
        return 2
    try:
        store = WindowsCredentialStore()
        if store.is_provisioned():
            print("Operator credentials already exist; no changes made.", file=sys.stderr)
            return 2
        first = getpass.getpass("Create Mini-SIEM operator passphrase (minimum 16 characters): ")
        second = getpass.getpass("Confirm passphrase: ")
        if first != second:
            print("ERROR: passphrases do not match.", file=sys.stderr)
            return 2
        if len(first) < 16:
            print("ERROR: passphrase must contain at least 16 characters.", file=sys.stderr)
            return 2
        verifier = hash_password(first)
        secret = new_session_secret()
        store.provision(verifier, secret)
        del first, second, verifier, secret
        print("Operator credentials provisioned in Windows Credential Manager.")
        print("Start the local application with: python run.py")
        print("The service remains loopback-only and API mutations remain disabled.")
        return 0
    except (SecurityStoreError, ValueError) as exc:
        print(f"ERROR: secure provisioning failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
