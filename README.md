# Mini-SIEM

A local-first defensive telemetry and host-monitoring application for a single Windows workstation. Mini-SIEM is a security-engineering project focused on collecting host activity safely and presenting it through a protected local dashboard.

![Mini-SIEM home panel with synthetic demo data](docs/images/dashboard.png)

| Security panel | Process history |
|---|---|
| ![Security alerts by severity](docs/images/security.png) | ![Process history with network totals](docs/images/process-history.png) |

*All screenshots use the bundled demo mode: synthetic processes and IP addresses reserved for documentation. The dashboard interface is in Spanish.*

## Capabilities

- Live host metrics, process inventory and process history.
- Network connection metadata and security alerts.
- SQLite-backed local telemetry and reporting.
- CSV, XLSX, JSON and PDF exports with query, row, per-cell and response-size limits.
- Optional `profile=redacted` export minimization for sharing reviewed telemetry, while retaining the default local forensic profile.
- Optional file-activity monitoring, disabled by default and restricted to explicitly configured paths.
- Runtime data and rotating logs stored outside the source tree under %LOCALAPPDATA%\MiniSIEM.

## Architecture

```mermaid
flowchart LR
    subgraph Collectors["Supervised collector threads"]
        M[Metrics]
        P[Processes and history]
        N[Network]
        F["Files (opt-in)"]
    end
    Collectors --> S[Lock-protected shared state]
    S --> D[Security detections]
    D --> S
    Collectors --> DB[(Local SQLite)]
    S --> RT[Authenticated Socket.IO]
    S --> API[Read-only Flask API]
    DB --> API
    DB --> X[Reports and exports]
    RT --> UI[Local dashboard]
    API --> UI
    X --> UI
    V[Windows Credential Manager] --> A[Session, CSRF, host and origin checks]
    A -.guards.-> RT
    A -.guards.-> API
    A -.guards.-> X
```

- **Application/API:** Flask blueprints for dashboard, API, reports and exports.
- **Collectors:** start only after a successful login and stop with the session; file monitoring is opt-in.
- **Persistence:** SQLAlchemy with a local SQLite database.
- **Realtime updates:** Flask-SocketIO, bound to the authenticated local session.
- **Credential storage:** Windows Credential Manager for the operator credential verifier and session-signing secret.

## Security engineering

- **Identity and sessions:** salted scrypt password verifier, Windows Credential Manager, authenticated sessions, CSRF protection and request rate limiting.
- **Browser security:** Content Security Policy with nonces, no unsafe-inline script/style policy, and Subresource Integrity for pinned CDN assets.
- **Input and output handling:** strict API filter validation, bounded pagination/exports, an optional redacted export profile, HTML escaping for dynamic telemetry, and spreadsheet formula neutralization.
- **Browser regression testing:** Chromium-based hostile API/Socket.IO payload tests execute the production dashboard JavaScript and verify that untrusted values remain inert text.
- **Browser login testing:** CI starts the demo application and checks sign-in, rejected credentials, the live Socket.IO session, logout and session revocation in Chromium.
- **Operational safeguards:** deny-by-default administrative API mutations, read-only ACL inspection, read-only retention inventory, and automatic database cleanup disabled.
- **Supply-chain checks:** pinned dependencies, platform-specific hash-locked installs, Gitleaks secret scanning, Bandit static analysis, pip-audit for both the Linux and Windows locks, and frontend SRI verification.
- **Privacy checks:** CI blocks email addresses, user profile paths, private file types and image metadata in tracked files, and commit emails that are not GitHub noreply addresses.

## Security model and limitations

Mini-SIEM is designed for **one local operator on one Windows machine**:

- The web server binds to 127.0.0.1:5000; use only from the same machine.
- Windows Credential Manager is required for secure first-run provisioning.
- HTTP routes require an authenticated session; state-changing HTTP requests require CSRF validation.
- Socket.IO connections and events are bound to the authenticated local session.
- Administrative actions and retention cleanup remain disabled.
- File monitoring is opt-in; no directories are watched by default.
- **Known limitation (H-03):** the data-directory ACL check is not automatic. Run `scripts/verify_data_acl.ps1` manually after installing on a new machine; the application does not verify permissions at startup.
- **Known limitation (H-04):** the login throttle counter is kept in memory, keyed by remote address, and resets when the application restarts. All local clients share the same counter, so a local process can temporarily lock out the operator.

This is not a multi-user service, a multi-worker deployment, a managed SOC platform, or a certified SIEM/EDR. Do not expose it to a LAN, reverse proxy, tunnel or the public Internet. It does not protect against malicious code already running as the same Windows user, and local telemetry should not be treated as tamper-proof evidence.

## Requirements

- Windows environment with Python 3.12.
- PowerShell 7 for the Windows ACL verification test.
- Node.js for the frontend SRI verification script.
- PowerShell 7 for the read-only ACL and SID identity verification tests.

## Install and run

From the repository root in PowerShell:

    py -3.12 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install --require-hashes -r requirements-lock-windows.txt
    python -m app.security_bootstrap
    python run.py

The bootstrap command provisions the local operator credential in Windows Credential Manager. It does not store the plaintext passphrase. Open only:

    http://127.0.0.1:5000

The application stores its SQLite database and rotating logs in:

    %LOCALAPPDATA%\MiniSIEM

Do not move the listener to a LAN address or run it behind a proxy.

## Try it with synthetic data

After installing the dependencies, run the demo instead of the real monitor:

    python -m scripts.run_demo

It prints a random passphrase and serves the real dashboard at `http://127.0.0.1:5000`. Host collectors are not started, no credential is stored, and the temporary database is removed on a normal exit.

## Tests and checks

    python -m unittest discover -s tests -v
    pwsh -NoProfile -File .\tests\test_data_acl.ps1
    pwsh -NoProfile -File .\tests\test_acl_identity_resolver.ps1
    pwsh -NoProfile -File .\scripts\verify_data_acl.ps1
    node .\scripts\verify_frontend_sri.mjs

The ACL checker inspects access-control entries; it does not calculate effective Windows access or expand nested group membership. A passing fixture is not proof that a particular machine's data directory is correctly secured. See [docs/ACL_IDENTITY_RESOLUTION.md](docs/ACL_IDENTITY_RESOLUTION.md) for investigating SIDs that do not resolve.

## Data safety

- Existing databases are not migrated, renamed or deleted automatically.
- The retention inventory is read-only.
- Automatic database cleanup is disabled.
- Forensic exports can contain local usernames, process identifiers, remote IP addresses, full file paths, timestamps and file hashes. Treat them as sensitive host data.
- The optional `profile=redacted` minimizes selected direct identifiers, but it is **not anonymization**: process names, PIDs, timestamps and traffic volumes remain and may identify activity when correlated with other data. Review every export before sharing.
- Review and back up local data before any manual migration or maintenance operation.

## License

Mini-SIEM is released under the [MIT License](LICENSE). Third-party components keep their own licenses; see [licenses/THIRD_PARTY_NOTICES.md](licenses/THIRD_PARTY_NOTICES.md). Third-party frontend license texts were matched against the pinned upstream tags; exact CDN bundle SRI and SHA-256 evidence is recorded in [licenses/FRONTEND_ASSET_INDEX.md](licenses/FRONTEND_ASSET_INDEX.md). The locked Python wheel license texts and hashes are indexed in [licenses/PYTHON_DEPENDENCY_AUDIT.md](licenses/PYTHON_DEPENDENCY_AUDIT.md) and [licenses/python/LICENSE_FILE_INDEX.md](licenses/python/LICENSE_FILE_INDEX.md). These inventories are not legal approval. See [docs/EXPORT_HARDENING.md](docs/EXPORT_HARDENING.md) for export profile limits and privacy caveats.
