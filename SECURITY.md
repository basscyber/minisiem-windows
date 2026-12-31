# Security policy

## Supported deployment model

Mini-SIEM is intended for a single local operator on a Windows workstation. The supported runtime binds to loopback only and is not designed for LAN, reverse-proxy, tunnel, Internet-facing, multi-user or multi-worker deployment.

Do not include real host telemetry, database files, logs, credentials, access tokens, personal data or private network details in vulnerability reports.

## Reporting a vulnerability

Please do not publish exploit details or sensitive evidence in a public issue. If GitHub private vulnerability reporting is enabled for this repository, use it. Otherwise, contact the maintainer through the GitHub profile to request a private reporting channel before sharing technical details.

A useful report includes:
- affected revision and component;
- concise security impact;
- minimal reproduction using synthetic data;
- expected versus observed behavior;
- suggested mitigation, if known.

## Release requirements

A release must not be considered ready until:
- HTTP routes, report/export endpoints and Socket.IO events have an explicit access-control model;
- dynamic dashboard updates are safe against untrusted telemetry;
- tests cover unauthenticated access and malicious input;
- dependency and secret scans pass;
- no local logs, databases, backups, credentials or machine-specific artifacts are included;
- Windows installation and runtime behavior are validated;
- an independent adversarial review has been completed.
