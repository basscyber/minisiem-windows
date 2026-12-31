# Export privacy profiles and response budgets

The export endpoints support two explicit profiles through the `profile` query parameter:

- `profile=forensic` (default): preserves the existing local forensic fields.
- `profile=redacted`: replaces direct user, host, file-path, network-address and selected free-text identifiers with `[REDACTED]`.

The redacted profile is data minimization, **not anonymization**. It retains process names, PIDs, timestamps, traffic volumes and other operational fields that may still identify a host or activity when correlated with external information. Review each export before sharing it.

The profile is supported by the process-history, connection, file-event, full-range, and dashboard report downloads. It applies to JSON fields and CSV/XLSX/PDF table columns. Unknown profile names return HTTP 400.

## Response limits

All export formats use an 8 MiB response ceiling. JSON is encoded and measured before response creation. CSV/XLSX/PDF perform a conservative preflight budget, enforce a 16,384-character per-cell ceiling, and check the final serialized response size. Oversized exports return HTTP 413 with `export_too_large`; narrow the time range or reduce the selected records.

Existing query limits remain in place (up to 5,000 records for specialized exports, 2,000 process and 2,000 file-event records for full exports, and existing PDF row/column/cell limits). These bounds limit response generation; they do not define a retention policy and do not delete or alter telemetry.

## Important limitations

- The forensic profile remains the default for compatibility with local investigation workflows.
- The redacted profile does not guarantee that every arbitrary string in every future model is non-identifying. New fields and export routes must be reviewed and added to the redaction policy where appropriate.
- PIDs, process names, timestamps, traffic volumes and report structure remain visible in the redacted profile.
- An 8 MiB response ceiling is not a strict process-memory ceiling. ORM records and intermediate worksheet objects can consume additional memory before serialization.
- The reports and export endpoints remain read-only. This change does not introduce retention cleanup, database mutation, or network exposure.

## Verification

Unit tests cover recursive JSON redaction, CSV/XLSX header normalization, preservation of forensic values, invalid profiles, UTF-8 JSON encoding, per-cell limits, aggregate budget limits, and rejection of an invalid profile before report snapshot collection.
