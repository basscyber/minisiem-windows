# Third-party notices

This directory records the upstream license texts for the frontend assets currently referenced by the dashboard. It does **not** grant a license to the Mini-SIEM project itself.

| Component | Pinned version | License | Upstream source |
|---|---:|---|---|
| Bootstrap CSS | 5.3.9 | MIT | https://github.com/twbs/bootstrap/tree/v5.3.9 |
| Bootstrap Icons (CSS, fonts and icon glyphs) | 1.13.2 | MIT | https://github.com/twbs/icons/tree/v1.13.2 |
| Chart.js browser bundle | 4.6.1 | MIT | https://github.com/chartjs/Chart.js/tree/v4.6.1 |
| Socket.IO browser client bundle | 4.8.4 | MIT | https://github.com/socketio/socket.io |

The corresponding upstream MIT license texts are included in this directory and were compared with the exact pinned source tags: Bootstrap `v5.3.9`, Bootstrap Icons `v1.13.2`, Chart.js `v4.6.1`, and Socket.IO client `socket.io-client@4.8.4`. Each retained text matches its upstream license file after normalizing line endings. The exact CDN bundle bytes are checked against the template's SRI values by `scripts/verify_frontend_sri.mjs`. Their byte lengths, SHA-256 values, final URLs and SRI digests are retained in [FRONTEND_ASSET_INDEX.md](FRONTEND_ASSET_INDEX.md). The Bootstrap Icons WOFF2 font is preloaded with its own SRI value because stylesheet SRI does not transitively protect font files.

## Python runtime dependencies

The hash-locked Python runtime dependency inventory is documented in [PYTHON_DEPENDENCY_AUDIT.md](PYTHON_DEPENDENCY_AUDIT.md), with exact wheel-file paths and SHA-256 evidence in [python/LICENSE_FILE_INDEX.md](python/LICENSE_FILE_INDEX.md). The Linux and Windows locks were installed at their exact pinned versions, and the actual license files bundled in those wheel distributions were reviewed for the legacy/classifier-only entries. Readable copies of those notices are retained under `licenses/python/`. The transitive bidict dependency declares MPL-2.0; its upstream license text at tag v0.24.1 is included in `python/bidict-MPL-2.0.txt`. The ordered-set 4.1.0 wheel omits a license file, so its release-era upstream MIT-LICENSE text is included in `python/ordered-set-MIT.txt`. et-xmlfile includes both an MIT license and a Python-derived code license notice; both are retained. These dependency licenses do not replace or determine the Mini-SIEM project's own license.

## Scope and limitations

- These notices cover the four direct browser assets referenced in `app/templates/dashboard.html`.
- The Python dependency index covers the exact locked runtime wheel license files for Linux and Windows; it is not a legal opinion or a substitute for reviewing future installer/binary packaging.
- The dashboard still loads these assets from version-pinned CDNs and verifies their Subresource Integrity (SRI) hashes in CI. Self-hosting has **not** been completed.
- Before redistributing vendored files, record their exact source URL, version/tag, SHA-256, SRI value where applicable, and the matching upstream license/NOTICE.
- This file is not the project's own license. Mini-SIEM itself is released under the MIT License in the root [LICENSE](../LICENSE) file.
