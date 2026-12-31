# Python runtime dependency license inventory

**Evidence run:** CI run [#18](https://github.com/basscyber/minisiem-windows/actions/runs/52987502544) on Linux and Windows, 2026-12-31  
**Lock refresh:** Flask-SocketIO, python-engineio, python-socketio and SQLAlchemy updated; both hash-locked files verified.  
**Scope:** packages installed from the committed Python 3.12 runtime locks. No Python dependency wheels are vendored in this repository.

This is an inventory of exact locked package metadata and the license files included in the installed Linux/Windows wheel distributions. It is not a legal opinion or approval of the Mini-SIEM project's own license. See [LICENSE_FILE_INDEX.md](python/LICENSE_FILE_INDEX.md) for retained hashes and text-file mappings.

## Environment results

| Environment | Locked packages | Installed/version mismatches | SPDX expression | Legacy License field | Classifier only | Bundled license file |
|---|---:|---:|---:|---:|---:|---:|
| Linux | 36 | 0 | 26 | 4 | 6 | 35/36 |
| Windows | 32 | 0 | 21 | 5 | 6 | 31/32 |

All locked packages were installed at the exact pinned versions in the corresponding CI job. ordered-set==4.1.0 is the only package without a license file in the installed wheel on either platform. PyPI release metadata identifies MIT, and the upstream MIT-LICENSE file at release-era commit 2a49243c77d526c935341749a366762edc17aecd (2022-01-25, immediately before the 2022-01-26 PyPI release) is included as licenses/python/ordered-set-MIT.txt.

## Shared runtime packages

| Package | Version | License evidence | Metadata quality |
|---|---:|---|---|
| bidict | 0.24.1 | MPL-2.0 | SPDX expression; upstream text included in licenses/python/bidict-MPL-2.0.txt |
| blinker | 1.9.0 | MIT | Classifier only |
| click | 8.5.1 | BSD-3-Clause | SPDX expression |
| deprecated | 3.0.1 | MIT | SPDX expression |
| et-xmlfile | 2.0.0 | MIT + PSF notice for Python standard-library-derived code | Legacy License field; both LICENCE.rst and LICENCE.python included in wheel |
| Flask | 3.1.3 | BSD-3-Clause | SPDX expression |
| Flask-Limiter | 4.1.1 | MIT | SPDX expression |
| Flask-SocketIO | 5.7.3 | MIT | SPDX expression |
| Flask-SQLAlchemy | 3.1.1 | BSD | Classifier only |
| h11 | 0.16.0 | MIT | Legacy License field |
| itsdangerous | 2.2.0 | BSD | Classifier only |
| jaraco-classes | 3.4.0 | MIT | Classifier only |
| jaraco-context | 6.1.2 | MIT | SPDX expression |
| jaraco-functools | 4.6.0 | MIT | SPDX expression |
| Jinja2 | 3.1.6 | BSD | Classifier only |
| keyring | 25.7.0 | MIT | SPDX expression |
| limits | 5.8.0 | MIT | SPDX expression |
| MarkupSafe | 3.0.4 | BSD-3-Clause | SPDX expression |
| more-itertools | 11.2.1 | MIT | SPDX expression |
| openpyxl | 3.1.5 | MIT | Legacy License field |
| ordered-set | 4.1.0 | MIT | Classifier only; release-era upstream MIT text recovered and included |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | SPDX expression |
| psutil | 7.2.2 | BSD-3-Clause | Legacy License field |
| python-engineio | 4.16.1 | MIT | SPDX expression |
| python-socketio | 5.20.0 | MIT | SPDX expression |
| simple-websocket | 1.3.1 | MIT | SPDX expression |
| SQLAlchemy | 2.1.10 | MIT | SPDX expression |
| typing-extensions | 4.16.0 | PSF-2.0 | SPDX expression |
| Werkzeug | 3.1.9 | BSD-3-Clause | SPDX expression |
| wrapt | 2.5.2 | BSD-2-Clause | SPDX expression |
| wsproto | 1.3.2 | MIT | SPDX expression |

## Platform-specific packages

| Platform | Package | Version | License evidence | Metadata quality |
|---|---|---:|---|---|
| Linux | cffi | 2.1.1 | MIT-0 | SPDX expression |
| Linux | cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | SPDX expression |
| Linux | jeepney | 0.9.0 | MIT | SPDX expression |
| Linux | pycparser | 3.12 | BSD-3-Clause | SPDX expression |
| Linux | SecretStorage | 3.5.0 | BSD-3-Clause | SPDX expression |
| Windows | pywin32-ctypes | 0.2.3 | BSD-3-Clause | Legacy License field |

## Review notes

- The installed-distribution audit records each package's declared SPDX expression or legacy/classifier evidence, plus the paths and SHA-256 hashes of license-like files present in its exact wheel. CI uploads the Linux and Windows wheel license files as short-retention review artifacts; the index preserves the hashes after artifact expiry.
- SPDX expressions with alternatives (for example, Apache-2.0 OR BSD-3-Clause) must be preserved as alternatives; conjunctive expressions must retain all required licenses.
- Classifier-only and legacy License fields are weaker metadata than an SPDX expression. For this lock, the actual license texts bundled in the exact installed Linux/Windows wheel distributions were reviewed and retained under licenses/python/. This confirms the distribution-provided license notices, but is not a byte-for-byte comparison against separate upstream Git source tags.
- The ordered-set wheel contains no license file; its release-era upstream MIT-LICENSE text has been recovered and included. The wheel's metadata remains classifier-only.
- et-xmlfile includes its MIT license and an additional Python Software Foundation license text for standard-library-derived code. Keep both notices if redistributing that dependency.
- bidict is a transitive dependency of python-socketio. Its MPL-2.0 license is recorded separately. No bidict source has been copied or modified in this project; this dependency does not automatically relicense the Mini-SIEM project.
- Eventlet was removed from requirements.txt: the application explicitly configures Socket.IO to use threading and has no Eventlet imports. Its now-unneeded transitive dependencies dnspython and greenlet disappeared from both regenerated locks.
- The Python dependencies are installed from PyPI using hash-locked requirements. This repository does not redistribute their wheel binaries.
- Mini-SIEM itself is released under the MIT License in the root [LICENSE](../LICENSE) file. Third-party licenses are not the project's license.

## Updating this inventory

The unit tests fail when a locked version changes and this inventory does not. For each dependency update:

1. Download the `python-license-audit-*` and `python-license-bundle-*` artifacts from the Linux and Windows CI jobs of the update.
2. Compare the declared license and the license file hashes of each changed package with this inventory, and read any license text that changed.
3. Update the versions, evidence and totals here and in [LICENSE_FILE_INDEX.md](python/LICENSE_FILE_INDEX.md).

The tests compare versions only. They do not check that a license is acceptable.

## Remaining legal release checks

1. Complete legal review of the project's intended distribution model and verify that every notice required for any future bundled executable or installer is included. The exact wheel-file evidence for current runtime locks is indexed in python/LICENSE_FILE_INDEX.md.
2. Confirm whether the release package will bundle any Python dependencies. If it does, include all required notices and license texts for those bundled distributions.
