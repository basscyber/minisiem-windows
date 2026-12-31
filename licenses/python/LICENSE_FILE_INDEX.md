# Python wheel license-file evidence index

**Evidence source:** GitHub Actions run [#18](https://github.com/basscyber/minisiem-windows/actions/runs/52987502544), generated 2026-12-31.  
**Linux audit artifact:** `python-license-audit-linux`, artifact ID `18338647488`.  
**Windows audit artifact:** `python-license-audit-windows`, artifact ID `18338114259`.  
**Linux license bundle:** artifact ID `18338653972`.  
**Windows license bundle:** artifact ID `18338883571`.  
**Retention:** these Actions artifacts expire after seven days; this index preserves the package/version/path/SHA-256 evidence.

Hashes below are SHA-256 values of the original license files inside the exact installed wheels from the committed hash-locked Python 3.12 environments. The readable copies under this directory are UTF-8/LF text copies where platform packaging used different line endings; therefore a normalized copy's hash may differ from the original wheel-file hash.

## Legacy License field or classifier-only packages

| Package | Version | Metadata evidence | Wheel license file | SHA-256 |
|---|---:|---|---|---|
| blinker | 1.9.0 | MIT classifier only | `blinker-1.9.0.dist-info/LICENSE.txt` | `9eb73a1f38597a4aa17025d2ae1be3839624c795e985d4f0e9769ce29faca467` |
| et-xmlfile | 2.0.0 | Legacy `MIT` field + classifier | `et_xmlfile-2.0.0.dist-info/LICENCE.rst` | `0c84bb42f5d367e5ebf9fc2dde35b16141df5ee0fdc189250858bc6c5560f69e` |
| et-xmlfile | 2.0.0 | Python-derived code notice | `et_xmlfile-2.0.0.dist-info/LICENCE.python` | `4ccdaaebc0f44b83720ec0399bb7ab329adce067dd62f73c5535a2dc05628ab2` |
| Flask-SQLAlchemy | 3.1.1 | BSD classifier only | `flask_sqlalchemy-3.1.1.dist-info/LICENSE.rst` | `489a8e1108509ed98a37bb983e11e0f7e1d31f0bd8f99a79c8448e7ff37d07ea` |
| h11 | 0.16.0 | Legacy `MIT` field | `h11-0.16.0.dist-info/licenses/LICENSE.txt` | `37db5bb85926db28a427a25867f10b1232003aea1be69ccb851138adb8e6f361` |
| itsdangerous | 2.2.0 | BSD classifier only | `itsdangerous-2.2.0.dist-info/LICENSE.txt` | `63af09891b6be8ad1a4252ed43af0f4efba7fc948e228367bed7f3c5ae0b09d7` |
| jaraco-classes | 3.4.0 | MIT classifier only | `jaraco.classes-3.4.0.dist-info/LICENSE` | `86da0f01aeae46348a3c3d465195dc1ceccde79f79e87769a64b8da04b2a4741` |
| Jinja2 | 3.1.6 | BSD classifier only | `jinja2-3.1.6.dist-info/licenses/LICENSE.txt` | `3b49dcee4105eb37bac10faf1be260408fe85d252b8e9df2e0979fc1e094437b` |
| openpyxl | 3.1.5 | Legacy `MIT` field + classifier | `openpyxl-3.1.5.dist-info/LICENCE.rst` | `0c84bb42f5d367e5ebf9fc2dde35b16141df5ee0fdc189250858bc6c5560f69e` |
| ordered-set | 4.1.0 | MIT classifier only; no wheel license file | None | N/A; release-era upstream text is included separately |
| psutil | 7.2.2 | Legacy `BSD-3-Clause` field | Linux `psutil-7.2.2.dist-info/LICENSE` | `b89c063b3786e28e0c0a38f1931db61fed35e69dd2a2966fbecffee0f46c8d10` |
| psutil | 7.2.2 | Legacy `BSD-3-Clause` field | Windows `psutil-7.2.2.dist-info/LICENSE` | `c7adc4d5d1337a548b967421f1fbe258b93033a0417708fd6f4e38f8ecbceb80` |
| pywin32-ctypes | 0.2.3 | Legacy `BSD-3-Clause` field | `pywin32_ctypes-0.2.3.dist-info/LICENSE.txt` | `dfa83b3e2709adfcdb838d9ad55823ca674abb780e60563d9dd9544ccbf785e9` |

## SPDX packages with a retained license text

Earlier versions of these packages declared their license only through a classifier or the legacy field. The current versions declare `MIT` as an SPDX expression, and their license files have not changed.

| Package | Version | Metadata evidence | Wheel license file | SHA-256 |
|---|---:|---|---|---|
| Flask-SocketIO | 5.7.3 | SPDX `MIT` | `flask_socketio-5.7.3.dist-info/licenses/LICENSE` | `68d0966e480a8d2fd3d5c26d002c996ef08cdfa2b15a77d0d0b593b9abee60a4` |
| python-engineio | 4.16.1 | SPDX `MIT` | `python_engineio-4.16.1.dist-info/licenses/LICENSE` | `c9e97d3dbc1fbbcdb4f7808b282cd646db887aff4f5313fe6bbe8d4c31405a9c` |
| python-socketio | 5.20.0 | SPDX `MIT` | `python_socketio-5.20.0.dist-info/licenses/LICENSE` | `c9e97d3dbc1fbbcdb4f7808b282cd646db887aff4f5313fe6bbe8d4c31405a9c` |

## Text files retained in this repository

| Text file | Packages covered |
|---|---|
| `blinker-1.9.0-MIT.txt` | blinker |
| `flask-socketio-MIT.txt` | Flask-SocketIO |
| `pallets-BSD-3-Clause.txt` | Flask / Flask-SQLAlchemy shared license text |
| `h11-0.16.0-MIT.txt` | h11 |
| `itsdangerous-2.2.0-BSD-3-Clause.txt` | itsdangerous |
| `jaraco-classes-3.4.0-MIT.txt` | jaraco-classes |
| `jinja2-3.1.6-BSD-3-Clause.txt` | Jinja2 (same wheel text hash as Werkzeug) |
| `openpyxl-et-xmlfile-MIT.txt` | openpyxl and et-xmlfile |
| `psutil-7.2.2-BSD-3-Clause.txt` | psutil; normalized LF copy of the wheel notice |
| `python-engineio-socketio-MIT.txt` | python-engineio and python-socketio |
| `pywin32-ctypes-0.2.3-BSD-3-Clause.txt` | pywin32-ctypes |
| `et-xmlfile-2.0.0-Python-License.txt` | Python-derived code license notice distributed by et-xmlfile |
| `ordered-set-MIT.txt` | ordered-set release-era upstream MIT notice |
| `bidict-MPL-2.0.txt` | bidict MPL-2.0 notice |

## Review conclusion and limits

- The legacy/classifier-only license claims above were checked against the actual license files included in the exact pinned wheel distributions for Linux and Windows.
- The wheel's own license file is primary distribution evidence; this is stronger than relying only on a PyPI classifier or legacy `License` field.
- The index does not claim that every file was byte-for-byte compared with a separate Git repository tag. The recorded SHA-256 values let a reviewer reproduce the exact wheel-file evidence.
- `et-xmlfile` carries both its MIT notice and a separate Python-derived code notice. Keep both if redistributing that dependency.
- `packaging` and `cryptography` declare SPDX alternatives (`Apache-2.0 OR BSD-2-Clause` and `Apache-2.0 OR BSD-3-Clause`, respectively); their wheel bundles contain both corresponding license texts. Preserve the alternatives rather than treating them as conjunctive obligations.
- The Python dependencies are installed from PyPI and are not vendored as wheel binaries in this source repository.
- This is a technical license inventory, not legal advice or a legal approval of the product's distribution model.
