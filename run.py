"""Local-only Mini-SIEM entry point."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8")
    except Exception:
        pass

from app import create_app, socketio
from app.services import socketio_events  # noqa: F401 — registers handlers before app creation


def main():
    app = create_app("production")
    print("\n" + "=" * 55)
    print("  LIVE SERVER MONITOR & NETWORK ANALYZER")
    print("  Web: http://127.0.0.1:5000")
    print("  Local operator authentication required")
    print("=" * 55 + "\n")
    try:
        socketio.run(
            app,
            host="127.0.0.1",
            port=5000,
            debug=False,
            use_reloader=False,
            allow_unsafe_werkzeug=True,
        )
    finally:
        runtime = app.extensions.get("mini_siem_runtime")
        if runtime is not None:
            runtime.stop()


if __name__ == "__main__":
    main()
