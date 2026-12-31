"""Mini-SIEM application factory with fail-closed local authentication."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_socketio import SocketIO
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
socketio = SocketIO()
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")


def create_app(config_name="production", *, credential_store=None, worker_factories=None):
    """Create a local-only app; credentials are validated before persistent setup.

    worker_factories replaces the host collectors, for example in demo mode.
    """
    app = Flask(__name__, template_folder="templates", static_folder="static")

    from config.settings import config
    app.config.from_object(config[config_name])

    if credential_store is None:
        from app.security_store import WindowsCredentialStore
        credential_store = WindowsCredentialStore()

    # Fail closed before creating user-data directories, logs, or database files.
    credential_store.load()

    from app.infraestructura.datos_usuario import directorio_datos_usuario
    data_dir = directorio_datos_usuario()
    app.config["MINISIEM_DATA_DIR"] = str(data_dir)
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{(data_dir / 'lsmon.db').as_posix()}"
    app.config["LOG_DIR"] = str(data_dir / "logs")

    if app.config.get("FILE_MONITOR_ENABLED") is True:
        raw_paths = app.config.get("FILE_MONITOR_PATHS") or []
        if not raw_paths:
            raise RuntimeError("File Monitor requires explicit configured directories")
        validated = []
        for raw_path in raw_paths:
            path = Path(raw_path).expanduser().resolve(strict=True)
            if not path.is_dir():
                raise RuntimeError("Every File Monitor path must be an existing directory")
            validated.append(str(path))
        app.config["FILE_MONITOR_PATHS"] = validated
    else:
        app.config["FILE_MONITOR_PATHS"] = []

    # Socket.IO must initialize before its registered handlers can be wrapped.
    socketio.init_app(
        app,
        cors_allowed_origins=[
            "http://localhost:5000",
            "http://127.0.0.1:5000",
        ],
        async_mode="threading",
        logger=False,
        engineio_logger=False,
        ping_timeout=app.config["SOCKETIO_PING_TIMEOUT"],
        ping_interval=app.config["SOCKETIO_PING_INTERVAL"],
    )

    from app.services.runtime_factory import create_runtime_supervisor
    runtime = create_runtime_supervisor(app, socketio, worker_factories=worker_factories)

    from app.security_flask import install_flask_security
    install_flask_security(
        app,
        credential_store,
        socketio=socketio,
        start_collectors=runtime.start,
        stop_collectors=runtime.stop,
        allowed_hosts=app.config.get("MINISIEM_ALLOWED_HOSTS", ("127.0.0.1:5000", "localhost:5000")),
    )
    app.extensions["mini_siem_runtime"] = runtime

    db.init_app(app)
    limiter.init_app(app)

    from app.blueprints.main import main_bp
    from app.blueprints.api import api_bp
    from app.blueprints.reports import reports_bp
    from app.blueprints.export import export_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(api_bp, url_prefix="/api/v1")
    app.register_blueprint(reports_bp, url_prefix="/reports")
    app.register_blueprint(export_bp, url_prefix="/export")

    # Import models before create_all so every table is registered.
    from app import models as _models  # noqa: F401

    _setup_logging(app)

    with app.app_context():
        db.create_all()
        _validate_database_startup(app)

    return app


def _setup_logging(app):
    log_dir = Path(app.config["LOG_DIR"])
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = str((log_dir / "app.log").resolve())
    formatter = logging.Formatter(
        "[%(asctime)s] %(levelname)s [%(threadName)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    if not any(
        isinstance(handler, RotatingFileHandler)
        and getattr(handler, "baseFilename", None) == log_path
        for handler in root_logger.handlers
    ):
        handler = RotatingFileHandler(log_path, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8", delay=True)
        handler.setFormatter(formatter)
        handler.setLevel(logging.INFO)
        root_logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)
    app.logger.propagate = True
    for noisy in ("werkzeug", "engineio", "socketio", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _validate_database_startup(app):
    logger = logging.getLogger(__name__)
    required_tables = {
        "metric_snapshots", "security_events", "blacklisted_ips",
        "whitelisted_ips", "app_logs", "process_history",
        "process_connections", "file_events",
    }
    try:
        inspector = db.inspect(db.engine)
        existing = set(inspector.get_table_names())
        missing = required_tables - existing
        if missing:
            logger.error("Database startup validation: missing tables %s", sorted(missing))
        else:
            logger.info("Database startup validation: all required tables present")
    except Exception:
        logger.exception("Database startup validation failed")
