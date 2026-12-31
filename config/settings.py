"""Configuration defaults for the local single-operator Mini-SIEM."""
from __future__ import annotations

import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class BaseConfig:
    # The Windows Credential Manager adapter supplies the persistent secret.
    SECRET_KEY = None
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"

    SOCKETIO_PING_TIMEOUT = 10
    SOCKETIO_PING_INTERVAL = 5
    RATELIMIT_DEFAULT = "200/minute"
    RATELIMIT_STORAGE_URL = "memory://"

    APP_NAME = "LIVE SERVER MONITOR"
    APP_VERSION = "2.0.0"

    METRICS_INTERVAL = 1.0
    NETWORK_INTERVAL = 1.5
    PROCESS_INTERVAL = 3.0
    SECURITY_INTERVAL = 2.0
    SIMULATION_INTERVAL = 0.5
    PROCESS_HISTORY_INTERVAL = 5.0

    SAFE_MODE = True
    MAX_LOG_ENTRIES = 500
    MAX_ALERTS = 200
    MAX_NETWORK_HISTORY = 60
    MAX_CPU_HISTORY = 60

    # File Monitor is opt-in; no project or home path is watched by default.
    FILE_MONITOR_ENABLED = False
    FILE_MONITOR_PATHS = []
    FILE_MONITOR_INTERVAL = 5.0
    FILE_HASH_MAX_SIZE_MB = 10
    FILE_MONITOR_MAX_FILES_PER_SCAN = 5000

    DATA_RETENTION_DAYS = 30
    DATA_RETENTION_AUTO_CLEANUP = False
    DATA_RETENTION_CHECK_INTERVAL_HOURS = 24


class DevelopmentConfig(BaseConfig):
    DEBUG = False
    SQLALCHEMY_ECHO = False


class ProductionConfig(BaseConfig):
    DEBUG = False


class TestingConfig(BaseConfig):
    TESTING = True
    MINISIEM_ALLOWED_HOSTS = ("localhost", "127.0.0.1", "localhost:5000", "127.0.0.1:5000")
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    FILE_MONITOR_ENABLED = False
    FILE_MONITOR_PATHS = []
    DATA_RETENTION_AUTO_CLEANUP = False


config = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
    "default": ProductionConfig,
}
