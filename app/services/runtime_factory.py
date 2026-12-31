"""Construct the supervised Mini-SIEM runtime after security is installed."""
from __future__ import annotations

from itertools import count

from app.security_broadcast import SecurityBroadcaster
from app.security_runtime import RuntimeSupervisor
from app.services.shared_state import shared_state


def create_runtime_supervisor(app, socketio, *, worker_factories=None) -> RuntimeSupervisor:
    """Create workers and an authenticated broadcaster without starting them."""
    from app.services.metrics_thread import MetricsThread
    from app.services.network_thread import NetworkThread
    from app.services.process_thread import ProcessThread
    from app.services.security_thread import SecurityThread
    from app.services.simulation_thread import SimulationThread
    from app.services.process_history_thread import ProcessHistoryThread

    factories = {
        "metrics": lambda: MetricsThread(interval=app.config.get("METRICS_INTERVAL", 1.0)),
        "network": lambda: NetworkThread(interval=app.config.get("NETWORK_INTERVAL", 1.5)),
        "process": lambda: ProcessThread(interval=app.config.get("PROCESS_INTERVAL", 3.0)),
        "security": lambda: SecurityThread(interval=app.config.get("SECURITY_INTERVAL", 2.0)),
        "simulation": lambda: SimulationThread(interval=app.config.get("SIMULATION_INTERVAL", 0.5)),
        "process_history": lambda: ProcessHistoryThread(
            app=app,
            interval=app.config.get("PROCESS_HISTORY_INTERVAL", 5.0),
        ),
    }

    # File monitoring is opt-in. The configured paths must be explicit and
    # non-empty; no project-root or home-directory defaults are synthesized.
    if app.config.get("FILE_MONITOR_ENABLED") is True:
        watch_paths = tuple(app.config.get("FILE_MONITOR_PATHS") or ())
        if not watch_paths:
            raise RuntimeError("File Monitor enabled without explicit watch paths")
        from app.services.file_monitor_thread import FileMonitorThread
        factories["file_monitor"] = lambda: FileMonitorThread(
            app=app,
            watch_paths=list(watch_paths),
            interval=app.config.get("FILE_MONITOR_INTERVAL", 5.0),
            hash_max_size_mb=app.config.get("FILE_HASH_MAX_SIZE_MB", 10),
            max_files_per_scan=app.config.get("FILE_MONITOR_MAX_FILES_PER_SCAN", 5000),
        )

    if worker_factories is not None:
        factories = dict(worker_factories)

    tick = count()

    def snapshot_provider():
        metrics = shared_state.get_metrics()
        network = shared_state.get_network_data()
        alerts = shared_state.get_alerts(8)
        race = shared_state.get_race_stats()
        threads = shared_state.get_thread_status()
        simulation = shared_state.get_simulation_status()
        payload = {
            "metrics_update": metrics,
            "network_update": {
                "connection_count": len(network["connections"]),
                "top_ips": network["top_ips"],
                "top_ports": network["top_ports"],
                "top_protocols": network["top_protocols"],
                "bandwidth_in": network["bandwidth_in"],
                "bandwidth_out": network["bandwidth_out"],
                "requests_per_second": network["requests_per_second"],
            },
            "alerts_update": {
                "alerts": alerts,
                "count": len(shared_state.security_alerts),
            },
            "sync_update": race,
            "threads_update": threads,
            "simulation_update": simulation,
        }
        if next(tick) % 5 == 0:
            payload["history_update"] = shared_state.get_history(limit=30)
        return payload

    def authenticated_sids():
        security = app.extensions.get("mini_siem_security")
        if not isinstance(security, dict):
            return ()
        provider = security.get("authenticated_socket_sids")
        return provider() if callable(provider) else ()

    broadcaster = SecurityBroadcaster(
        socketio,
        snapshot_provider,
        authenticated_sids,
        interval_seconds=1.0,
    )
    return RuntimeSupervisor(
        factories,
        broadcaster=broadcaster,
        join_timeout=5.0,
    )
