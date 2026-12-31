"""Authenticated Socket.IO request handlers.

The global telemetry broadcaster was removed. Telemetry is emitted by the
stoppable per-SID SecurityBroadcaster owned by the runtime supervisor.
"""
import logging

from flask_socketio import emit
from app import socketio
from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)


@socketio.on("connect")
def on_connect():
    logger.info("Authenticated local operator connected")
    shared_state.add_log("INFO", "system", "Operador local conectado via WebSocket", "SocketIO")
    emit("metrics_update", shared_state.get_metrics())
    emit("sync_update", shared_state.get_race_stats())
    emit("simulation_update", shared_state.get_simulation_status())
    emit("threads_update", shared_state.get_thread_status())


@socketio.on("disconnect")
def on_disconnect():
    logger.info("Local operator disconnected")


@socketio.on("request_logs")
def on_request_logs(data):
    limit = data.get("limit", 100) if data else 100
    category = data.get("category", "all") if data else "all"
    level = data.get("level", "all") if data else "all"
    try:
        limit = max(1, min(int(limit), 200))
    except (TypeError, ValueError):
        limit = 100
    logs = shared_state.get_logs(limit, category, level)
    emit("logs_response", {"logs": logs})


@socketio.on("request_processes")
def on_request_processes():
    emit("processes_response", {"processes": shared_state.get_processes()[:100]})


@socketio.on("request_connections")
def on_request_connections():
    network = shared_state.get_network_data()
    emit("connections_response", {"connections": network["connections"][:100]})
