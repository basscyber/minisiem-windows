"""
REST API Blueprint - Endpoints API
"""

import time
from datetime import datetime, timezone
import signal
import psutil
from flask import Blueprint, jsonify, request, current_app
from app.services.shared_state import shared_state
from app import limiter, db

api_bp = Blueprint("api", __name__)

MAX_PID_VALUE = 2_147_483_647  # signed 32-bit DB integer compatibility


def _validate_path_identifier(value: int, name: str = "resource_id"):
    """Reject path identifiers outside the signed 32-bit database integer range."""
    if value < 1 or value > MAX_PID_VALUE:
        return jsonify({"error": f"invalid_{name}"}), 400
    return None


def _optional_positive_int_arg(name: str):
    """Return an optional positive integer query filter; reject invalid values."""
    raw = request.args.get(name)
    if raw is None:
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"invalid_{name}_filter") from None
    if value < 1 or value > MAX_PID_VALUE:
        raise ValueError(f"invalid_{name}_filter")
    return value


def _validated_choice_arg(name: str, allowed: set[str]) -> str:
    """Return a normalized optional choice filter or reject unknown values."""
    raw = request.args.get(name)
    value = raw.strip().lower() if raw is not None else ""
    if value and value not in allowed:
        raise ValueError(f"invalid_{name}_filter")
    return value


def _optional_iso_datetime_arg(name: str):
    """Parse an optional ISO datetime filter without silently dropping errors."""
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return None
    if len(raw) > 64:
        raise ValueError("invalid_datetime_filter")
    try:
        return datetime.fromisoformat(raw.strip())
    except ValueError:
        raise ValueError("invalid_datetime_filter") from None


def _validated_datetime_range():
    """Parse an optional range and normalize aware timestamps to UTC-naive DB values."""
    start = _optional_iso_datetime_arg("start")
    end = _optional_iso_datetime_arg("end")
    if start is not None and end is not None:
        if (start.tzinfo is None) != (end.tzinfo is None):
            raise ValueError("datetime_filters_must_use_compatible_timezones")
    try:
        if start is not None and start.tzinfo is not None:
            start = start.astimezone(timezone.utc).replace(tzinfo=None)
        if end is not None and end.tzinfo is not None:
            end = end.astimezone(timezone.utc).replace(tzinfo=None)
    except OverflowError:
        # Extreme dates with an offset cannot be represented in UTC; reject them.
        raise ValueError("invalid_datetime_filter") from None
    if start is not None and end is not None and start > end:
        raise ValueError("start_must_not_exceed_end")
    return start, end


def _bounded_text_arg(name: str, maximum: int = 256) -> str:
    """Return a trimmed text filter with a strict length bound."""
    value = request.args.get(name, "").strip()
    if len(value) > maximum:
        raise ValueError(f"{name}_filter_too_long")
    return value


def _bounded_int_arg(name: str, default: int, minimum: int, maximum: int) -> int:
    """Parse a query integer and clamp it to a safe, documented range."""
    value = request.args.get(name, default, type=int)
    if value is None:
        value = default
    return max(minimum, min(value, maximum))


# ==================== S0-01: READ-ONLY RELEASE CONTAINMENT ====================
# Authentication and CSRF are now enforced by the application-level adapter.
# This separate deny-by-default guard intentionally keeps ALL API mutations
# disabled in the current release candidate, including process termination,
# simulation, policy changes, alert clearing and retention cleanup. Do not
# remove it without route-specific authorization, risk review and tests.
@api_bp.before_request
def _s0_01_readonly_guard():
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        return jsonify({
            "error": "forbidden",
            "message": "API is temporarily read-only (GET/HEAD/OPTIONS only). "
                       "Write operations are disabled under containment ticket S0-01."
        }), 403


# ==================== SYSTEM METRICS ====================

@api_bp.route("/metrics")
def get_metrics():
    return jsonify(shared_state.get_metrics())


@api_bp.route("/metrics/history")
def get_metrics_history():
    return jsonify({
        "cpu": list(shared_state.cpu_history),
        "ram": list(shared_state.ram_history),
        "net_sent": list(shared_state.net_sent_history),
        "net_recv": list(shared_state.net_recv_history),
    })


@api_bp.route("/hardware")
def get_hardware():
    """Info hardware completa"""
    return jsonify(shared_state.hardware_info or {})


# ==================== NETWORK ====================

@api_bp.route("/network")
def get_network():
    return jsonify(shared_state.get_network_data())


@api_bp.route("/network/connections")
def get_connections():
    data = shared_state.get_network_data()
    limit = _bounded_int_arg("limit", 50, 1, 250)
    return jsonify(data["connections"][:limit])


@api_bp.route("/network/mac")
def get_mac_addresses():
    """Todas MAC Addresses"""
    return jsonify({
        "interfaces": shared_state.mac_addresses,
        "blacklisted": list(shared_state.blacklisted_macs),
    })


@api_bp.route("/network/mac/blacklist", methods=["POST"])
@limiter.limit("30/minute")
def blacklist_mac():
    data = request.get_json() or {}
    mac = data.get("mac", "").strip().upper()
    if not mac:
        return jsonify({"error": "MAC requerido"}), 400
    shared_state.blacklisted_macs.add(mac)
    shared_state.add_log("WARNING", "security", f"MAC bloqueada: {mac}", "API")
    return jsonify({"status": "ok", "mac": mac})


@api_bp.route("/network/mac/blacklist/<path:mac>", methods=["DELETE"])
def unblacklist_mac(mac):
    shared_state.blacklisted_macs.discard(mac.upper())
    shared_state.add_log("INFO", "security", f"MAC desbloqueada: {mac}", "API")
    return jsonify({"status": "ok"})


# ==================== PROCESSES ====================

@api_bp.route("/processes")
def get_processes():
    search = request.args.get("search", "").lower()
    processes = shared_state.get_processes()
    if search:
        processes = [p for p in processes if search in p["name"].lower()]
    limit = _bounded_int_arg("limit", 50, 1, 200)
    return jsonify(processes[:limit])


@api_bp.route("/processes/<int:pid>/kill", methods=["POST"])
@limiter.limit("20/minute")
def kill_process(pid):
    """Terminar proceso por PID"""
    # Security: prevent killing system-critical processes
    PROTECTED_PIDS = {1, 0}
    if pid in PROTECTED_PIDS:
        return jsonify({"error": "no puede terminar este proceso - protegido por sistema"}),403

    try:
        proc = psutil.Process(pid)
        proc_name = proc.name()
        data = request.get_json() or {}
        force = data.get("force", False)

        if force:
            proc.kill()   # SIGKILL
            method = "SIGKILL"
        else:
            proc.terminate()  # SIGTERM
            method = "SIGTERM"

        shared_state.add_log(
            "WARNING", "system",
            f"Proceso terminado: {proc_name} (PID: {pid}) con {method}",
            "API"
        )
        return jsonify({"status": "ok", "pid": pid, "name": proc_name, "method": method})

    except psutil.NoSuchProcess:
        return jsonify({"error": f"proceso {pid} no existe"}), 404
    except psutil.AccessDenied:
        return jsonify({"error": f"Acceso denegado - permisos insuficientes para terminar PID {pid}"}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@api_bp.route("/processes/<int:pid>")
def get_process_detail(pid):
    """Detalles proceso especifico"""
    try:
        proc = psutil.Process(pid)
        with proc.oneshot():
            return jsonify({
                "pid": pid,
                "name": proc.name(),
                "status": proc.status(),
                "cpu_percent": proc.cpu_percent(interval=0.1),
                "memory_percent": round(proc.memory_percent(), 2),
                "memory_mb": round(proc.memory_info().rss / (1024**2), 1),
                "username": proc.username(),
                "cmdline": " ".join(proc.cmdline()[:10]),
                "num_threads": proc.num_threads(),
                "create_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(proc.create_time())),
                "connections": len(proc.connections()),
                "open_files": len(proc.open_files()),
            })
    except psutil.NoSuchProcess:
        return jsonify({"error": "proceso no existe"}), 404
    except psutil.AccessDenied:
        return jsonify({"error": "Acceso denegado"}), 403


# ==================== SECURITY ====================

@api_bp.route("/security/alerts")
def get_alerts():
    limit = _bounded_int_arg("limit", 50, 1, 200)
    return jsonify(shared_state.get_alerts(limit))


@api_bp.route("/security/alerts/<int:alert_id>/resolve", methods=["POST"])
def resolve_alert(alert_id):
    """Marcar alerta como resuelta"""
    for alert in shared_state.security_alerts:
        if alert.get("id") == alert_id:
            alert["resolved"] = True
            break
    return jsonify({"status": "ok"})


@api_bp.route("/security/alerts/clear", methods=["POST"])
def clear_alerts():
    """Limpiar todas alertas"""
    shared_state.security_alerts.clear()
    shared_state.add_log("INFO", "security", "Todas las alertas limpiadas", "API")
    return jsonify({"status": "ok"})


@api_bp.route("/security/blacklist", methods=["GET"])
def get_blacklist():
    return jsonify(list(shared_state.blacklisted_ips))


@api_bp.route("/security/blacklist", methods=["POST"])
@limiter.limit("30/minute")
def add_to_blacklist():
    data = request.get_json()
    ip = data.get("ip", "").strip()
    reason = data.get("reason", "manual")
    if not ip:
        return jsonify({"error": "IP requerido"}), 400
    shared_state.blacklisted_ips.add(ip)
    shared_state.add_log("INFO", "security", f"IP bloqueada: {ip} | motivo: {reason}", "API")
    return jsonify({"status": "ok", "ip": ip})


@api_bp.route("/security/blacklist/<ip>", methods=["DELETE"])
def remove_from_blacklist(ip):
    shared_state.blacklisted_ips.discard(ip)
    shared_state.add_log("INFO", "security", f"IP desbloqueada: {ip}", "API")
    return jsonify({"status": "ok"})


@api_bp.route("/security/whitelist", methods=["GET"])
def get_whitelist():
    return jsonify(list(shared_state.whitelisted_ips))


@api_bp.route("/security/whitelist", methods=["POST"])
def add_to_whitelist():
    data = request.get_json()
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "IP requerido"}), 400
    shared_state.whitelisted_ips.add(ip)
    return jsonify({"status": "ok", "ip": ip})


@api_bp.route("/security/whitelist/<ip>", methods=["DELETE"])
def remove_from_whitelist(ip):
    shared_state.whitelisted_ips.discard(ip)
    return jsonify({"status": "ok"})


@api_bp.route("/security/suspicious")
def get_suspicious():
    return jsonify(list(shared_state.suspicious_ips))


@api_bp.route("/security/suspicious/<ip>/clear", methods=["POST"])
def clear_suspicious(ip):
    shared_state.suspicious_ips.discard(ip)
    return jsonify({"status": "ok"})


# ==================== LOGS ====================

@api_bp.route("/logs")
def get_logs():
    limit = _bounded_int_arg("limit", 100, 1, 500)
    category = request.args.get("category", "all")
    level = request.args.get("level", "all")
    return jsonify(shared_state.get_logs(limit, category, level))


# ==================== SIMULATION ====================

@api_bp.route("/simulation/status")
def simulation_status():
    return jsonify(shared_state.get_simulation_status())


@api_bp.route("/simulation/start", methods=["POST"])
@limiter.limit("20/minute")
def start_simulation():
    data = request.get_json() or {}
    modules = data.get("modules", ["cpu"])
    intensity = data.get("intensity", "medium")
    if intensity not in ("low", "medium", "high"):
        intensity = "medium"
    shared_state.start_simulation(modules, intensity)
    shared_state.add_log("WARNING", "simulation",
        f"Simulacion iniciada: {modules} | intensidad: {intensity} (solo educativo)", "API")
    return jsonify({"status": "started", "modules": modules, "intensity": intensity})


@api_bp.route("/simulation/stop", methods=["POST"])
def stop_simulation():
    shared_state.stop_simulation()
    shared_state.add_log("INFO", "simulation", "Simulacion detenida", "API")
    return jsonify({"status": "stopped"})


# ==================== SYNCHRONIZATION ====================

@api_bp.route("/sync/mode")
def get_sync_mode():
    return jsonify({"safe_mode": shared_state.safe_mode, "race_stats": shared_state.get_race_stats()})


@api_bp.route("/sync/mode", methods=["POST"])
def set_sync_mode():
    data = request.get_json() or {}
    mode = data.get("safe_mode", True)
    shared_state.safe_mode = mode
    shared_state.add_log("WARNING" if not mode else "INFO", "thread",
        f"Modo de ejecucion: {'Safe Mode' if mode else 'Unsafe Mode'}", "API")
    return jsonify({"status": "ok", "safe_mode": mode})


# ==================== THREAD STATUS ====================

@api_bp.route("/threads")
def get_threads():
    return jsonify(shared_state.get_thread_status())


# ==================== DASHBOARD SUMMARY ====================

@api_bp.route("/dashboard")
def get_dashboard():
    metrics = shared_state.get_metrics()
    net = shared_state.get_network_data()
    alerts = shared_state.get_alerts(10)
    sim = shared_state.get_simulation_status()
    race = shared_state.get_race_stats()
    threads = shared_state.get_thread_status()
    return jsonify({
        "metrics": metrics,
        "network": {
            "connection_count": len(net["connections"]),
            "top_ips": net["top_ips"],
            "top_ports": net["top_ports"],
            "top_protocols": net["top_protocols"],
            "bandwidth_in": net["bandwidth_in"],
            "bandwidth_out": net["bandwidth_out"],
        },
        "alerts": alerts,
        "alerts_count": len(shared_state.security_alerts),
        "simulation": sim,
        "sync": race,
        "threads": threads,
        "timestamp": int(time.time() * 1000),
    })


# ==================== SECURITY DETECTION SETTINGS ====================

@api_bp.route("/security/settings", methods=["GET"])
def get_security_settings():
    return jsonify({
        "detect_port_scan":      shared_state.detect_port_scan,
        "detect_brute_force":    shared_state.detect_brute_force,
        "detect_traffic_spikes": shared_state.detect_traffic_spikes,
        "detect_realtime":       shared_state.detect_realtime,
    })


@api_bp.route("/security/settings", methods=["POST"])
def update_security_settings():
    data = request.get_json() or {}
    for key in ("detect_port_scan","detect_brute_force","detect_traffic_spikes","detect_realtime"):
        if key in data:
            setattr(shared_state, key, bool(data[key]))
    shared_state.add_log("INFO","security",
        f"Config deteccion actualizada: {data}", "API")
    return jsonify({"status": "ok"})


# ==================== ALERT SOUND SETTINGS ====================

@api_bp.route("/alerts/settings", methods=["GET"])
def get_alert_settings():
    return jsonify({
        "sound_enabled":          shared_state.alert_sound_enabled,
        "interval_sec":           shared_state.alert_sound_interval_sec,
        "duration_sec":           shared_state.alert_sound_duration_sec,
        "unsafe_mode_enabled":    shared_state.alert_unsafe_mode_enabled,
        "unsafe_duration_sec":    shared_state.alert_unsafe_duration_sec,
    })


@api_bp.route("/alerts/settings", methods=["POST"])
def update_alert_settings():
    data = request.get_json() or {}
    if "sound_enabled" in data:
        shared_state.alert_sound_enabled = bool(data["sound_enabled"])
    if "interval_sec" in data:
        v = int(data["interval_sec"])
        shared_state.alert_sound_interval_sec = max(5, min(3600, v))
    if "duration_sec" in data:
        v = float(data["duration_sec"])
        shared_state.alert_sound_duration_sec = max(0.1, min(30.0, v))
    if "unsafe_mode_enabled" in data:
        shared_state.alert_unsafe_mode_enabled = bool(data["unsafe_mode_enabled"])
    if "unsafe_duration_sec" in data:
        v = float(data["unsafe_duration_sec"])
        shared_state.alert_unsafe_duration_sec = max(0.5, min(60.0, v))
    shared_state.add_log("INFO", "system", f"Config alertas actualizada: {data}", "API")
    return jsonify({"status": "ok"})


# ============================================================================
# Mini-SIEM Extension — Process History / Network Correlation / File Activity
# Purely additive read-only endpoints. None of the routes above were changed.
# ============================================================================

@api_bp.route("/siem/processes/history")
def siem_process_history():
    """Lista procesos registrados en process_history (con filtro is_active)"""
    from app.models import ProcessHistory

    active_only_raw = request.args.get("active_only", "false").strip().lower()
    if active_only_raw not in {"true", "false"}:
        return jsonify({"error": "invalid_active_only_filter"}), 400
    active_only = active_only_raw == "true"
    limit = _bounded_int_arg("limit", 100, 1, 250)

    query = ProcessHistory.query
    if active_only:
        query = query.filter_by(is_active=True)
    records = query.order_by(ProcessHistory.start_time.desc()).limit(limit).all()
    return jsonify([r.to_dict() for r in records])


@api_bp.route("/siem/processes/<int:process_history_id>/connections")
def siem_process_connections(process_history_id):
    """Todas conexiones atribuidas a proceso especifico (Correlation: PID -> Connections)"""
    invalid_id = _validate_path_identifier(process_history_id, "process_history_id")
    if invalid_id:
        return invalid_id
    from app.models import ProcessConnection

    limit = _bounded_int_arg("limit", 200, 1, 500)
    records = ProcessConnection.query.filter_by(
        process_history_id=process_history_id
    ).order_by(ProcessConnection.last_seen.desc()).limit(limit).all()
    return jsonify([r.to_dict() for r in records])


@api_bp.route("/siem/files/events")
def siem_file_events():
    """Lista eventos archivos recientes, con filtro por pid / operation"""
    from app.models import FileEvent

    try:
        pid_filter = _optional_positive_int_arg("pid")
        operation = _validated_choice_arg(
            "operation", {"read", "write", "create", "delete", "rename"}
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    limit = _bounded_int_arg("limit", 100, 1, 250)

    query = FileEvent.query
    if pid_filter is not None:
        query = query.filter_by(pid=pid_filter)
    if operation:
        query = query.filter_by(operation=operation)

    records = query.order_by(FileEvent.timestamp.desc()).limit(limit).all()
    return jsonify([r.to_dict() for r in records])


@api_bp.route("/siem/correlation/<int:pid>")
def siem_correlation_by_pid(pid):
    """
    Correlation Engine - vincula datos proceso + sus conexiones + sus eventos archivos
    via PID comun, con orden temporal unificado para todos eventos (Time Dimension).
    """
    invalid_pid = _validate_path_identifier(pid, "pid")
    if invalid_pid:
        return invalid_pid
    from app.models import ProcessHistory, ProcessConnection, FileEvent

    history_records = ProcessHistory.query.filter_by(pid=pid).order_by(
        ProcessHistory.start_time.desc()
    ).limit(500).all()
    history_ids = [h.id for h in history_records]

    connections = []
    if history_ids:
        connections = ProcessConnection.query.filter(
            ProcessConnection.process_history_id.in_(history_ids)
        ).order_by(ProcessConnection.first_seen.asc()).limit(500).all()

    file_events = FileEvent.query.filter_by(pid=pid).order_by(
        FileEvent.timestamp.asc()
    ).limit(500).all()

    # Fusionar eventos en linea temporal unica (correlacion Time Dimension)
    timeline = []
    for c in connections:
        timeline.append({
            "type": "network",
            "timestamp": c.first_seen.isoformat() if c.first_seen else None,
            "detail": f"Conexion con {c.remote_ip}:{c.remote_port} ({c.protocol})",
        })
    for f in file_events:
        timeline.append({
            "type": "file",
            "timestamp": f.timestamp.isoformat() if f.timestamp else None,
            "detail": f"{f.operation} → {f.file_path}",
        })
    timeline.sort(key=lambda e: e["timestamp"] or "")

    return jsonify({
        "pid": pid,
        "process_history": [h.to_dict() for h in history_records],
        "connections": [c.to_dict() for c in connections],
        "file_events": [f.to_dict() for f in file_events],
        "timeline": timeline,
    })


# ============================================================================
# Process History Page — Summary, Paginated Table, Filters
# ============================================================================

@api_bp.route("/siem/processes/summary")
def siem_processes_summary():
    """Summary Cards pagina Historial Procesos"""
    from app.models import ProcessHistory, ProcessConnection
    from datetime import datetime, timedelta, timezone

    today_start = datetime.now(timezone.utc).replace(tzinfo=None).replace(hour=0, minute=0, second=0, microsecond=0)

    active_count = ProcessHistory.query.filter_by(is_active=True).count()
    today_count = ProcessHistory.query.filter(ProcessHistory.start_time >= today_start).count()
    total_count = ProcessHistory.query.count()

    # SUM se calcula via func.sum para evitar cargar todas las filas en memoria
    sums = db.session.query(
        db.func.coalesce(db.func.sum(ProcessHistory.total_bytes_sent), 0),
        db.func.coalesce(db.func.sum(ProcessHistory.total_bytes_received), 0),
    ).one()
    total_upload, total_download = sums

    unique_ips = db.session.query(
        db.func.count(db.distinct(ProcessConnection.remote_ip))
    ).scalar() or 0

    total_connections = ProcessConnection.query.count()

    return jsonify({
        "active_processes": active_count,
        "processes_today": today_count,
        "total_records": total_count,
        "total_upload_bytes": int(total_upload or 0),
        "total_download_bytes": int(total_download or 0),
        "unique_remote_ips": unique_ips,
        "total_connections": total_connections,
    })


@api_bp.route("/siem/processes/list")
def siem_processes_list():
    """
    Tabla de procesos con Paginacion y Filtros (process_name, pid, time range, active/finished).
    Soporta: page, per_page, process_name, pid, start, end, status (active|finished|all)
    """
    from app.models import ProcessHistory, ProcessConnection

    page = _bounded_int_arg("page", 1, 1, 1000000)
    per_page = _bounded_int_arg("per_page", 25, 1, 200)
    try:
        name_filter = _bounded_text_arg("process_name")
        pid_filter = _optional_positive_int_arg("pid")
        status = _validated_choice_arg("status", {"all", "active", "finished"}) or "all"
        start, end = _validated_datetime_range()
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    query = ProcessHistory.query
    if name_filter:
        query = query.filter(ProcessHistory.process_name.contains(name_filter))
    if pid_filter:
        query = query.filter(ProcessHistory.pid == pid_filter)
    if status == "active":
        query = query.filter_by(is_active=True)
    elif status == "finished":
        query = query.filter_by(is_active=False)
    if start is not None:
        query = query.filter(ProcessHistory.start_time >= start)
    if end is not None:
        query = query.filter(ProcessHistory.start_time <= end)

    query = query.order_by(ProcessHistory.start_time.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    items = []
    for r in pagination.items:
        conn_count = ProcessConnection.query.filter_by(process_history_id=r.id).count()
        ip_count = db.session.query(
            db.func.count(db.distinct(ProcessConnection.remote_ip))
        ).filter(ProcessConnection.process_history_id == r.id).scalar() or 0
        row = r.to_dict()
        row["connections_count"] = conn_count
        row["remote_ip_count"] = ip_count
        items.append(row)

    return jsonify({
        "items": items,
        "page": pagination.page,
        "per_page": per_page,
        "total": pagination.total,
        "pages": pagination.pages,
    })


@api_bp.route("/siem/processes/<int:process_history_id>/details")
def siem_process_details(process_history_id):
    """Process Details Drawer/Modal - todas conexiones + IPs + Puertos + Protocolos para proceso especifico"""
    invalid_id = _validate_path_identifier(process_history_id, "process_history_id")
    if invalid_id:
        return invalid_id
    from app.models import ProcessHistory, ProcessConnection

    proc = ProcessHistory.query.get(process_history_id)
    if proc is None:
        return jsonify({"error": "Process history record not found"}), 404

    connections = ProcessConnection.query.filter_by(
        process_history_id=process_history_id
    ).order_by(ProcessConnection.last_seen.desc()).limit(500).all()

    return jsonify({
        "process": proc.to_dict(),
        "connections": [c.to_dict() for c in connections],
        "unique_ips": sorted(set(c.remote_ip for c in connections)),
        "unique_ports": sorted(set(c.remote_port for c in connections)),
        "protocols": sorted(set(c.protocol for c in connections)),
    })


# ============================================================================
# File Activity Page — Summary, Paginated Table, Filters, Details
# ============================================================================

@api_bp.route("/siem/files/summary")
def siem_files_summary():
    """Summary Cards pagina Actividad Archivos"""
    from app.models import FileEvent

    total = FileEvent.query.count()
    counts = {}
    for op in ("read", "write", "create", "delete", "rename"):
        counts[op] = FileEvent.query.filter_by(operation=op).count()

    return jsonify({
        "total_events": total,
        "reads": counts["read"],
        "writes": counts["write"],
        "creates": counts["create"],
        "deletes": counts["delete"],
        "renames": counts["rename"],
    })


@api_bp.route("/siem/files/list")
def siem_files_list():
    """
    Tabla eventos archivos con Pagination y filtros completos:
    operation, process_name, pid, file_name (busca dentro file_path), rango temporal
    """
    from app.models import FileEvent

    page = _bounded_int_arg("page", 1, 1, 1000000)
    per_page = _bounded_int_arg("per_page", 25, 1, 200)
    try:
        operation = _validated_choice_arg(
            "operation", {"read", "write", "create", "delete", "rename"}
        )
        process_name = _bounded_text_arg("process_name")
        pid_filter = _optional_positive_int_arg("pid")
        file_name = _bounded_text_arg("file_name")
        start, end = _validated_datetime_range()
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    query = FileEvent.query
    if operation in ("read", "write", "create", "delete", "rename"):
        query = query.filter_by(operation=operation)
    if process_name:
        query = query.filter(FileEvent.process_name.contains(process_name))
    if pid_filter:
        query = query.filter_by(pid=pid_filter)
    if file_name:
        query = query.filter(FileEvent.file_path.contains(file_name))
    if start is not None:
        query = query.filter(FileEvent.timestamp >= start)
    if end is not None:
        query = query.filter(FileEvent.timestamp <= end)

    query = query.order_by(FileEvent.timestamp.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        "items": [r.to_dict() for r in pagination.items],
        "page": pagination.page,
        "per_page": per_page,
        "total": pagination.total,
        "pages": pagination.pages,
    })


@api_bp.route("/siem/files/<int:file_event_id>/details")
def siem_file_event_details(file_event_id):
    """
    File Event Details - detalles evento archivo unico, con intento vincular a actividad red
    para el mismo PID en rango temporal cercano (Network Correlation Dimension).
    """
    invalid_id = _validate_path_identifier(file_event_id, "file_event_id")
    if invalid_id:
        return invalid_id
    from app.models import FileEvent, ProcessHistory, ProcessConnection
    from datetime import timedelta

    ev = FileEvent.query.get(file_event_id)
    if ev is None:
        return jsonify({"error": "File event not found"}), 404

    related_process = None
    related_network = []

    if ev.pid:
        proc = ProcessHistory.query.filter_by(pid=ev.pid).order_by(
            ProcessHistory.start_time.desc()
        ).first()
        if proc:
            related_process = proc.to_dict()
            # Actividad red cercana temporalmente a evento archivo (±5 min) mismo proceso
            window_start = ev.timestamp - timedelta(minutes=5)
            window_end = ev.timestamp + timedelta(minutes=5)
            conns = ProcessConnection.query.filter(
                ProcessConnection.process_history_id == proc.id,
                ProcessConnection.last_seen >= window_start,
                ProcessConnection.last_seen <= window_end,
            ).limit(20).all()
            related_network = [c.to_dict() for c in conns]

    return jsonify({
        "event": ev.to_dict(),
        "related_process": related_process,
        "related_network": related_network,
    })


# ============================================================================
# Thread Inspector Page
# ============================================================================

@api_bp.route("/siem/threads/inspector")
def siem_threads_inspector():
    """
    Datos detallados de cada Thread — no crea Threads nuevos, solo lee
    las estadisticas realmente recolectadas en shared_state.thread_status.
    """
    status = shared_state.get_thread_status()
    now = time.time()

    result = []
    for name, st in status.items():
        running_time = None
        if st.get("running") and st.get("started_at"):
            running_time = round(now - st["started_at"])

        last_activity_ago = None
        if st.get("last_update"):
            last_activity_ago = round(now - st["last_update"])

        result.append({
            "name": name,
            "running": st.get("running", False),
            "running_time_seconds": running_time,
            "last_activity_seconds_ago": last_activity_ago,
            "events_processed": st.get("updates", 0),
            "errors_count": st.get("errors_count", 0),
            "last_error": st.get("last_error"),
            "db_writes": st.get("db_writes", 0),
        })

    return jsonify(result)


# ============================================================================
# Dashboard Widgets
# ============================================================================

@api_bp.route("/siem/dashboard/widgets")
def siem_dashboard_widgets():
    """
    Datos de todos los Widgets requeridos para el dashboard principal en una sola respuesta para reducir
    el numero de peticiones: Recent Process Events, Recent File Events, Top Network
    Processes, Most Active Files, Database Statistics.
    """
    from app.models import ProcessHistory, FileEvent, ProcessConnection
    import os as _os

    recent_processes = ProcessHistory.query.order_by(
        ProcessHistory.last_seen.desc()
    ).limit(8).all()

    recent_files = FileEvent.query.order_by(
        FileEvent.timestamp.desc()
    ).limit(8).all()

    top_network = ProcessHistory.query.order_by(
        (ProcessHistory.total_bytes_sent + ProcessHistory.total_bytes_received).desc()
    ).limit(5).all()

    # Archivos mas modificados: agrupacion por file_path
    most_active_files_raw = db.session.query(
        FileEvent.file_path,
        db.func.count(FileEvent.id).label("event_count")
    ).group_by(FileEvent.file_path).order_by(
        db.func.count(FileEvent.id).desc()
    ).limit(5).all()

    db_path = db.engine.url.database
    db_size_bytes = 0
    if db_path and _os.path.exists(db_path):
        db_size_bytes = _os.path.getsize(db_path)

    return jsonify({
        "recent_process_events": [p.to_dict() for p in recent_processes],
        "recent_file_events": [f.to_dict() for f in recent_files],
        "top_network_processes": [p.to_dict() for p in top_network],
        "most_active_files": [
            {"file_path": fp, "event_count": cnt} for fp, cnt in most_active_files_raw
        ],
        "database_stats": {
            "process_records": ProcessHistory.query.count(),
            "file_events": FileEvent.query.count(),
            "network_connections": ProcessConnection.query.count(),
            "database_size_bytes": db_size_bytes,
        },
    })


# ============================================================================
# Data Retention
# ============================================================================

@api_bp.route("/siem/retention/settings", methods=["GET"])
def get_retention_settings():
    return jsonify({
        "retention_days": current_app.config.get("DATA_RETENTION_DAYS", 30),
        "auto_cleanup": current_app.config.get("DATA_RETENTION_AUTO_CLEANUP", False),
    })


@api_bp.route("/siem/retention/settings", methods=["POST"])
def update_retention_settings():
    data = request.get_json() or {}
    if "retention_days" in data:
        valid_values = {0, 7, 30, 90}
        v = int(data["retention_days"])
        if v in valid_values:
            current_app.config["DATA_RETENTION_DAYS"] = v
    if "auto_cleanup" in data:
        current_app.config["DATA_RETENTION_AUTO_CLEANUP"] = bool(data["auto_cleanup"])
    shared_state.add_log("INFO", "system", f"Configuracion retencion actualizada: {data}", "API")
    return jsonify({"status": "ok"})


@api_bp.route("/siem/retention/cleanup", methods=["POST"])
def trigger_retention_cleanup():
    """
    Limpieza manual inmediata de registros anteriores a retention_days (0 = ilimitado, sin borrado).
    No lanza nuevo Thread — se ejecuta como operacion unica bajo demanda (manual trigger),
    exactamente como se pidio explicitamente en los requisitos (sin nuevos Threads).
    """
    from app.models import ProcessHistory, ProcessConnection, FileEvent
    from datetime import datetime, timedelta

    retention_days = current_app.config.get("DATA_RETENTION_DAYS", 30)
    if retention_days <= 0:
        return jsonify({"status": "skipped", "reason": "retention is unlimited (0)"})

    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=retention_days)

    try:
        old_proc_ids = [
            r.id for r in ProcessHistory.query.filter(
                ProcessHistory.start_time < cutoff, ProcessHistory.is_active == False
            ).all()
        ]
        deleted_conns = 0
        if old_proc_ids:
            deleted_conns = ProcessConnection.query.filter(
                ProcessConnection.process_history_id.in_(old_proc_ids)
            ).delete(synchronize_session=False)

        deleted_procs = ProcessHistory.query.filter(
            ProcessHistory.start_time < cutoff, ProcessHistory.is_active == False
        ).delete(synchronize_session=False)

        deleted_files = FileEvent.query.filter(
            FileEvent.timestamp < cutoff
        ).delete(synchronize_session=False)

        db.session.commit()
        shared_state.add_log(
            "INFO", "system",
            f"Limpieza datos: eliminados {deleted_procs} procesos, {deleted_conns} conexiones, {deleted_files} eventos archivos",
            "API"
        )
        return jsonify({
            "status": "ok",
            "deleted_processes": deleted_procs,
            "deleted_connections": deleted_conns,
            "deleted_file_events": deleted_files,
            "cutoff_date": cutoff.isoformat(),
        })
    except Exception as e:
        db.session.rollback()
        shared_state.add_log("ERROR", "system", f"Fallo limpieza datos: {e}", "API")
        return jsonify({"error": str(e)}), 500