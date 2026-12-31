"""Run the real Mini-SIEM dashboard with synthetic data only.

Host collectors are not started, the database lives in a temporary directory,
and the operator passphrase is random for each run. Remote addresses use the
ranges reserved for documentation (RFC 5737 and RFC 3849).

    python -m scripts.run_demo
"""
from __future__ import annotations

import math
import os
import random
import secrets
import tempfile
import threading
import time
from datetime import timedelta
from pathlib import Path

HOST = "DEMO-WS01"
USER = f"{HOST}\\analyst"
LOCAL_IP = "192.0.2.10"

# name, pid, cpu %, memory %, received KB/s, sent KB/s, open connections, user
PROCESSES = [
    ("browser.exe", 4120, 14.2, 6.8, 412.5, 38.1, 9, USER),
    ("backup-agent.exe", 2264, 8.7, 2.1, 12.4, 684.9, 2, "SYSTEM"),
    ("editor.exe", 5312, 6.1, 5.4, 1.2, 0.8, 1, USER),
    ("mail-client.exe", 3388, 2.3, 3.2, 8.6, 2.1, 3, USER),
    ("python.exe", 6044, 1.9, 1.4, 0, 0, 0, USER),
    ("updater.exe", 7216, 0.9, 0.7, 96.3, 1.4, 1, "SYSTEM"),
    ("terminal.exe", 5820, 0.4, 0.9, 0, 0, 0, USER),
    ("sync-service.exe", 1948, 0.3, 1.1, 3.9, 4.4, 2, USER),
]
CONNECTIONS = [
    ("browser.exe", "198.51.100.24", 443), ("browser.exe", "198.51.100.87", 443),
    ("browser.exe", "203.0.113.15", 443), ("browser.exe", "2001:db8::24", 443),
    ("backup-agent.exe", "203.0.113.200", 443), ("mail-client.exe", "198.51.100.5", 993),
    ("mail-client.exe", "198.51.100.6", 587), ("updater.exe", "203.0.113.42", 443),
    ("sync-service.exe", "203.0.113.77", 8443), ("editor.exe", "198.51.100.61", 443),
]
# type, severity, title, source, description, minutes ago
ALERTS = [
    ("traffic_spike", "medium", "Pico de tráfico", "", "Tráfico total de 11.8 MB/s, por encima del umbral.", 21),
    ("brute_force", "critical", "Posible fuerza bruta", "203.0.113.66", "64 conexiones desde una misma dirección.", 9),
    ("port_scan", "high", "Escaneo de puertos", "198.51.100.23", "Acceso a 27 puertos distintos en 10 segundos.", 3),
]
LOGS = [
    ("INFO", "system", "MetricsThread", "Modo demostración: recolectores del equipo desactivados"),
    ("INFO", "network", "NetworkThread", "10 conexiones activas"),
    ("INFO", "system", "ProcessHistoryThread", "Proceso iniciado: updater.exe (PID: 7216)"),
    ("WARNING", "security", "SecurityThread", "Traffic Spike: 11.80 MB/s"),
    ("ERROR", "security", "SecurityThread", "Brute Force posible desde 203.0.113.66: 64 conexiones"),
    ("WARNING", "security", "SecurityThread", "Port Scan desde 198.51.100.23: 27 puertos"),
]
FILES = [
    ("editor.exe", 5312, "write", "C:/Demo/reports/quarterly-summary.docx"),
    ("editor.exe", 5312, "write", "C:/Demo/reports/quarterly-summary.docx"),
    ("backup-agent.exe", 2264, "create", "C:/Demo/backups/archive-001.zip"),
    ("python.exe", 6044, "create", "C:/Demo/analysis/results.csv"),
    ("python.exe", 6044, "delete", "C:/Demo/analysis/results.tmp"),
]


class _DemoCredentialStore:
    """In-memory replacement for the Windows vault; nothing is persisted."""

    def __init__(self, password: str) -> None:
        from app.security_auth import hash_password, new_session_secret
        self._record = {"password_verifier": hash_password(password), "session_secret": new_session_secret()}

    def load(self):
        return dict(self._record)


def _metrics(tick: int) -> dict:
    noise = random.Random(tick)
    cpu = round(34 + 13 * math.sin(tick / 6) + noise.uniform(-4, 4), 1)
    ram = round(58 + 3 * math.sin(tick / 15), 1)
    received = round(540 + 260 * math.sin(tick / 5) + noise.uniform(-60, 60), 1)
    sent = round(730 + 190 * math.cos(tick / 7) + noise.uniform(-50, 50), 1)
    total = 32768.0
    return {
        "hostname": HOST, "platform": "Windows 11 (demo)",
        "cpu_percent": cpu,
        "cpu_per_core": [round(max(1, min(99, cpu + noise.uniform(-22, 22))), 1) for _ in range(8)],
        "cpu_freq_cur_mhz": 3400,
        "ram_percent": ram, "ram_used_mb": round(total * ram / 100, 1), "ram_total_mb": total,
        "ram_available_mb": round(total * (100 - ram) / 100, 1),
        "swap_used_mb": 512.0, "swap_total_mb": 8192.0,
        "disk_percent": 47.3, "disk_used_gb": 484.4, "disk_free_gb": 539.6, "disk_total_gb": 1024.0,
        "disk_read_mb_s": round(noise.uniform(1, 9), 2), "disk_write_mb_s": round(noise.uniform(2, 14), 2),
        "net_recv_kb_s": received, "net_sent_kb_s": sent,
        "net_recv_mb_s": round(received / 1024, 3), "net_sent_mb_s": round(sent / 1024, 3),
        "net_recv_total_gb": 6.214, "net_sent_total_gb": 3.871,
        "load_avg": [1.42, 1.18, 0.97], "uptime_seconds": 187_420 + tick, "temperature": 52.0,
    }


class _DemoWorker(threading.Thread):
    """Publish synthetic metrics through the normal shared state."""

    def __init__(self) -> None:
        super().__init__(name="DemoDataThread", daemon=True)
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        from app.services.shared_state import shared_state
        tick = 60
        while not self._stop_event.is_set():
            shared_state.update_metrics(_metrics(tick))
            for name, status in shared_state.thread_status.items():
                if name != "simulation":
                    shared_state.update_thread_status(name, status["running"])
            tick += 1
            self._stop_event.wait(1.0)


def _seed_shared_state() -> None:
    from app.services.shared_state import shared_state as state

    for history in (state.cpu_history, state.ram_history, state.net_sent_history,
                    state.net_recv_history, state.security_alerts, state.live_logs):
        history.clear()
    for tick in range(60):
        state.update_metrics(_metrics(tick))

    connections = [{
        "pid": 0, "status": "ESTABLISHED", "protocol": "TCP", "local_ip": LOCAL_IP,
        "local_port": 50100 + index, "remote_ip": ip, "remote_port": port, "process": name,
    } for index, (name, ip, port) in enumerate(CONNECTIONS)]
    ports: dict[str, int] = {}
    for _name, _ip, port in CONNECTIONS:
        ports[str(port)] = ports.get(str(port), 0) + 1
    addresses = {ip: 9 - index for index, (_name, ip, _port) in enumerate(CONNECTIONS[:8])}
    state.update_network(connections, addresses, ports)
    state.top_protocols = {"TCP": 8, "UDP": 2}
    state.bandwidth_in_mb_s, state.bandwidth_out_mb_s = 0.53, 0.71
    state.requests_per_second = 4.2

    state.update_processes([{
        "name": name, "pid": pid, "cpu_percent": cpu, "memory_percent": memory,
        "status": "running", "username": user.rsplit("\\", 1)[-1], "runtime": f"0{index}:1{index}:2{index}",
        "threads": 12, "net_conns": count, "net_recv_kb": received, "net_sent_kb": sent,
        "net_total_kb": round(received + sent, 2),
    } for index, (name, pid, cpu, memory, received, sent, count, user) in enumerate(PROCESSES, 1)])

    now = time.time()
    for kind, severity, title, source, description, minutes in ALERTS:
        alert = {"type": kind, "severity": severity, "title": title,
                 "source_ip": source, "description": description}
        state.add_alert(alert)
        alert["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - minutes * 60))
    state.suspicious_ips = {"203.0.113.66", "198.51.100.23"}
    state.blacklisted_ips = {"203.0.113.66"}
    state.whitelisted_ips = {"203.0.113.200"}
    for level, category, thread_name, message in LOGS:
        state.add_log(level, category, message, thread_name)

    state.mac_addresses = {"Ethernet (demo)": "00:00:5E:00:53:01"}
    state.hardware_info = {
        "cpu_brand": "Demo CPU", "cpu_arch": "AMD64", "cpu_physical_cores": 4, "cpu_logical_cores": 8,
        "cpu_freq_max_mhz": 4200, "ram_total_gb": 32.0, "swap_total_gb": 8.0,
        "os_name": "Windows", "os_release": "11 (demo)", "hostname": HOST, "python_version": "3.12",
        "boot_time": "2026-01-01 08:00:00",
        "net_interfaces": [{"name": "Ethernet (demo)", "ipv4": LOCAL_IP, "ipv6": "2001:db8::10",
                            "mac": "00:00:5E:00:53:01", "is_up": True, "speed_mb": 1000}],
        "disks": [{"device": "C:", "fstype": "NTFS", "mountpoint": "C:/", "percent": 47.3,
                   "total_gb": 1024.0, "used_gb": 484.4, "free_gb": 539.6}],
    }
    for index, (name, status) in enumerate(state.thread_status.items()):
        running = name not in ("simulation", "file_monitor")
        status.update(running=running, updates=240 + 37 * index if running else 0,
                      started_at=now - 1260 if running else None, last_update=now if running else 0,
                      errors_count=0, last_error=None, db_writes=86 if name == "process_history" else 0)


def _seed_database(app) -> None:
    from app import db
    from app.models import FileEvent, ProcessConnection, ProcessHistory, utcnow_naive

    now = utcnow_naive()
    with app.app_context():
        for index, (name, pid, cpu, memory, received, sent, _count, user) in enumerate(PROCESSES):
            started = now - timedelta(minutes=95 - index * 9)
            finished = now - timedelta(minutes=2) if name in ("python.exe", "updater.exe") else None
            record = ProcessHistory(
                pid=pid, process_name=name, username=user, start_time=started, end_time=finished,
                duration_seconds=int(((finished or now) - started).total_seconds()),
                is_active=finished is None, total_bytes_received=int(received * 340_000),
                total_bytes_sent=int(sent * 340_000), peak_cpu_percent=round(cpu * 2.4, 1),
                peak_memory_percent=memory, last_seen=finished or now,
            )
            db.session.add(record)
            db.session.flush()
            for owner, address, port in CONNECTIONS:
                if owner == name:
                    db.session.add(ProcessConnection(
                        process_history_id=record.id, pid=pid, remote_ip=address, remote_port=port,
                        protocol="TCP", first_seen=started + timedelta(minutes=1),
                        last_seen=finished or now, bytes_received=int(received * 60_000),
                        bytes_sent=int(sent * 60_000),
                    ))
        for index, (name, pid, operation, path) in enumerate(FILES):
            db.session.add(FileEvent(
                pid=pid, process_name=name, operation=operation, file_path=path, user=USER,
                timestamp=now - timedelta(minutes=3 * index + 1),
                file_size_before=None if operation == "create" else 18_432,
                file_size_after=None if operation == "delete" else 20_480,
            ))
        db.session.commit()


def create_demo_app(data_root: Path):
    """Return the app and its one-time passphrase, storing data in data_root."""
    # The data-directory resolver uses LOCALAPPDATA; redirect it before setup.
    os.environ["LOCALAPPDATA"] = str(data_root)
    password = secrets.token_urlsafe(18)

    from app import create_app
    from app.services import socketio_events  # noqa: F401 - registers handlers

    app = create_app(
        "production",
        credential_store=_DemoCredentialStore(password),
        worker_factories={"demo": _DemoWorker},
    )
    # This is the only GET route that inspects a live process directly.
    app.view_functions["api.get_process_detail"] = lambda pid: (
        {"error": "not available in demo mode"}, 404,
    )
    _seed_database(app)
    _seed_shared_state()
    return app, password


def main() -> None:
    from app import db, socketio

    with tempfile.TemporaryDirectory(prefix="mini-siem-demo-", ignore_cleanup_errors=True) as directory:
        app, password = create_demo_app(Path(directory))
        print("\nMini-SIEM demo - synthetic data only")
        print("  URL:        http://127.0.0.1:5000")
        print(f"  Passphrase: {password}\n", flush=True)
        try:
            socketio.run(app, host="127.0.0.1", port=5000, debug=False,
                         use_reloader=False, allow_unsafe_werkzeug=True)
        finally:
            app.extensions["mini_siem_runtime"].stop()
            with app.app_context():
                db.session.remove()
                db.engine.dispose()


if __name__ == "__main__":
    main()
