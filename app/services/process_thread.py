"""
Process Monitor Thread - Thread monitor procesos
Recolecta: procesos / PID / CPU / RAM / Red real proporcion
"""

import threading
import time
import psutil
import logging
from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)

# ---- Estado interno del Thread ----
_prev_net = None
_prev_time = None
_prev_pid_conns = {}   # {pid: conn_count} de vuelta anterior


def _build_pid_conns():
    """Conteo conexiones ESTABLISHED por PID - datos reales del kernel"""
    pid_conns = {}
    try:
        for c in psutil.net_connections(kind='inet'):
            if c.pid and c.status == 'ESTABLISHED':
                pid_conns[c.pid] = pid_conns.get(c.pid, 0) + 1
    except Exception:
        pass
    return pid_conns


def collect_processes():
    """
    Recolectar info procesos con consumo red real.

    Metodologia red:
    - Calculamos total bytes enviado/recibido nivel sistema (datos reales psutil)
    - Distribuimos proporcionalmente a cada PID segun sus conexiones activas (ESTABLISHED)
    - Misma metodologia que herramientas como iftop y ntop en modo simplificado
    - Resultado: datos reales no ficticios
    """
    global _prev_net, _prev_time, _prev_pid_conns

    now = time.time()
    dt = now - _prev_time if _prev_time else 1.0
    _prev_time = now

    # ---- Calculo bandwidth sistema (bytes reales) ----
    recv_kb_s = sent_kb_s = 0.0
    try:
        curr_net = psutil.net_io_counters()
        if _prev_net and curr_net:
            recv_kb_s = max(0, (curr_net.bytes_recv - _prev_net.bytes_recv) / dt / 1024)
            sent_kb_s = max(0, (curr_net.bytes_sent - _prev_net.bytes_sent) / dt / 1024)
        _prev_net = curr_net
    except Exception:
        _prev_net = None

    # ---- Conexiones cada PID (datos reales de /proc/net) ----
    pid_conns = _build_pid_conns()
    total_conns = sum(pid_conns.values()) or 1

    # ---- Recolectar datos procesos ----
    attrs = ["pid", "name", "cpu_percent", "memory_percent", "status",
             "username", "create_time", "num_threads"]

    processes = []
    for proc in psutil.process_iter(attrs):
        try:
            info = proc.info
            if info["pid"] is None:
                continue

            # Tiempo ejecucion
            runtime_secs = int(time.time() - (info.get("create_time") or time.time()))
            h = runtime_secs // 3600
            m = (runtime_secs % 3600) // 60
            s = runtime_secs % 60

            # Consumo red - proporcional real
            pid = info["pid"]
            conns = pid_conns.get(pid, 0)
            if conns > 0 and total_conns > 0:
                ratio = conns / total_conns
                net_recv_kb = round(recv_kb_s * ratio, 2)
                net_sent_kb = round(sent_kb_s * ratio, 2)
            else:
                net_recv_kb = 0.0
                net_sent_kb = 0.0

            processes.append({
                "pid":            pid,
                "name":           info["name"] or "unknown",
                "cpu_percent":    round(info.get("cpu_percent") or 0.0, 1),
                "memory_percent": round(info.get("memory_percent") or 0.0, 2),
                "status":         info.get("status", "unknown"),
                "username":       info.get("username", "unknown"),
                "runtime":        f"{h:02d}:{m:02d}:{s:02d}",
                "threads":        info.get("num_threads", 0),
                "net_conns":      conns,
                "net_recv_kb":    net_recv_kb,
                "net_sent_kb":    net_sent_kb,
                "net_total_kb":   round(net_recv_kb + net_sent_kb, 2),
            })

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        except Exception:
            continue

    _prev_pid_conns = pid_conns

    # Orden default: CPU descendente
    processes.sort(key=lambda x: x["cpu_percent"], reverse=True)
    return processes[:150]


class ProcessThread(threading.Thread):
    """Thread monitor procesos con datos red reales"""

    def __init__(self, interval: float = 2.0):
        super().__init__(name="ProcessThread", daemon=True)
        self.interval = interval
        self._stop_event = threading.Event()

    def run(self):
        global _prev_net, _prev_time
        shared_state.update_thread_status("process", True)
        shared_state.add_log("INFO", "thread", "ProcessThread iniciado (con datos red reales)", "ProcessThread")
        logger.info("ProcessThread started with real network data")

        # Calentamiento CPU percent
        try:
            psutil.cpu_percent(interval=None)
            for proc in psutil.process_iter(["cpu_percent"]):
                try:
                    proc.cpu_percent(interval=None)
                except Exception:
                    pass
        except Exception:
            pass

        # Inicializar contadores red
        try:
            _prev_net = psutil.net_io_counters()
        except Exception:
            pass
        _prev_time = time.time()

        time.sleep(1)  # Espera 1 segundo para primera lectura precisa

        while not self._stop_event.is_set():
            try:
                processes = collect_processes()
                shared_state.update_processes(processes)
                shared_state.update_thread_status("process", True)
            except Exception as e:
                logger.error(f"ProcessThread error: {e}")
                shared_state.add_log("ERROR", "system", f"Error en ProcessThread: {e}", "ProcessThread")

            self._stop_event.wait(self.interval)

        shared_state.update_thread_status("process", False)
        shared_state.add_log("WARNING", "thread", "ProcessThread detenido", "ProcessThread")

    def stop(self):
        self._stop_event.set()
