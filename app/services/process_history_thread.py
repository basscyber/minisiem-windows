"""
Hilo de historial de procesos y conexiones.

Lee las muestras de ProcessThread y NetworkThread mediante shared_state
y registra procesos observados y conexiones asociadas en la base de datos.

El tráfico atribuido a procesos y conexiones es una estimación proporcional
basada en conexiones activas, no una medición directa de bytes por proceso.

Los tiempos registrados corresponden a observaciones del monitor.
La ausencia de un PID en una muestra no demuestra por sí sola que el
proceso haya terminado.
"""

import threading
from app.security_network import UNSPECIFIED_IPV4, LOOPBACK_IPV4, LOOPBACK_IPV6
import time
import logging
from datetime import datetime, timezone

from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)

# Intervalo predeterminado de persistencia del historial.
# Es mayor que el de ProcessThread para reducir las escrituras.
DEFAULT_INTERVAL = 5.0


def _safe_round(value, default=0):
    try:
        return round(value)
    except Exception:
        return default


class ProcessHistoryThread(threading.Thread):
    """Persiste las muestras observadas de procesos y conexiones."""

    def __init__(self, app=None, interval: float = DEFAULT_INTERVAL):
        super().__init__(name="ProcessHistoryThread", daemon=True)
        self.app = app
        self.interval = interval
        self._stop_event = threading.Event()

        # Caché local: PID -> identificador del registro de proceso.
        self._active_pid_to_row_id: dict = {}
        # Caché: (registro de proceso, IP, puerto, protocolo) -> conexión.
        self._conn_cache: dict = {}

    # ------------------------------------------------------------------
    def _sync_processes(self, db, ProcessHistory):
        """Crea, actualiza o cierra registros según la muestra de procesos."""
        processes = shared_state.get_processes()
        current_pids = set()

        now = datetime.now(timezone.utc).replace(tzinfo=None)

        for p in processes:
            pid = p.get("pid")
            if pid is None:
                continue
            current_pids.add(pid)

            net_recv_kb = p.get("net_recv_kb", 0) or 0
            net_sent_kb = p.get("net_sent_kb", 0) or 0
            cpu = p.get("cpu_percent", 0) or 0
            mem = p.get("memory_percent", 0) or 0

            row_id = self._active_pid_to_row_id.get(pid)

            try:
                if row_id is None:
                    # PID no registrado en esta ejecución: crear un registro.
                    row = ProcessHistory(
                        pid=pid,
                        process_name=p.get("name", "unknown"),
                        username=p.get("username", "unknown"),
                        start_time=now,
                        end_time=None,
                        is_active=True,
                        total_bytes_sent=int(net_sent_kb * 1024),
                        total_bytes_received=int(net_recv_kb * 1024),
                        peak_cpu_percent=cpu,
                        peak_memory_percent=mem,
                        last_seen=now,
                    )
                    db.session.add(row)
                    db.session.flush()  # Obtener row.id sin confirmar todavía la transacción.
                    self._active_pid_to_row_id[pid] = row.id
                else:
                    row = ProcessHistory.query.get(row_id)
                    if row is None:
                        # La fila ya no existe: invalidar la referencia de la caché.
                        self._active_pid_to_row_id.pop(pid, None)
                        continue
                    row.last_seen = now
                    row.total_bytes_sent = (row.total_bytes_sent or 0) + int(net_sent_kb * 1024)
                    row.total_bytes_received = (row.total_bytes_received or 0) + int(net_recv_kb * 1024)
                    row.peak_cpu_percent = max(row.peak_cpu_percent or 0, cpu)
                    row.peak_memory_percent = max(row.peak_memory_percent or 0, mem)

            except Exception as e:
                logger.error(f"ProcessHistoryThread: error al actualizar el PID {pid}: {e}")
                continue

        # Cerrar registros de PID ausentes en la muestra actual.
        ended_pids = set(self._active_pid_to_row_id.keys()) - current_pids
        for pid in ended_pids:
            row_id = self._active_pid_to_row_id.pop(pid, None)
            if row_id is None:
                continue
            try:
                row = ProcessHistory.query.get(row_id)
                if row and row.is_active:
                    row.end_time = now
                    row.is_active = False
                    if row.start_time:
                        row.duration_seconds = int((now - row.start_time).total_seconds())
                    shared_state.add_log(
                        "INFO", "system",
                        f"Proceso finalizado: {row.process_name} (PID: {pid}) — duracion: {row.duration_seconds}s",
                        "ProcessHistoryThread"
                    )
            except Exception as e:
                logger.error(f"ProcessHistoryThread: Error al cerrar PID {pid}: {e}")

        try:
            db.session.commit()
            shared_state.record_db_write("process_history", len(current_pids) + len(ended_pids))
        except Exception as e:
            logger.error(f"ProcessHistoryThread: fallo commit procesos: {e}")
            shared_state.record_thread_error("process_history", str(e))
            try:
                db.session.rollback()
            except Exception:
                pass

    # ------------------------------------------------------------------
    def _sync_connections(self, db, ProcessConnection):
        """Registrar/actualizar conexiones de red atribuidas a cada proceso activo"""
        net_data = shared_state.get_network_data()
        connections = net_data.get("connections", [])
        processes = {p["pid"]: p for p in shared_state.get_processes() if p.get("pid")}

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        seen_keys = set()

        for conn in connections:
            pid = conn.get("pid", 0)
            if not pid or pid not in self._active_pid_to_row_id:
                continue

            remote_ip = conn.get("remote_ip", "")
            remote_port = conn.get("remote_port", 0)
            protocol = conn.get("protocol", "TCP")

            if not remote_ip or remote_ip in ("*", UNSPECIFIED_IPV4, LOOPBACK_IPV6, LOOPBACK_IPV4):
                continue

            row_id = self._active_pid_to_row_id[pid]
            key = (row_id, remote_ip, remote_port, protocol)
            seen_keys.add(key)

            # Porcentaje de consumo de red para este proceso (mismos datos mostrados en UI, reales)
            proc_info = processes.get(pid, {})
            recv_kb = proc_info.get("net_recv_kb", 0) or 0
            sent_kb = proc_info.get("net_sent_kb", 0) or 0
            num_conns_for_pid = max(1, proc_info.get("net_conns", 1) or 1)
            # Distribucion proporcional adicional a nivel de conexion unica (si el proceso tiene mas de una conexion)
            recv_bytes_delta = int((recv_kb * 1024) / num_conns_for_pid)
            sent_bytes_delta = int((sent_kb * 1024) / num_conns_for_pid)

            try:
                conn_id = self._conn_cache.get(key)
                if conn_id is None:
                    existing = ProcessConnection.query.filter_by(
                        process_history_id=row_id,
                        remote_ip=remote_ip,
                        remote_port=remote_port,
                        protocol=protocol,
                    ).first()
                    if existing:
                        conn_id = existing.id
                        self._conn_cache[key] = conn_id
                        existing.last_seen = now
                        existing.bytes_sent = (existing.bytes_sent or 0) + sent_bytes_delta
                        existing.bytes_received = (existing.bytes_received or 0) + recv_bytes_delta
                    else:
                        new_conn = ProcessConnection(
                            process_history_id=row_id,
                            pid=pid,
                            remote_ip=remote_ip,
                            remote_port=remote_port,
                            protocol=protocol,
                            first_seen=now,
                            last_seen=now,
                            bytes_sent=sent_bytes_delta,
                            bytes_received=recv_bytes_delta,
                        )
                        db.session.add(new_conn)
                        db.session.flush()
                        self._conn_cache[key] = new_conn.id
                else:
                    row = ProcessConnection.query.get(conn_id)
                    if row:
                        row.last_seen = now
                        row.bytes_sent = (row.bytes_sent or 0) + sent_bytes_delta
                        row.bytes_received = (row.bytes_received or 0) + recv_bytes_delta

            except Exception as e:
                logger.error(f"ProcessHistoryThread: error al actualizar la conexión {key}: {e}")
                continue

        try:
            db.session.commit()
            shared_state.record_db_write("process_history", len(seen_keys))
        except Exception as e:
            logger.error(f"ProcessHistoryThread: fallo commit conexiones: {e}")
            shared_state.record_thread_error("process_history", str(e))
            try:
                db.session.rollback()
            except Exception:
                pass

        # Limpieza de cache de claves antiguas para evitar crecimiento de memoria (memory leak prevention)
        if len(self._conn_cache) > 5000:
            self._conn_cache = {k: v for k, v in self._conn_cache.items() if k in seen_keys}

    # ------------------------------------------------------------------
    def run(self):
        shared_state.update_thread_status("process_history", True)
        shared_state.add_log("INFO", "thread", "ProcessHistoryThread iniciado", "ProcessHistoryThread")
        logger.info("ProcessHistoryThread started")

        if self.app is None:
            logger.error("ProcessHistoryThread: no se paso instancia Flask app - Thread se detendra")
            shared_state.add_log(
                "ERROR", "system",
                "ProcessHistoryThread: no puede funcionar sin contexto Flask app",
                "ProcessHistoryThread"
            )
            shared_state.update_thread_status("process_history", False)
            return

        # Esperar un poco para dar a ProcessThread oportunidad de recopilar primer lote de datos
        time.sleep(2)

        update_count = 0
        while not self._stop_event.is_set():
            try:
                from app import db
                from app.models import ProcessHistory, ProcessConnection

                with self.app.app_context():
                    self._sync_processes(db, ProcessHistory)
                    self._sync_connections(db, ProcessConnection)

                shared_state.update_thread_status("process_history", True)
                update_count += 1
                if update_count % 12 == 0:  # ~60 segundos con intervalo 5s
                    shared_state.add_log(
                        "INFO", "system",
                        f"Seguimiento procesos: {len(self._active_pid_to_row_id)} procesos activos en registro",
                        "ProcessHistoryThread"
                    )

            except Exception as e:
                logger.error(f"ProcessHistoryThread error: {e}")
                shared_state.add_log("ERROR", "system", f"Error en ProcessHistoryThread: {e}", "ProcessHistoryThread")
                shared_state.record_thread_error("process_history", str(e))

            self._stop_event.wait(self.interval)

        shared_state.update_thread_status("process_history", False)
        shared_state.add_log("WARNING", "thread", "ProcessHistoryThread detenido", "ProcessHistoryThread")

    def stop(self):
        self._stop_event.set()
