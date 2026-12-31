"""
File Activity Monitor Thread - Thread Monitor Actividad Archivos
==================================================================
Nueva funcionalidad completa (Extension Mini-SIEM) - no modifica Threads existentes.

Metodologia (Polling-based, sin dependencias externas):
  En lugar de usar libreria watchdog (no instalada, agregarla violaria
  restriccion "Minimal Impact / minimos cambios posibles"), este Thread usa
  tomar "snapshot" periodico de archivos en rutas definidas en
  config/settings.py (FILE_MONITOR_PATHS), via os.walk + os.stat, y comparar
  con snapshot anterior para detectar:

    - Create  : archivo aparecio en nuevo snapshot, no estaba en anterior
    - Delete  : archivo estaba en snapshot anterior y desaparecio en nuevo
    - Modify  : mismo path pero mtime o size cambiaron
    - Read    : no detectable via stat solo (requiere auditd/eBPF) - no implementado
                aqui se evitan dependencias OS adicionales; documentado como limitacion conocida
                (ver reporte de entrega).
    - Rename  : no se correlaciona como evento unico; puede aparecer como Delete+Create

  Vincular PID al proceso responsable no disponible via stat() directo (requiere
  eBPF/auditd para rastrear syscalls reales). Como solucion practica y segura, se registra
  pid=0 con process_name="unknown" cuando no se puede determinar proceso, y queda
  Estructura (file_events.pid) lista para enlace completo si se agrega auditd despues.

  Hashing: SHA256 solo para archivos menores a FILE_HASH_MAX_SIZE_MB
  (default 10MB) para evitar consumo CPU/IO en archivos grandes.

Restricciones cumplidas:
  - Sin nueva dependencia externa (watchdog) - solo os/hashlib estandar
  - Rutas limitadas y configurables, no escaneo completo del filesystem
  - No convertir errores de permisos o inventarios parciales en eventos de borrado
  - Thread independiente, daemon=True, se detiene seguro via stop()
"""

import threading
import time
import os
import hashlib
import logging
import stat
from datetime import datetime, timezone

from app.services.shared_state import shared_state

logger = logging.getLogger(__name__)

DEFAULT_INTERVAL = 5.0
DEFAULT_HASH_MAX_SIZE_MB = 10
DEFAULT_MAX_FILES_PER_SCAN = 5000  # Proteccion contra rutas gigantes que consumen CPU/IO


def _is_link_or_junction(path: str) -> bool:
    """Return True for symlinks/junctions; unreadable paths fail closed."""
    try:
        if os.path.islink(path):
            return True
        isjunction = getattr(os.path, "isjunction", None)
        return bool(isjunction and isjunction(path))
    except OSError:
        return True


def _sha256_of_file(path: str, max_size_mb: float) -> str:
    """Calcula SHA256 de archivo regular, sin seguir symlinks/junctions."""
    try:
        if _is_link_or_junction(path):
            return None
        file_stat = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(file_stat.st_mode):
            return None
        if file_stat.st_size > max_size_mb * 1024 * 1024:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None
    except Exception:
        return None


def _current_user_for_path(path: str) -> str:
    """Intenta determinar duenio archivo (best-effort, no falla Thread si falla)."""
    try:
        import pwd
        st = os.stat(path)
        return pwd.getpwuid(st.st_uid).pw_name
    except Exception:
        return "unknown"


class FileMonitorThread(threading.Thread):
    """Thread Monitor Actividad Archivos en rutas definidas"""

    def __init__(self, app=None, watch_paths=None, interval: float = DEFAULT_INTERVAL,
                 hash_max_size_mb: float = DEFAULT_HASH_MAX_SIZE_MB,
                 max_files_per_scan: int = DEFAULT_MAX_FILES_PER_SCAN):
        super().__init__(name="FileMonitorThread", daemon=True)
        self.app = app
        self.watch_paths = watch_paths or []
        self.interval = interval
        self.hash_max_size_mb = hash_max_size_mb
        self.max_files_per_scan = max_files_per_scan
        self._stop_event = threading.Event()

        # snapshot anterior: path -> {"mtime":..., "size":...}
        self._prev_snapshot: dict = {}
        self._first_scan_done = False
        self._scan_incomplete = False

    # ------------------------------------------------------------------
    def _take_snapshot(self) -> dict | None:
        """Return a complete snapshot, or None when any part of the inventory is incomplete."""
        snapshot = {}
        count = 0
        incomplete = False

        def record_walk_error(_error):
            nonlocal incomplete
            incomplete = True

        for base_path in self.watch_paths:
            # Check the configured root itself before isdir()/walk(): both
            # may follow a symlink or junction supplied as the root path.
            if _is_link_or_junction(base_path) or not os.path.isdir(base_path):
                # A link, missing or inaccessible root is not proof that every
                # previously observed file beneath it was deleted.
                incomplete = True
                continue
            try:
                for root, dirs, files in os.walk(
                    base_path, followlinks=False, onerror=record_walk_error
                ):
                    # os.walk does not follow directory symlinks by default, but
                    # prune them explicitly (including Windows junctions) so a
                    # later refactor cannot silently widen the watched tree.
                    dirs[:] = [
                        dirname for dirname in dirs
                        if not _is_link_or_junction(os.path.join(root, dirname))
                    ]
                    for fname in files:
                        if count >= self.max_files_per_scan:
                            return None
                        full_path = os.path.join(root, fname)
                        try:
                            if _is_link_or_junction(full_path):
                                continue
                            st = os.stat(full_path, follow_symlinks=False)
                            if not stat.S_ISREG(st.st_mode):
                                continue
                            snapshot[full_path] = {
                                "mtime": st.st_mtime,
                                "size": st.st_size,
                            }
                            count += 1
                        except (PermissionError, FileNotFoundError, OSError):
                            incomplete = True
                            continue
            except (PermissionError, OSError):
                incomplete = True
                continue
        return None if incomplete else snapshot

    # ------------------------------------------------------------------
    def _diff_and_record(self, db, FileEvent, prev: dict, curr: dict):
        """Compara dos snapshots y registra eventos (create/modify/delete) en DB"""
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        prev_paths = set(prev.keys())
        curr_paths = set(curr.keys())

        created = curr_paths - prev_paths
        deleted = prev_paths - curr_paths
        common = curr_paths & prev_paths

        events_to_add = []

        # ---- Created ----
        for path in created:
            size_after = curr[path]["size"]
            hash_after = _sha256_of_file(path, self.hash_max_size_mb)
            logger.debug(f"FileMonitorThread [CREATE] path={path} size={size_after} hash={hash_after}")
            events_to_add.append(FileEvent(
                pid=0,
                process_name="unknown",
                operation="create",
                file_path=path,
                timestamp=now,
                user=_current_user_for_path(path),
                file_size_before=None,
                file_size_after=size_after,
                hash_before=None,
                hash_after=hash_after,
            ))

        # ---- Deleted ----
        for path in deleted:
            size_before = prev[path]["size"]
            logger.debug(f"FileMonitorThread [DELETE] path={path} last_known_size={size_before}")
            events_to_add.append(FileEvent(
                pid=0,
                process_name="unknown",
                operation="delete",
                file_path=path,
                timestamp=now,
                user="unknown",
                file_size_before=size_before,
                file_size_after=None,
                hash_before=None,
                hash_after=None,
            ))

        # ---- Modified (same path, mtime or size changed) ----
        for path in common:
            p_info, c_info = prev[path], curr[path]
            if p_info["mtime"] != c_info["mtime"] or p_info["size"] != c_info["size"]:
                hash_after = _sha256_of_file(path, self.hash_max_size_mb)
                logger.debug(
                    f"FileMonitorThread [WRITE] path={path} "
                    f"size {p_info['size']}->{c_info['size']} "
                    f"mtime {p_info['mtime']}->{c_info['mtime']} hash={hash_after}"
                )
                events_to_add.append(FileEvent(
                    pid=0,
                    process_name="unknown",
                    operation="write",
                    file_path=path,
                    timestamp=now,
                    user=_current_user_for_path(path),
                    file_size_before=p_info["size"],
                    file_size_after=c_info["size"],
                    hash_before=None,  # no tenemos hash snapshot anterior sin costo doble
                    hash_after=hash_after,
                ))

        if not events_to_add:
            return 0

        try:
            for ev in events_to_add:
                db.session.add(ev)
            db.session.commit()
            shared_state.record_db_write("file_monitor", len(events_to_add))
        except Exception as e:
            logger.error(f"FileMonitorThread: fallo commit eventos: {e}")
            shared_state.record_thread_error("file_monitor", str(e))
            try:
                db.session.rollback()
            except Exception:
                pass
            return 0

        return len(events_to_add)

    # ------------------------------------------------------------------
    def run(self):
        shared_state.update_thread_status("file_monitor", True)

        if not self.watch_paths:
            shared_state.add_log(
                "WARNING", "system",
                "FileMonitorThread: no hay rutas definidas para monitoreo (FILE_MONITOR_PATHS vacia)",
                "FileMonitorThread"
            )
            logger.warning("FileMonitorThread: no watch_paths configured, idling")

        if self.app is None:
            logger.error("FileMonitorThread: no se paso instancia Flask app - Thread se detendra")
            shared_state.add_log(
                "ERROR", "system",
                "FileMonitorThread: no puede trabajar sin contexto Flask app",
                "FileMonitorThread"
            )
            shared_state.update_thread_status("file_monitor", False)
            return

        shared_state.add_log(
            "INFO", "thread",
            f"FileMonitorThread iniciado - monitorea {len(self.watch_paths)} rutas",
            "FileMonitorThread"
        )
        logger.info(f"FileMonitorThread started, watching: {self.watch_paths}")

        update_count = 0
        while not self._stop_event.is_set():
            try:
                curr_snapshot = self._take_snapshot()

                if curr_snapshot is None:
                    # Never diff an incomplete inventory: doing so could classify
                    # unobserved files as deletions.
                    if not self._scan_incomplete:
                        logger.warning(
                            "FileMonitorThread: incomplete scan (file budget exceeded or path inaccessible); "
                            "discarding snapshot and retaining previous baseline",
                        )
                        shared_state.add_log(
                            "WARNING", "system",
                            "File Monitor scan incomplete; previous baseline retained "
                            "to avoid false delete events.",
                            "FileMonitorThread",
                        )
                    self._scan_incomplete = True
                else:
                    self._scan_incomplete = False
                    if self._first_scan_done:
                        from app import db
                        from app.models import FileEvent

                        with self.app.app_context():
                            n_events = self._diff_and_record(
                                db, FileEvent, self._prev_snapshot, curr_snapshot
                            )
                            if n_events > 0:
                                shared_state.add_log(
                                    "INFO", "system",
                                    f"Detectados {n_events} eventos de archivo nuevos",
                                    "FileMonitorThread"
                                )
                    else:
                        # First complete scan is baseline only; pre-existing files
                        # must not be recorded as creates.
                        self._first_scan_done = True
                        shared_state.add_log(
                            "INFO", "system",
                            f"Snapshot base: {len(curr_snapshot)} archivos",
                            "FileMonitorThread"
                        )

                    self._prev_snapshot = curr_snapshot

                shared_state.update_thread_status("file_monitor", True)
                update_count += 1

            except Exception as e:
                logger.error(f"FileMonitorThread error: {e}")
                shared_state.add_log("ERROR", "system", f"Error en FileMonitorThread: {e}", "FileMonitorThread")
                shared_state.record_thread_error("file_monitor", str(e))

            self._stop_event.wait(self.interval)

        shared_state.update_thread_status("file_monitor", False)
        shared_state.add_log("WARNING", "thread", "FileMonitorThread detenido", "FileMonitorThread")

    def stop(self):
        self._stop_event.set()
