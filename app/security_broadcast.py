"""Authenticated, stoppable Socket.IO telemetry broadcaster.

The worker never uses namespace-wide broadcast. Each event is emitted only to
SIDs supplied by the authentication boundary's live-session registry.
"""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable, Mapping
from typing import Any

logger = logging.getLogger(__name__)


class SecurityBroadcaster:
    def __init__(
        self,
        socketio,
        snapshot_provider: Callable[[], Mapping[str, Any]],
        authenticated_sid_provider: Callable[[], Iterable[str]],
        *,
        interval_seconds: float = 1.0,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        self._socketio = socketio
        self._snapshot_provider = snapshot_provider
        self._authenticated_sid_provider = authenticated_sid_provider
        self._interval = interval_seconds
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    @property
    def is_current_thread(self) -> bool:
        with self._lock:
            return self._thread is threading.current_thread()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="MiniSIEMAuthenticatedBroadcaster",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> bool:
        self._stop_event.set()
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        if thread is threading.current_thread():
            return False
        thread.join(timeout=max(0.0, timeout))
        stopped = not thread.is_alive()
        if stopped:
            with self._lock:
                if self._thread is thread:
                    self._thread = None
        return stopped

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                snapshot = self._snapshot_provider()
                if not isinstance(snapshot, Mapping):
                    raise TypeError("snapshot_provider must return a mapping")
                recipients = tuple(dict.fromkeys(
                    sid for sid in self._authenticated_sid_provider()
                    if isinstance(sid, str) and sid
                ))
                for sid in recipients:
                    if self._stop_event.is_set():
                        break
                    for event_name, payload in snapshot.items():
                        if self._stop_event.is_set():
                            break
                        if not isinstance(event_name, str) or not event_name:
                            continue
                        # Re-check immediately before each emit so a SID revoked
                        # after the cycle snapshot cannot receive later events.
                        if sid not in set(self._authenticated_sid_provider()):
                            break
                        self._socketio.emit(
                            event_name, payload, to=sid, namespace="/"
                        )
            except Exception:
                logger.exception("Authenticated telemetry broadcast failed")
            self._stop_event.wait(self._interval)
