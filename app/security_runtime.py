"""Transactional lifecycle manager for Mini-SIEM background workers.

This module is deliberately framework-agnostic. The Flask integration supplies
worker factories only after a valid operator login. Optional collectors such
as File Monitor must be omitted unless explicitly enabled by configuration.
"""
from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from typing import Any


class RuntimeSupervisor:
    def __init__(
        self,
        worker_factories: Mapping[str, Callable[[], Any]],
        *,
        broadcaster=None,
        join_timeout: float = 3.0,
    ) -> None:
        if join_timeout <= 0:
            raise ValueError("join_timeout must be positive")
        self._factories = dict(worker_factories)
        self._broadcaster = broadcaster
        self._join_timeout = join_timeout
        self._workers: dict[str, Any] = {}
        self._lock = threading.RLock()
        self._started = False
        self._stopping = False

    @property
    def is_started(self) -> bool:
        with self._lock:
            return self._started

    def start(self) -> None:
        with self._lock:
            if self._stopping:
                raise RuntimeError("Cannot start runtime while shutdown is in progress")
            if self._started:
                return
            started: dict[str, Any] = {}
            try:
                for name, factory in self._factories.items():
                    worker = factory()
                    if not all(callable(getattr(worker, method, None)) for method in ("start", "stop", "join", "is_alive")):
                        raise TypeError(f"Worker {name!r} must implement start/stop/join/is_alive")
                    try:
                        worker.start()
                    except Exception:
                        if worker.is_alive():
                            started[name] = worker
                        raise
                    started[name] = worker
                if self._broadcaster is not None:
                    try:
                        self._broadcaster.start()
                    except Exception:
                        try:
                            self._broadcaster.stop(timeout=self._join_timeout)
                        except Exception:
                            pass
                        raise
                self._workers = started
                self._started = True
            except Exception as exc:
                self._stop_workers(started)
                raise RuntimeError("Background runtime startup failed; started workers were stopped") from exc

    def _stop_workers(self, workers: Mapping[str, Any]) -> list[str]:
        for worker in workers.values():
            try:
                worker.stop()
            except Exception:
                pass
        alive: list[str] = []
        for name, worker in workers.items():
            try:
                worker.join(timeout=self._join_timeout)
                if worker.is_alive():
                    alive.append(name)
            except Exception:
                alive.append(name)
        return alive

    def stop(self) -> None:
        with self._lock:
            if self._stopping:
                return
            self._stopping = True
            workers = dict(self._workers)
        broadcaster_error = None
        try:
            if self._broadcaster is not None:
                try:
                    stopped = self._broadcaster.stop(timeout=self._join_timeout)
                    if (
                        stopped is False
                        and getattr(self._broadcaster, "is_running", False)
                        and not getattr(self._broadcaster, "is_current_thread", False)
                    ):
                        broadcaster_error = "Authenticated broadcaster did not stop within timeout"
                except Exception as exc:
                    broadcaster_error = f"Authenticated broadcaster shutdown failed: {exc}"
            alive = self._stop_workers(workers)
            with self._lock:
                self._workers = {
                    name: worker for name, worker in workers.items()
                    if worker.is_alive()
                }
                self._started = bool(self._workers)
        finally:
            with self._lock:
                self._stopping = False
        failures = []
        if broadcaster_error:
            failures.append(broadcaster_error)
        if alive:
            failures.append(f"Background workers did not stop within timeout: {', '.join(alive)}")
        if failures:
            raise RuntimeError("; ".join(failures))

    def health(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {
                name: {
                    "alive": bool(worker.is_alive()),
                    "name": getattr(worker, "name", name),
                }
                for name, worker in self._workers.items()
            }
