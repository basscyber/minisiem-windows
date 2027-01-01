"""Flask authentication boundary for the local-only Mini-SIEM runtime.

Install after app configuration and before application blueprints. The Flask
session is a signed cookie, not a server-side session. Idle and absolute
lifetimes are enforced on every HTTP request and Socket.IO event.
"""
from __future__ import annotations

import secrets
import threading
import time
from collections import deque
from typing import Callable, Iterable

from flask import Blueprint, abort, current_app, g, jsonify, redirect, render_template_string, request, session, url_for

from app.security_auth import csrf_token_matches, new_csrf_token, verify_password
from app.security_boundary import DEFAULT_ALLOWED_HOSTS, is_allowed_local_request

IDLE_TIMEOUT_SECONDS = 15 * 60
ABSOLUTE_TIMEOUT_SECONDS = 8 * 60 * 60
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_MAX_FAILURES = 5
LOGIN_LOCK_SECONDS = 15 * 60
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

_LOGIN_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mini-SIEM · Operator login</title></head><body><main>
<h1>Mini-SIEM</h1><h2>Local operator sign in</h2>
{% if error %}<p role="alert">{{ error }}</p>{% endif %}
<form method="post" action="{{ action }}">
<input type="hidden" name="csrf_token" value="{{ csrf }}">
<label for="password">Passphrase</label>
<input id="password" name="password" type="password" minlength="16" maxlength="1024"
 autocomplete="current-password" required autofocus>
<button type="submit">Sign in</button></form></main></body></html>"""


class LoginThrottle:
    def __init__(self, clock: Callable[[], float] = time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    def admit(self, key: str) -> bool:
        """Atomically check the lock and reserve one attempt before verification.

        Recording the attempt under the same lock as the check means concurrent
        requests cannot all pass the check before any failure is recorded.
        A successful login clears the counter via clear().
        """
        now = self._clock()
        with self._lock:
            events = self._failures.setdefault(key, deque())
            while events and now - events[0] >= LOGIN_WINDOW_SECONDS:
                events.popleft()
            if len(events) >= LOGIN_MAX_FAILURES and now - events[-1] < LOGIN_LOCK_SECONDS:
                return False
            events.append(now)
            return True

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


def _is_authenticated(now: float) -> bool:
    if session.get("authenticated") is not True:
        return False
    created = session.get("auth_created_at")
    if not isinstance(created, (int, float)):
        session.clear()
        return False
    if now - created >= ABSOLUTE_TIMEOUT_SECONDS:
        session.clear()
        return False
    return True


def _csrf_value() -> str:
    token = session.get("csrf_token")
    if not isinstance(token, str) or len(token) < 32:
        token = new_csrf_token()
        session["csrf_token"] = token
    return token


def _request_wants_json() -> bool:
    return request.path.startswith(("/api/", "/reports/", "/export/")) or request.accept_mimetypes.best == "application/json"


def _guard_socketio(
    socketio,
    allowed_hosts: Iterable[str],
    session_check: Callable[[], bool],
    sid_sessions: dict[str, str],
    sid_lock: threading.RLock,
) -> None:
    server = getattr(socketio, "server", None)
    handlers_by_namespace = getattr(server, "handlers", None)
    if not isinstance(handlers_by_namespace, dict):
        raise RuntimeError("Socket.IO handlers unavailable; refusing unguarded startup")
    if any(namespace != "/" and bool(events) for namespace, events in handlers_by_namespace.items()):
        raise RuntimeError("Non-root Socket.IO namespace found; refusing unguarded startup")

    def authorized() -> bool:
        return (
            is_allowed_local_request(
                request.remote_addr, request.host, request.headers.get("Origin"),
                allowed_hosts, require_origin=True,
            )
            and session_check()
        )

    handlers = handlers_by_namespace.setdefault("/", {})
    if not isinstance(handlers, dict):
        raise RuntimeError("Socket.IO handler registry invalid")

    for event_name, flask_handler in list(handlers.items()):
        if getattr(flask_handler, "_mini_siem_security_wrapped", False):
            continue
        # Flask-SocketIO stores a context-establishing wrapper created by
        # SocketIO.on(). Wrap its __wrapped__ user callback, then re-register
        # through socketio.on_event() so Flask's request/session context is
        # pushed before our authorization logic runs.
        original = getattr(flask_handler, "__wrapped__", None)
        if not callable(original):
            raise RuntimeError(
                f"Socket.IO handler {event_name!r} is not a Flask-SocketIO wrapper"
            )
        if event_name == "connect":
            def guarded_user(*args, __original=original, **kwargs):
                if not authorized():
                    return False
                result = __original(*args, **kwargs)
                sid = getattr(request, "sid", None)
                session_id = session.get("session_id")
                if result is not False and isinstance(sid, str) and isinstance(session_id, str):
                    with sid_lock:
                        sid_sessions[sid] = session_id
                return result
        elif event_name == "disconnect":
            def guarded_user(*args, __original=original, **kwargs):
                sid = getattr(request, "sid", None)
                if isinstance(sid, str):
                    with sid_lock:
                        sid_sessions.pop(sid, None)
                return __original(*args, **kwargs)
        else:
            def guarded_user(*args, __original=original, **kwargs):
                sid = getattr(request, "sid", None)
                session_id = session.get("session_id")
                with sid_lock:
                    bound_session = sid_sessions.get(sid) if isinstance(sid, str) else None
                if not authorized() or not isinstance(session_id, str) or bound_session != session_id:
                    try:
                        from flask_socketio import disconnect
                        disconnect()
                    except Exception:
                        pass
                    return None
                return __original(*args, **kwargs)
        guarded_user._mini_siem_security_wrapped = True
        socketio.on_event(event_name, guarded_user, namespace="/")

    if "connect" not in handlers:
        def reject_connect(*_args, **_kwargs):
            return False
        reject_connect._mini_siem_security_wrapped = True
        socketio.on_event("connect", reject_connect, namespace="/")
    if "disconnect" not in handlers:
        def cleanup_disconnect(*_args, **_kwargs):
            sid = getattr(request, "sid", None)
            if isinstance(sid, str):
                with sid_lock:
                    sid_sessions.pop(sid, None)
        cleanup_disconnect._mini_siem_security_wrapped = True
        socketio.on_event("disconnect", cleanup_disconnect, namespace="/")


def assert_socketio_handlers_guarded(socketio) -> None:
    """Fail startup if any registered Socket.IO handler bypasses the guard."""
    server = getattr(socketio, "server", None)
    handlers_by_namespace = getattr(server, "handlers", None)
    if not isinstance(handlers_by_namespace, dict):
        raise RuntimeError("Socket.IO handlers unavailable; refusing unguarded startup")
    for namespace, handlers in handlers_by_namespace.items():
        if namespace != "/" and handlers:
            raise RuntimeError("Non-root Socket.IO namespace found; refusing unguarded startup")
        if not isinstance(handlers, dict):
            raise RuntimeError("Socket.IO handler registry invalid")
        if any(not getattr(handler, "_mini_siem_security_wrapped", False) for handler in handlers.values()):
            raise RuntimeError("Unprotected Socket.IO handler registered after security installation")


def install_flask_security(
    app,
    credential_store,
    *,
    socketio=None,
    start_collectors: Callable[[], None] | None = None,
    stop_collectors: Callable[[], None] | None = None,
    allowed_hosts: Iterable[str] = DEFAULT_ALLOWED_HOSTS,
    clock: Callable[[], float] = time.time,
) -> None:
    """Install global network boundary, operator login, session and CSRF guards.

    Call after configuration and before registering application blueprints.
    credential_store.load() must provide password_verifier and session_secret.
    Collectors are started only after successful authentication.
    """
    if app.extensions.get("mini_siem_security") is not None:
        raise RuntimeError("Security extension already installed")
    record = credential_store.load()
    verifier, signing_secret = record.get("password_verifier"), record.get("session_secret")
    if not isinstance(verifier, str) or not isinstance(signing_secret, str):
        raise RuntimeError("Credential record incomplete; refusing startup")

    app.secret_key = signing_secret
    app.config.update(
        SESSION_COOKIE_NAME="mini_siem_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=False,
        SESSION_COOKIE_PATH="/",
        PERMANENT_SESSION_LIFETIME=ABSOLUTE_TIMEOUT_SECONDS,
        SESSION_REFRESH_EACH_REQUEST=False,
    )
    allowed = tuple(allowed_hosts)
    throttle = LoginThrottle(clock)
    lifecycle_lock = threading.RLock()
    state = {"collectors_started": False}
    active_sessions: dict[str, dict[str, float]] = {}
    active_sessions_lock = threading.RLock()
    sid_sessions: dict[str, str] = {}
    sid_lock = threading.RLock()
    auth_bp = Blueprint("mini_siem_auth", __name__)

    def authenticated_session() -> bool:
        now = clock()
        sid = session.get("session_id")
        if not _is_authenticated(now) or not isinstance(sid, str):
            if isinstance(sid, str):
                with active_sessions_lock:
                    active_sessions.pop(sid, None)
                disconnect_socket_clients(sid)
                stop_collectors_if_idle()
            return False
        expired = False
        with active_sessions_lock:
            record = active_sessions.get(sid)
            if not isinstance(record, dict):
                expired = True
                session.clear()
            else:
                created = record.get("created_at")
                last_seen = record.get("last_seen")
                if (
                    not isinstance(created, (int, float))
                    or not isinstance(last_seen, (int, float))
                    or now - created >= ABSOLUTE_TIMEOUT_SECONDS
                    or now - last_seen >= IDLE_TIMEOUT_SECONDS
                ):
                    active_sessions.pop(sid, None)
                    expired = True
                    session.clear()
                else:
                    record["last_seen"] = now
        if expired:
            disconnect_socket_clients(sid)
            stop_collectors_if_idle()
            return False
        session["auth_last_seen"] = now
        return True

    def stop_collectors_if_idle() -> None:
        if stop_collectors is None:
            return
        with lifecycle_lock:
            with active_sessions_lock:
                no_active_sessions = not active_sessions
            if state["collectors_started"] and no_active_sessions:
                try:
                    stop_collectors()
                finally:
                    state["collectors_started"] = False

    def authenticated_socket_sids() -> tuple[str, ...]:
        now = clock()
        expired_sessions: set[str] = set()
        with active_sessions_lock:
            for session_id, record in list(active_sessions.items()):
                created, last_seen = record.get("created_at"), record.get("last_seen")
                if (
                    not isinstance(created, (int, float))
                    or not isinstance(last_seen, (int, float))
                    or now - created >= ABSOLUTE_TIMEOUT_SECONDS
                    or now - last_seen >= IDLE_TIMEOUT_SECONDS
                ):
                    active_sessions.pop(session_id, None)
                    expired_sessions.add(session_id)
            active_ids = set(active_sessions)
        if expired_sessions:
            for session_id in expired_sessions:
                disconnect_socket_clients(session_id)
            stop_collectors_if_idle()
        with sid_lock:
            return tuple(
                socket_sid for socket_sid, session_id in sid_sessions.items()
                if session_id in active_ids
            )

    def disconnect_socket_clients(session_id: str | None = None) -> None:
        if socketio is None:
            return
        server = getattr(socketio, "server", None)
        disconnect_client = getattr(server, "disconnect", None)
        if not callable(disconnect_client):
            return
        with sid_lock:
            targets = [
                socket_sid for socket_sid, bound_session in sid_sessions.items()
                if session_id is None or bound_session == session_id
            ]
            for socket_sid in targets:
                sid_sessions.pop(socket_sid, None)
        for socket_sid in targets:
            try:
                disconnect_client(socket_sid, namespace="/")
            except Exception:
                app.logger.warning("Unable to disconnect a revoked Socket.IO client")

    @auth_bp.route("/auth/login", methods=["GET", "POST"])
    def login():
        if authenticated_session():
            return redirect("/", code=303)
        csrf_token = _csrf_value()
        if request.method == "GET":
            return render_template_string(
                _LOGIN_TEMPLATE, csrf=csrf_token,
                action=url_for("mini_siem_auth.login"), error=None,
            )
        if not csrf_token_matches(csrf_token, request.form.get("csrf_token", "")):
            abort(403)
        key = request.remote_addr or "unknown"
        if not throttle.admit(key):
            return render_template_string(
                _LOGIN_TEMPLATE, csrf=_csrf_value(),
                action=url_for("mini_siem_auth.login"),
                error="Sign-in temporarily unavailable. Try again later.",
            ), 429
        if not verify_password(request.form.get("password", ""), verifier):
            return render_template_string(
                _LOGIN_TEMPLATE, csrf=_csrf_value(),
                action=url_for("mini_siem_auth.login"), error="Invalid credentials.",
            ), 401

        throttle.clear(key)
        session.clear()
        now = clock()
        session.permanent = True
        session["authenticated"] = True
        session["auth_created_at"] = now
        session["auth_last_seen"] = now
        sid = secrets.token_urlsafe(32)
        session["session_id"] = sid
        session["csrf_token"] = new_csrf_token()
        with active_sessions_lock:
            active_sessions[sid] = {"created_at": now, "last_seen": now}
        if start_collectors is not None:
            with lifecycle_lock:
                if not state["collectors_started"]:
                    try:
                        start_collectors()
                        state["collectors_started"] = True
                    except Exception:
                        with active_sessions_lock:
                            active_sessions.pop(sid, None)
                        session.clear()
                        current_app.logger.exception("Collector startup failed after operator login")
                        return "Service initialization failed.", 503
        return redirect("/", code=303)

    @auth_bp.route("/auth/logout", methods=["POST"])
    def logout():
        sid = session.get("session_id")
        if isinstance(sid, str):
            with active_sessions_lock:
                active_sessions.pop(sid, None)
        session.clear()
        disconnect_socket_clients(sid if isinstance(sid, str) else None)
        stop_collectors_if_idle()
        return redirect(url_for("mini_siem_auth.login"), code=303)

    @auth_bp.route("/auth/csrf", methods=["GET"])
    def csrf():
        if not authenticated_session():
            return jsonify({"error": "authentication_required"}), 401
        return jsonify({"csrf_token": _csrf_value()})

    app.register_blueprint(auth_bp)

    @app.before_request
    def _mini_siem_security_gate():
        g.mini_siem_csp_nonce = secrets.token_urlsafe(18)
        if not is_allowed_local_request(
            request.remote_addr, request.host, request.headers.get("Origin"), allowed
        ):
            abort(403)
        endpoint = request.endpoint or ""
        if endpoint == "static":
            return None
        if endpoint.startswith("mini_siem_auth."):
            if endpoint == "mini_siem_auth.logout":
                expected = session.get("csrf_token", "")
                supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
                if not authenticated_session() or not csrf_token_matches(expected, supplied):
                    abort(403)
            return None

        had_session = session.get("authenticated") is True
        prior_session_id = session.get("session_id")
        if not authenticated_session():
            if had_session and isinstance(prior_session_id, str):
                with active_sessions_lock:
                    active_sessions.pop(prior_session_id, None)
                disconnect_socket_clients(prior_session_id)
                stop_collectors_if_idle()
            if _request_wants_json():
                return jsonify({"error": "authentication_required"}), 401
            return redirect(url_for("mini_siem_auth.login"), code=302)
        if request.method not in _SAFE_METHODS:
            expected = session.get("csrf_token", "")
            supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
            if not csrf_token_matches(expected, supplied):
                abort(403)
        return None

    @app.context_processor
    def _mini_siem_template_security_context():
        return {"csp_nonce": getattr(g, "mini_siem_csp_nonce", "")}

    @app.after_request
    def _mini_siem_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        # "no-referrer" makes browsers send "Origin: null" on the login form POST,
        # which the origin allowlist rejects. "same-origin" still sends nothing
        # to other sites and keeps the exact Origin for local requests.
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            f"script-src 'self' 'nonce-{getattr(g, 'mini_siem_csp_nonce', '')}' https://cdn.jsdelivr.net https://cdn.socket.io; "
            "script-src-attr 'none'; "
            "style-src 'self' https://cdn.jsdelivr.net; "
            "style-src-attr 'none'; "
            "font-src 'self' https://cdn.jsdelivr.net data:; "
            "img-src 'self' data:; "
            "connect-src 'self' ws://127.0.0.1:5000 ws://localhost:5000; "
            "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
        )
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response

    if socketio is not None:
        _guard_socketio(socketio, allowed, authenticated_session, sid_sessions, sid_lock)
        assert_socketio_handlers_guarded(socketio)

    app.extensions["mini_siem_security"] = {
        "throttle": throttle,
        "assert_socketio_handlers_guarded": (
            (lambda: assert_socketio_handlers_guarded(socketio))
            if socketio is not None else None
        ),
        "authenticated_socket_sids": authenticated_socket_sids,
        "disconnect_socket_clients": disconnect_socket_clients,
        "collector_state": state,
        "idle_timeout_seconds": IDLE_TIMEOUT_SECONDS,
        "absolute_timeout_seconds": ABSOLUTE_TIMEOUT_SECONDS,
        "session_mode": "signed-cookie plus process-local revocation registry; restart revokes sessions",
    }
