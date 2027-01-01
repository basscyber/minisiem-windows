"""
Export Blueprint - Sistema exportacion unificado (Extension Mini-SIEM)
==================================================================
Nueva funcionalidad completa - no modifica reports.py existente.

Cubre:
  - Export proceso unico (su historial + todas sus conexiones)
  - Export todos los procesos registrados
  - Export con rango temporal (start/end ISO datetime en query params)
  - Export eventos archivos (FileEvent) mismos formatos

Formatos soportados: csv, xlsx, json, pdf
Formato via query param ?format=csv|xlsx|json|pdf (default: json)

Todos routes solo lectura (GET) y no modifican datos.
"""

import io
import csv
import json
import time
from datetime import datetime, timezone

from flask import Blueprint, request, jsonify, send_file, Response
from app.export_profiles import (
    MAX_EXPORT_RESPONSE_BYTES, ExportLimitExceeded,
    apply_export_profile, apply_export_row_profile,
    encode_json_with_budget, enforce_export_budget, validate_export_profile,
)
from app.security_exports import SafeCSVWriter, append_safe_xlsx_rows
from app.security_pdf import build_table_pdf

export_bp = Blueprint("export", __name__)

MAX_EXPORT_ROWS = 5000
MAX_EXPORT_FILTER_LENGTH = 200
MAX_PID_VALUE = 2_147_483_647  # signed 32-bit DB integer compatibility


class _SafeWorksheet:
    """Worksheet proxy that neutralizes values before openpyxl sees them."""
    def __init__(self, worksheet):
        object.__setattr__(self, "_worksheet", worksheet)

    def append(self, row):
        append_safe_xlsx_rows(self._worksheet, [row])

    def __getattr__(self, name):
        return getattr(self._worksheet, name)

    def __setattr__(self, name, value):
        if name == "_worksheet":
            object.__setattr__(self, name, value)
        else:
            setattr(self._worksheet, name, value)



# ============================================================================
# Helpers
# ============================================================================

def _parse_iso_datetime(value):
    """Parse an ISO-8601 filter strictly; invalid filters must never broaden exports."""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("Invalid datetime filter")
    try:
        return datetime.fromisoformat(value)
    except (ValueError, TypeError):
        raise ValueError("Invalid datetime filter") from None


def _validated_export_profile():
    profile = validate_export_profile(request.args.get("profile"))
    if profile is None:
        return None, (jsonify({
            "error": "invalid_export_profile",
            "allowed": ["forensic", "redacted"],
        }), 400)
    return profile, None


def _export_size_error():
    return jsonify({
        "error": "export_too_large",
        "max_bytes": MAX_EXPORT_RESPONSE_BYTES,
        "hint": "Narrow the time range or select fewer records.",
    }), 413


def _validated_export_format(allowed_formats):
    """Validate output format for exports that do not support time filters."""
    fmt = request.args.get("format", "json").strip().lower()
    if fmt not in allowed_formats:
        return None, (jsonify({"error": "unsupported_export_format"}), 400)
    return fmt, None


def _validated_export_options(allowed_formats):
    """Validate format and time filters before querying potentially sensitive data."""
    fmt = request.args.get("format", "json").strip().lower()
    if fmt not in allowed_formats:
        return None, None, None, (jsonify({"error": "unsupported_export_format"}), 400)
    try:
        start = _parse_iso_datetime(request.args.get("start"))
        end = _parse_iso_datetime(request.args.get("end"))
        if start is not None and end is not None:
            if (start.tzinfo is None) != (end.tzinfo is None):
                return None, None, None, (jsonify({"error": "datetime_filters_must_use_compatible_timezones"}), 400)
        # SQLite DateTime columns are stored as naive UTC. Normalize aware
        # request values before binding them to SQLAlchemy comparisons.
        if start is not None and start.tzinfo is not None:
            start = start.astimezone(timezone.utc).replace(tzinfo=None)
        if end is not None and end.tzinfo is not None:
            end = end.astimezone(timezone.utc).replace(tzinfo=None)
        if start is not None and end is not None and start > end:
            return None, None, None, (jsonify({"error": "start_must_not_exceed_end"}), 400)
    except (ValueError, OverflowError):
        # Extreme dates with a UTC offset overflow during UTC normalization
        # (e.g. year 1 at +14:00). Treat them as invalid, never as a 500.
        return None, None, None, (jsonify({"error": "invalid_datetime_filter"}), 400)
    return fmt, start, end, None


def _rows_to_csv_response(headers, rows, filename):
    try:
        enforce_export_budget(headers, rows)
    except ExportLimitExceeded:
        return _export_size_error()
    output = io.StringIO()
    writer = SafeCSVWriter(csv.writer(output))
    writer.writerow(headers)
    for row in rows:
        writer.writerow(row)
    output.seek(0)
    payload = output.getvalue().encode("utf-8")
    if len(payload) > MAX_EXPORT_RESPONSE_BYTES:
        return _export_size_error()
    return send_file(
        io.BytesIO(payload),
        mimetype="text/csv",
        as_attachment=True,
        download_name=filename,
    )


def _rows_to_xlsx_response(headers, rows, filename, sheet_title="Export"):
    try:
        enforce_export_budget(headers, rows)
    except ExportLimitExceeded:
        return _export_size_error()
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill, Alignment
    except ImportError:
        return jsonify({"error": "openpyxl not installed"}), 500

    wb = openpyxl.Workbook()
    ws = _SafeWorksheet(wb.active)
    ws.title = sheet_title[:31]  # Excel sheet name limit

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="1a2035")

    ws.append(headers)
    for col_idx in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center")

    for row in rows:
        ws.append(row)

    output = io.BytesIO()
    wb.save(output)
    if output.tell() > MAX_EXPORT_RESPONSE_BYTES:
        return _export_size_error()
    output.seek(0)
    return send_file(
        output,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=filename,
    )


def _rows_to_pdf_response(title, headers, rows, filename):
    try:
        enforce_export_budget(title, headers, rows)
        payload = build_table_pdf(title, headers, rows)
    except ExportLimitExceeded:
        return _export_size_error()
    if len(payload) > MAX_EXPORT_RESPONSE_BYTES:
        return _export_size_error()
    output = io.BytesIO(payload)
    return send_file(
        output,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


def _export_response(fmt, title, headers, rows, dict_rows, base_filename, profile="forensic"):
    """Punto unificado salida export: dirige a formato requerido"""
    ts = int(time.time())
    fmt = (fmt or "json").lower()
    if fmt == "json":
        dict_rows = apply_export_profile(dict_rows, profile)
    else:
        rows = apply_export_row_profile(headers, rows, profile)

    if fmt == "csv":
        return _rows_to_csv_response(headers, rows, f"{base_filename}_{ts}.csv")
    elif fmt == "xlsx":
        return _rows_to_xlsx_response(headers, rows, f"{base_filename}_{ts}.xlsx", sheet_title=base_filename)
    elif fmt == "pdf":
        return _rows_to_pdf_response(title, headers, rows, f"{base_filename}_{ts}.pdf")
    else:  # json (default)
        payload = {
            "title": title,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "count": len(dict_rows),
            "data": dict_rows,
        }
        try:
            rendered = encode_json_with_budget(payload)
        except ExportLimitExceeded:
            return _export_size_error()
        return Response(rendered, mimetype="application/json")


# ============================================================================
# Process History Export
# ============================================================================

@export_bp.route("/processes/all")
def export_all_processes():
    """Export todos los procesos registrados en process_history, con soporte de rango temporal opcional"""
    from app.models import ProcessHistory

    fmt, start, end, error = _validated_export_options({"json", "csv", "xlsx", "pdf"})
    if error:
        return error
    profile, profile_error = _validated_export_profile()
    if profile_error:
        return profile_error

    query = ProcessHistory.query
    if start:
        query = query.filter(ProcessHistory.start_time >= start)
    if end:
        query = query.filter(ProcessHistory.start_time <= end)

    records = query.order_by(ProcessHistory.start_time.desc()).limit(MAX_EXPORT_ROWS).all()

    headers = [
        "PID", "Process Name", "User", "Start Time", "End Time",
        "Duration (s)", "Active", "Bytes Sent", "Bytes Received",
        "Peak CPU %", "Peak RAM %", "Last Seen",
    ]
    rows = [
        [
            r.pid, r.process_name, r.username,
            r.start_time.isoformat() if r.start_time else "",
            r.end_time.isoformat() if r.end_time else "",
            r.duration_seconds, r.is_active,
            r.total_bytes_sent, r.total_bytes_received,
            r.peak_cpu_percent, r.peak_memory_percent,
            r.last_seen.isoformat() if r.last_seen else "",
        ]
        for r in records
    ]
    dict_rows = [r.to_dict() for r in records]

    return _export_response(fmt, "Mini-SIEM - All Processes Export",
                             headers, rows, dict_rows, "all_processes", profile=profile)


@export_bp.route("/processes/<int:process_history_id>")
def export_single_process(process_history_id):
    """Export proceso unico (por process_history.id) con todas sus conexiones"""
    from app.models import ProcessHistory, ProcessConnection

    fmt, error = _validated_export_format({"json", "csv", "xlsx", "pdf"})
    if error:
        return error
    profile, profile_error = _validated_export_profile()
    if profile_error:
        return profile_error
    if process_history_id < 1 or process_history_id > MAX_PID_VALUE:
        return jsonify({"error": "invalid_process_history_id"}), 400
    proc = ProcessHistory.query.get(process_history_id)
    if proc is None:
        return jsonify({"error": f"Process history record {process_history_id} not found"}), 404

    connections = ProcessConnection.query.filter_by(
        process_history_id=process_history_id
    ).order_by(ProcessConnection.last_seen.desc()).limit(MAX_EXPORT_ROWS).all()

    headers = [
        "Remote IP", "Remote Port", "Protocol",
        "First Seen", "Last Seen", "Bytes Sent", "Bytes Received",
    ]
    rows = [
        [
            c.remote_ip, c.remote_port, c.protocol,
            c.first_seen.isoformat() if c.first_seen else "",
            c.last_seen.isoformat() if c.last_seen else "",
            c.bytes_sent, c.bytes_received,
        ]
        for c in connections
    ]
    dict_rows = [c.to_dict() for c in connections]

    if fmt.lower() == "json":
        payload = apply_export_profile({
            "process": proc.to_dict(),
            "connections": dict_rows,
            "connections_count": len(dict_rows),
        }, profile)
        try:
            rendered = encode_json_with_budget(payload)
        except ExportLimitExceeded:
            return _export_size_error()
        return Response(rendered, mimetype="application/json")

    title = f"Mini-SIEM - Process {proc.process_name} (PID {proc.pid}) Connections"
    return _export_response(fmt, title, headers, rows, dict_rows,
                             f"process_{proc.pid}_connections", profile=profile)


@export_bp.route("/connections/by-pid/<int:pid>")
def export_connections_by_pid(pid):
    """Export todas conexiones para PID dado via todos sus registros historicos (puede repetirse proceso con mismo PID)"""
    from app.models import ProcessHistory, ProcessConnection

    fmt, error = _validated_export_format({"json", "csv", "xlsx", "pdf"})
    if error:
        return error
    profile, profile_error = _validated_export_profile()
    if profile_error:
        return profile_error
    if pid < 1 or pid > MAX_PID_VALUE:
        return jsonify({"error": "invalid_pid_filter"}), 400
    history_ids = [
        r.id for r in ProcessHistory.query.filter_by(pid=pid).order_by(ProcessHistory.start_time.desc()).limit(MAX_EXPORT_ROWS).all()
    ]
    if not history_ids:
        return jsonify({"error": f"No process history found for PID {pid}"}), 404

    connections = ProcessConnection.query.filter(
        ProcessConnection.process_history_id.in_(history_ids)
    ).order_by(ProcessConnection.last_seen.desc()).limit(MAX_EXPORT_ROWS).all()

    headers = [
        "Remote IP", "Remote Port", "Protocol",
        "First Seen", "Last Seen", "Bytes Sent", "Bytes Received",
    ]
    rows = [
        [
            c.remote_ip, c.remote_port, c.protocol,
            c.first_seen.isoformat() if c.first_seen else "",
            c.last_seen.isoformat() if c.last_seen else "",
            c.bytes_sent, c.bytes_received,
        ]
        for c in connections
    ]
    dict_rows = [c.to_dict() for c in connections]

    return _export_response(fmt, f"Mini-SIEM - PID {pid} Connections",
                             headers, rows, dict_rows, f"pid_{pid}_connections", profile=profile)


# ============================================================================
# File Activity Export
# ============================================================================

@export_bp.route("/files/events")
def export_file_events():
    """Exportar eventos de archivos, con soporte de filtrado por rango temporal / proceso / ruta"""
    from app.models import FileEvent

    fmt, start, end, error = _validated_export_options({"json", "csv", "xlsx", "pdf"})
    if error:
        return error
    profile, profile_error = _validated_export_profile()
    if profile_error:
        return profile_error
    pid_raw = request.args.get("pid")
    if pid_raw is not None:
        try:
            pid_filter = int(pid_raw)
            if pid_filter < 1 or pid_filter > MAX_PID_VALUE:
                raise ValueError
        except (TypeError, ValueError):
            return jsonify({"error": "invalid_pid_filter"}), 400
    else:
        pid_filter = None

    path_contains = request.args.get("path_contains", "").strip()
    if len(path_contains) > MAX_EXPORT_FILTER_LENGTH:
        return jsonify({"error": "path_filter_too_long"}), 400
    operation = request.args.get("operation", "").strip().lower()
    if operation and operation not in {"read", "write", "create", "delete", "rename"}:
        return jsonify({"error": "invalid_operation_filter"}), 400

    query = FileEvent.query
    if start:
        query = query.filter(FileEvent.timestamp >= start)
    if end:
        query = query.filter(FileEvent.timestamp <= end)
    if pid_filter:
        query = query.filter(FileEvent.pid == pid_filter)
    if path_contains:
        query = query.filter(FileEvent.file_path.contains(path_contains))
    if operation in ("read", "write", "create", "delete", "rename"):
        query = query.filter(FileEvent.operation == operation)

    records = query.order_by(FileEvent.timestamp.desc()).limit(MAX_EXPORT_ROWS).all()

    headers = [
        "PID", "Process Name", "Operation", "File Path", "Timestamp",
        "User", "Size Before", "Size After", "Hash Before", "Hash After",
    ]
    rows = [
        [
            r.pid, r.process_name, r.operation, r.file_path,
            r.timestamp.isoformat() if r.timestamp else "",
            r.user, r.file_size_before, r.file_size_after,
            r.hash_before, r.hash_after,
        ]
        for r in records
    ]
    dict_rows = [r.to_dict() for r in records]

    return _export_response(fmt, "Mini-SIEM - File Activity Export",
                             headers, rows, dict_rows, "file_events", profile=profile)


# ============================================================================
# Time-range full export (Processes + Connections + File Events together)
# ============================================================================

@export_bp.route("/full")
def export_full_range():
    """Exportacion completa con rango temporal: procesos + conexiones + eventos archivos en una sola respuesta.
    Solo soporta JSON y XLSX (multi-tabla); CSV/PDF requieren tabla unica asi que usa
    endpoints especializados arriba para esos formatos."""
    from app.models import ProcessHistory, FileEvent

    fmt, start, end, error = _validated_export_options({"json", "xlsx"})
    if error:
        return error
    profile, profile_error = _validated_export_profile()
    if profile_error:
        return profile_error

    proc_query = ProcessHistory.query
    file_query = FileEvent.query
    if start:
        proc_query = proc_query.filter(ProcessHistory.start_time >= start)
        file_query = file_query.filter(FileEvent.timestamp >= start)
    if end:
        proc_query = proc_query.filter(ProcessHistory.start_time <= end)
        file_query = file_query.filter(FileEvent.timestamp <= end)

    processes = proc_query.order_by(ProcessHistory.start_time.desc()).limit(2000).all()
    file_events = file_query.order_by(FileEvent.timestamp.desc()).limit(2000).all()

    if fmt.lower() == "xlsx":
        process_headers = ["PID", "Name", "User", "Start", "End", "Duration(s)",
                           "Active", "BytesSent", "BytesRecv", "PeakCPU", "PeakRAM"]
        file_headers = ["PID", "Process", "Operation", "Path", "Timestamp",
                        "User", "SizeBefore", "SizeAfter", "HashBefore", "HashAfter"]
        process_rows = [[
            p.pid, p.process_name, p.username,
            p.start_time.isoformat() if p.start_time else "",
            p.end_time.isoformat() if p.end_time else "",
            p.duration_seconds, p.is_active, p.total_bytes_sent,
            p.total_bytes_received, p.peak_cpu_percent, p.peak_memory_percent,
        ] for p in processes]
        file_rows = [[
            f.pid, f.process_name, f.operation, f.file_path,
            f.timestamp.isoformat() if f.timestamp else "",
            f.user, f.file_size_before, f.file_size_after,
            f.hash_before, f.hash_after,
        ] for f in file_events]
        process_rows = apply_export_row_profile(process_headers, process_rows, profile)
        file_rows = apply_export_row_profile(file_headers, file_rows, profile)
        try:
            enforce_export_budget(process_headers, process_rows, file_headers, file_rows)
        except ExportLimitExceeded:
            return _export_size_error()
        try:
            import openpyxl
            from openpyxl.styles import Font, PatternFill, Alignment
        except ImportError:
            return jsonify({"error": "openpyxl not installed"}), 500

        wb = openpyxl.Workbook()
        header_font = Font(bold=True, color="FFFFFF")
        header_fill = PatternFill("solid", fgColor="1a2035")

        def _style_row(ws, row_idx, n_cols):
            for c in range(1, n_cols + 1):
                cell = ws.cell(row=row_idx, column=c)
                cell.font = header_font
                cell.fill = header_fill
                cell.alignment = Alignment(horizontal="center")

        ws1 = _SafeWorksheet(wb.active)
        ws1.title = "Processes"
        ws1.append(process_headers)
        _style_row(ws1, 1, 11)
        for row in process_rows:
            ws1.append(row)

        ws2 = _SafeWorksheet(wb.create_sheet("FileEvents"))
        ws2.append(file_headers)
        _style_row(ws2, 1, 10)
        for row in file_rows:
            ws2.append(row)

        output = io.BytesIO()
        wb.save(output)
        if output.tell() > MAX_EXPORT_RESPONSE_BYTES:
            return _export_size_error()
        output.seek(0)
        return send_file(
            output,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            as_attachment=True,
            download_name=f"full_siem_export_{int(time.time())}.xlsx",
        )

    # Default: JSON
    payload = apply_export_profile({
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "range": {
            "start": start.isoformat() if start else None,
            "end": end.isoformat() if end else None,
        },
        "processes": [p.to_dict() for p in processes],
        "file_events": [f.to_dict() for f in file_events],
        "processes_count": len(processes),
        "file_events_count": len(file_events),
    }, profile)
    try:
        rendered = encode_json_with_budget(payload)
    except ExportLimitExceeded:
        return _export_size_error()
    return Response(rendered, mimetype="application/json")
