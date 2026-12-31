"""
Reports Blueprint - Reportes PDF / Excel / CSV (Solo Ingles)
"""

import io
import csv
import time
from datetime import datetime, timezone
from flask import Blueprint, send_file, jsonify, request, g
from app.security_exports import SafeCSVWriter, append_safe_xlsx_rows
from app.security_pdf import build_table_pdf
from app.export_profiles import (
    MAX_EXPORT_RESPONSE_BYTES, ExportLimitExceeded,
    apply_export_profile, enforce_export_budget, validate_export_profile,
)

reports_bp = Blueprint("reports", __name__)


@reports_bp.before_request
def _validate_report_profile():
    profile = validate_export_profile(request.args.get("profile"))
    if profile is None:
        return jsonify({
            "error": "invalid_export_profile",
            "allowed": ["forensic", "redacted"],
        }), 400
    g.export_profile = profile


@reports_bp.errorhandler(ExportLimitExceeded)
def _report_export_too_large(_error):
    return jsonify({
        "error": "export_too_large",
        "max_bytes": MAX_EXPORT_RESPONSE_BYTES,
        "hint": "Reduce the report content or use a narrower time range.",
    }), 413


def _send_report_file(file_obj, **kwargs):
    payload = file_obj.getvalue()
    if len(payload) > MAX_EXPORT_RESPONSE_BYTES:
        return _report_export_too_large(ExportLimitExceeded())
    return send_file(io.BytesIO(payload), **kwargs)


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



def _get_snapshot():
    from app.services.shared_state import shared_state
    snapshot = {
        "metrics": shared_state.get_metrics(),
        "alerts": shared_state.get_alerts(100),
        "processes": shared_state.get_processes()[:50],
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }
    snapshot = apply_export_profile(snapshot, getattr(g, "export_profile", "forensic"))
    enforce_export_budget(snapshot)
    return snapshot


# ==================== CSV REPORT ====================

@reports_bp.route("/csv/system")
def csv_system():
    snap = _get_snapshot()
    m = snap["metrics"]
    output = io.StringIO()
    writer = SafeCSVWriter(csv.writer(output))
    writer.writerow(["Report", "Live Server Monitor - System Report"])
    writer.writerow(["Generated At", snap["generated_at"]])
    writer.writerow([])
    writer.writerow(["Metric", "Value", "Unit"])
    writer.writerow(["CPU Usage", m.get("cpu_percent", 0), "%"])
    writer.writerow(["RAM Usage", m.get("ram_percent", 0), "%"])
    writer.writerow(["RAM Used", m.get("ram_used_mb", 0), "MB"])
    writer.writerow(["RAM Total", m.get("ram_total_mb", 0), "MB"])
    writer.writerow(["Disk Usage", m.get("disk_percent", 0), "%"])
    writer.writerow(["Disk Used", m.get("disk_used_gb", 0), "GB"])
    writer.writerow(["Net Sent", m.get("net_sent_mb_s", 0), "MB/s"])
    writer.writerow(["Net Received", m.get("net_recv_mb_s", 0), "MB/s"])
    writer.writerow(["Uptime", m.get("uptime_seconds", 0), "seconds"])
    output.seek(0)
    return _send_report_file(
        io.BytesIO(output.getvalue().encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"system_report_{int(time.time())}.csv"
    )


@reports_bp.route("/csv/processes")
def csv_processes():
    snap = _get_snapshot()
    output = io.StringIO()
    writer = SafeCSVWriter(csv.writer(output))
    writer.writerow(["Live Server Monitor - Process Report"])
    writer.writerow(["Generated At", snap["generated_at"]])
    writer.writerow([])
    writer.writerow(["PID", "Name", "CPU %", "RAM %", "Status", "User", "Runtime", "Threads"])
    for p in snap["processes"]:
        writer.writerow([
            p.get("pid"), p.get("name"), p.get("cpu_percent"),
            p.get("memory_percent"), p.get("status"), p.get("username"),
            p.get("runtime"), p.get("threads"),
        ])
    output.seek(0)
    return _send_report_file(
        io.BytesIO(output.getvalue().encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"process_report_{int(time.time())}.csv"
    )


@reports_bp.route("/csv/security")
def csv_security():
    snap = _get_snapshot()
    output = io.StringIO()
    writer = SafeCSVWriter(csv.writer(output))
    writer.writerow(["Live Server Monitor - Security Report"])
    writer.writerow(["Generated At", snap["generated_at"]])
    writer.writerow([])
    writer.writerow(["ID", "Timestamp", "Type", "Severity", "Source IP", "Description"])
    for a in snap["alerts"]:
        writer.writerow([
            a.get("id"), a.get("timestamp"), a.get("type"),
            a.get("severity"), a.get("source_ip"), a.get("description"),
        ])
    output.seek(0)
    return _send_report_file(
        io.BytesIO(output.getvalue().encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"security_report_{int(time.time())}.csv"
    )


# ==================== EXCEL REPORT ====================

@reports_bp.route("/excel/full")
def excel_full():
    try:
        import openpyxl
        from openpyxl.styles import Font, PatternFill, Alignment
    except ImportError:
        return jsonify({"error": "openpyxl not installed"}), 500

    snap = _get_snapshot()
    wb = openpyxl.Workbook()

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="1a2035")

    def style_header(ws, row, cols):
        for c in range(1, cols + 1):
            cell = ws.cell(row=row, column=c)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center")

    # Sheet 1: System
    ws1 = _SafeWorksheet(wb.active)
    ws1.title = "System Metrics"
    ws1.append(["Live Server Monitor - System Report"])
    ws1.append(["Generated At", snap["generated_at"]])
    ws1.append([])
    ws1.append(["Metric", "Value", "Unit"])
    style_header(ws1, 4, 3)
    m = snap["metrics"]
    rows = [
        ["CPU Usage", m.get("cpu_percent", 0), "%"],
        ["RAM Usage", m.get("ram_percent", 0), "%"],
        ["RAM Used", m.get("ram_used_mb", 0), "MB"],
        ["RAM Total", m.get("ram_total_mb", 0), "MB"],
        ["Disk Usage", m.get("disk_percent", 0), "%"],
        ["Disk Used", m.get("disk_used_gb", 0), "GB"],
        ["Net Sent/s", m.get("net_sent_mb_s", 0), "MB/s"],
        ["Net Recv/s", m.get("net_recv_mb_s", 0), "MB/s"],
        ["Uptime", m.get("uptime_seconds", 0), "seconds"],
    ]
    for r in rows:
        ws1.append(r)

    # Sheet 2: Processes
    ws2 = _SafeWorksheet(wb.create_sheet("Processes"))
    ws2.append(["PID", "Name", "CPU %", "RAM %", "Status", "User", "Runtime", "Threads"])
    style_header(ws2, 1, 8)
    for p in snap["processes"]:
        ws2.append([
            p.get("pid"), p.get("name"), p.get("cpu_percent"),
            p.get("memory_percent"), p.get("status"), p.get("username"),
            p.get("runtime"), p.get("threads"),
        ])

    # Sheet 3: Security
    ws3 = _SafeWorksheet(wb.create_sheet("Security Alerts"))
    ws3.append(["Timestamp", "Type", "Severity", "Source IP", "Description"])
    style_header(ws3, 1, 5)
    for a in snap["alerts"]:
        ws3.append([
            a.get("timestamp"), a.get("type"), a.get("severity"),
            a.get("source_ip"), a.get("description"),
        ])

    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    return _send_report_file(
        output,
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        as_attachment=True,
        download_name=f"full_report_{int(time.time())}.xlsx"
    )


# ==================== PDF REPORT ====================

@reports_bp.route("/pdf/system")
def pdf_system():
    snap = _get_snapshot()
    metrics = snap["metrics"]
    rows = [
        ["CPU Usage", metrics.get("cpu_percent", 0), "%"],
        ["RAM Usage", metrics.get("ram_percent", 0), "%"],
        ["RAM Used", metrics.get("ram_used_mb", 0), "MB"],
        ["RAM Total", metrics.get("ram_total_mb", 0), "MB"],
        ["Disk Usage", metrics.get("disk_percent", 0), "%"],
        ["Net Sent/s", metrics.get("net_sent_mb_s", 0), "MB/s"],
        ["Net Recv/s", metrics.get("net_recv_mb_s", 0), "MB/s"],
        ["Uptime", metrics.get("uptime_seconds", 0), "seconds"],
        ["Hostname", metrics.get("hostname", "N/A"), ""],
        ["Platform", metrics.get("platform", "N/A"), ""],
    ]
    output = io.BytesIO(build_table_pdf(
        "Live Server Monitor - System Report",
        ["Metric", "Value", "Unit"],
        rows,
    ))
    return _send_report_file(
        output,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"system_report_{int(time.time())}.pdf",
    )
