"""Saved report retrieval and PDF export routes."""

import re
from importlib.resources import as_file
from urllib.parse import parse_qs, urlsplit

from ...config import PDF_LOGO_RESOURCE
from ...repositories.auth import AuthError
from ...services.pdf_export import generate_pdf


def _snapshot(scan_report, selected_device_id=None):
    network = scan_report.get("network") or {}
    if selected_device_id is not None and not any(device["id"] == selected_device_id
                                                   for device in scan_report["devices"]):
        raise AuthError("Selected device is not part of this scan.", 404)
    devices, selected_ip = [], None
    for device in scan_report["devices"]:
        history = device.get("ping_history") or []
        if device["id"] == selected_device_id:
            selected_ip = device["ip_address"]
        devices.append({"name": device.get("name") or device.get("hostname") or "Unnamed device",
                        "hostname": device.get("hostname"), "ip_address": device["ip_address"],
                        "mac_address": device.get("mac_address"),
                        "trust": (device.get("trust") or "review").capitalize(),
                        "first_discovered": device.get("first_seen"),
                        "last_scan_response": device.get("last_seen"),
                        "ping_tests_conducted": len(history), "ping_history": history,
                        "ping": history[0] if history else None})
    return {"scan": {"local_ip": network.get("local_ip"), "subnet": network.get("subnet"),
                     "scanned_at": scan_report.get("scanned_at")},
            "selected_device_ip": selected_ip, "devices": devices}


def _require_admin(handler):
    user, _, _ = handler.require("dashboard.view")
    if user["role"] != "admin":
        raise AuthError("Administrator access is required for reports.", 403)


def get(handler, path):
    if re.fullmatch(r"/api/reports/\d+", path):
        handler.require_workspace()
        handler.send(200, {"report": handler.server.reports.report(
            int(path.rsplit("/", 1)[1]))})
        return True

    if re.fullmatch(r"/api/admin/reports/\d+/pdf", path):
        _require_admin(handler)
        scan_id = int(path.split("/")[4])
        query = parse_qs(urlsplit(handler.path).query, keep_blank_values=True)
        if set(query) - {"device_id"} or len(query.get("device_id", [])) > 1:
            raise AuthError("Invalid report selection.", 400)
        selected = query.get("device_id", [None])[0]
        if selected is not None and (not selected.isascii() or not selected.isdecimal()):
            raise AuthError("Invalid selected device.", 400)
        report = handler.server.reports.report(scan_id)
        with as_file(PDF_LOGO_RESOURCE) as logo_path:
            pdf_bytes = generate_pdf(
                _snapshot(report, int(selected) if selected is not None else None),
                logo_path=logo_path if logo_path.is_file() else None,
            )
        handler.send(200, pdf_bytes, "application/pdf",
                     download_name=f"UGNAY_Network_Health_Report_Scan{scan_id}.pdf")
        return True

    if re.fullmatch(r"/api/admin/reports/\d+", path):
        _require_admin(handler)
        handler.send(200, {"report": handler.server.reports.report(
            int(path.rsplit("/", 1)[1]))})
        return True
    return False
