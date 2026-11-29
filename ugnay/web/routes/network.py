"""Network discovery, dashboard, and ping routes."""

import re

from ...repositories.auth import AuthError


def _user_activity(activity):
    return {key: value for key, value in activity.items() if key != "actor"}


def get(handler, path):
    if path == "/api/network":
        handler.require("network.view")
        with handler.server.lock:
            current = handler.server.network
            state = {key: current[key] for key in (
                "busy", "operation", "testing_device", "error", "network", "scanned_at", "metrics")}
            state["devices"] = [{key: device[key] for key in (
                "id", "ip_address", "hostname", "status", "ping")} for device in current["devices"]]
        handler.send(200, state)
        return True

    if path == "/api/dashboard":
        handler.require_workspace()
        with handler.server.lock:
            state = handler.server.network.copy()
        state["activities"] = [_user_activity(item) for item in state["activities"]]
        handler.send(200, state)
        return True

    if path == "/api/admin/dashboard":
        user, _, _ = handler.require("dashboard.view")
        if user["role"] != "admin":
            raise AuthError("Administrator access is required for this dashboard.", 403)
        with handler.server.lock:
            state = handler.server.network.copy()
        handler.send(200, state)
        return True
    return False


def post(handler, path, data):
    if path == "/api/network/scan":
        actor, _, _ = handler.require("network.scan", mutation=True)
        handler.server.start_scan(actor["username"])
        handler.send(202, {"ok": True})
        return True

    if re.fullmatch(r"/api/devices/\d+/ping", path):
        actor, _, _ = handler.require("network.test", mutation=True)
        handler.server.start_ping(int(path.split("/")[3]), data.get("count", 4),
                                  actor["username"], data.get("timeout_seconds"))
        handler.send(202, {"ok": True})
        return True
    return False
