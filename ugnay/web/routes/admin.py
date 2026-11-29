"""Administrator-only user and security routes."""

import re

from ...repositories.auth import AuthError
from ...services.device_identity import normalize_mac


def get(handler, path):
    if path == "/api/admin/security":
        user, _, _ = handler.require("dashboard.view")
        if user["role"] != "admin":
            raise AuthError("Administrator access is required for security records.", 403)
        handler.send(200, handler.server.dashboard.security_snapshot())
        return True
    if path == "/api/admin/users":
        handler.require("users.manage")
        handler.send(200, {"users": handler.server.auth.list_users()})
        return True
    return False


def post(handler, path, data):
    if path == "/api/admin/security/whitelist":
        actor, _, _ = handler.require("devices.manage", mutation=True)
        if actor["role"] != "admin":
            raise AuthError("Administrator access is required to manage the whitelist.", 403)
        if not isinstance(data, dict) or set(data) != {"action", "mac_address"}:
            raise AuthError("Provide a whitelist action and MAC address.")
        action = data.get("action")
        mac_address = normalize_mac(data.get("mac_address"))
        if action not in {"add", "remove"}:
            raise AuthError("Whitelist action must be add or remove.")
        if not mac_address:
            raise AuthError("Select a device with a valid detected MAC address.")
        with handler.server.lock:
            if handler.server.network["busy"]:
                raise AuthError("Wait for the current scan or ping test to finish.", 409)
            if action == "add":
                handler.server.dashboard.add_to_whitelist(mac_address, actor["username"])
            else:
                handler.server.dashboard.remove_from_whitelist(mac_address, actor["username"])
            handler.server.reload_dashboard()
        handler.send(200, {"ok": True})
        return True

    if re.fullmatch(r"/api/admin/users/\d+/delete", path):
        actor, _, _ = handler.require("users.manage", mutation=True)
        if data:
            from ...repositories.auth import AuthError
            raise AuthError("Deleting an account does not accept additional fields.")
        handler.server.auth.delete_user(actor["id"], int(path.split("/")[4]))
        handler.send(200, {"ok": True})
        return True
    if re.fullmatch(r"/api/admin/users/\d+", path):
        actor, _, _ = handler.require("users.manage", mutation=True)
        user = handler.server.auth.update_user(actor["id"], int(path.rsplit("/", 1)[1]), data)
        handler.send(200, {"user": user})
        return True
    return False
