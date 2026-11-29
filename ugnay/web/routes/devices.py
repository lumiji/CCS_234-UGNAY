"""Device detail and administrator device-management routes."""

import re

from ...repositories.auth import AuthError


def _is_admin(handler, message):
    user, _, _ = handler.require("dashboard.view")
    if user["role"] != "admin":
        raise AuthError(message, 403)
    return user


def get(handler, path):
    if re.fullmatch(r"/api/devices/\d+", path):
        handler.require_workspace()
        detail = handler.server.dashboard.device_detail(int(path.rsplit("/", 1)[1]))
        detail["activities"] = [{key: value for key, value in item.items() if key != "actor"}
                                for item in detail["activities"]]
        handler.send(200, {"device": detail})
        return True

    if re.fullmatch(r"/api/admin/devices/\d+", path):
        _is_admin(handler, "Administrator access is required for device details.")
        handler.send(200, {"device": handler.server.dashboard.device_detail(
            int(path.rsplit("/", 1)[1]))})
        return True
    return False


def post(handler, path, data):
    if re.fullmatch(r"/api/devices/\d+", path):
        actor, _, _ = handler.require("devices.manage", mutation=True)
        if actor["role"] != "admin":
            raise AuthError("Administrator access is required to edit device recognition.", 403)
        with handler.server.lock:
            device = handler.server.dashboard.update_device(
                int(path.rsplit("/", 1)[1]), data, actor["username"])
            handler.server.reload_dashboard()
        handler.send(200, {"device": device})
        return True

    if re.fullmatch(r"/api/admin/devices/\d+/forget", path):
        actor, _, _ = handler.require("devices.manage", mutation=True)
        if actor["role"] != "admin":
            raise AuthError("Administrator access is required to forget devices.", 403)
        if data:
            raise AuthError("Forgetting a device does not accept additional fields.")
        with handler.server.lock:
            if handler.server.network["busy"]:
                raise AuthError("Wait for the current scan or ping test to finish before forgetting a device.", 409)
            handler.server.dashboard.forget_device(int(path.split("/")[4]), actor["username"])
            handler.server.reload_dashboard()
        handler.send(200, {"ok": True})
        return True
    return False
