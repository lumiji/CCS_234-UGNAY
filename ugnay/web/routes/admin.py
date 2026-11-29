"""Administrator-only user and security routes."""

import re


def get(handler, path):
    if path == "/api/admin/security":
        user, _, _ = handler.require("dashboard.view")
        if user["role"] != "admin":
            from ...repositories.auth import AuthError
            raise AuthError("Administrator access is required for security records.", 403)
        handler.send(200, handler.server.dashboard.security_snapshot())
        return True
    if path == "/api/admin/users":
        handler.require("users.manage")
        handler.send(200, {"users": handler.server.auth.list_users()})
        return True
    return False


def post(handler, path, data):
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
