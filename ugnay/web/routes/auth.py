"""Session and account routes."""

import time

from ...repositories.auth import AuthError


def get(handler, path):
    if path != "/api/session":
        return False
    user, csrf, expires = handler.require()
    handler.send(200, {"user": user, "csrf_token": csrf, "expires_at": expires})
    return True


def post(handler, path, data):
    if path in ("/api/login", "/api/signup", "/api/guest"):
        identifier = data.get("identifier", data.get("username", ""))
        handler.server.throttle(handler.client_address[0], str(identifier))
        if path == "/api/signup":
            if data.get("password") != data.get("confirm_password"):
                raise AuthError("Your passwords do not match.")
            user = handler.server.auth.create_user(
                data.get("username"), data.get("email"), data.get("password")
            )
        elif path == "/api/login":
            user = handler.server.auth.authenticate(data.get("identifier"), data.get("password"))
        else:
            user = handler.server.auth.create_guest(data.get("username", ""))
        if handler.token():
            handler.server.auth.logout(handler.token())
        remember = data.get("remember") is True and user["role"] != "guest"
        token, csrf, lifetime = handler.server.auth.new_session(user, remember)
        cookie = f"ugnay_session={token}; Path=/; HttpOnly; SameSite=Strict"
        if remember:
            cookie += f"; Max-Age={lifetime}"
        handler.send(200, {"user": user, "csrf_token": csrf,
                           "expires_at": int(time.time()) + lifetime}, cookie=cookie)
        return True

    if path == "/api/logout":
        handler.require(mutation=True)
        handler.server.auth.logout(handler.token())
        handler.send(200, {"ok": True},
                     cookie="ugnay_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")
        return True
    return False
