"""Static web asset routes with a small explicit allow-list."""

import re

from ...config import STATIC_RESOURCE_DIR
from ...repositories.auth import AuthError


_FILES = {
    "/": ("index.html", "text/html"), "/index.html": ("index.html", "text/html"),
    "/css/styles.css": ("css/styles.css", "text/css"),
    "/css/dashboard.css": ("css/dashboard.css", "text/css"),
    "/js/app.js": ("js/app.js", "text/javascript"),
    "/js/dashboard.js": ("js/dashboard.js", "text/javascript"),
    "/js/reports.js": ("js/reports.js", "text/javascript"),
    "/js/security.js": ("js/security.js", "text/javascript"),
    # Compatibility for bookmarks and unmodified HTML cached by a browser.
    "/styles.css": ("css/styles.css", "text/css"), "/dashboard.css": ("css/dashboard.css", "text/css"),
    "/app.js": ("js/app.js", "text/javascript"), "/dashboard.js": ("js/dashboard.js", "text/javascript"),
    "/reports.js": ("js/reports.js", "text/javascript"), "/security.js": ("js/security.js", "text/javascript"),
}
_MIMES = {".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg",
          ".jpeg": "image/jpeg", ".webp": "image/webp", ".ico": "image/x-icon"}


def get(handler, path):
    if path in _FILES:
        filename, mime = _FILES[path]
        target = STATIC_RESOURCE_DIR.joinpath(*filename.split("/"))
    elif re.fullmatch(r"/assets/[a-zA-Z0-9_.-]+\.(svg|png|jpg|jpeg|webp|ico)", path):
        target = STATIC_RESOURCE_DIR.joinpath(*path.lstrip("/").split("/"))
        mime = _MIMES["." + path.rsplit(".", 1)[1].lower()]
    elif path.startswith("/api/"):
        return False
    else:
        raise AuthError("Page not found.", 404)
    if not target.is_file():
        raise AuthError("Asset not found.", 404)
    handler.send(200, target.read_bytes(), f"{mime}; charset=utf-8")
    return True
