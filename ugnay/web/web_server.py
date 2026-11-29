"""Backward-compatible import path for the UGNAY web server.

New code should import :mod:`ugnay.web.server` directly.
"""

from .server import WebServer, main

__all__ = ["WebServer", "main"]


if __name__ == "__main__":
    main()
