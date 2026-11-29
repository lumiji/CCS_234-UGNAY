"""HTTP host, session enforcement, and network-operation orchestration."""

import argparse
from collections import defaultdict, deque
import getpass
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import logging
from pathlib import Path
import threading
import time
from urllib.parse import urlsplit

from ..domain.models import Device
from ..config import (
    ALLOWED_HOSTS,
    AUTH_THROTTLE_IDENTIFIER_ATTEMPTS,
    AUTH_THROTTLE_IP_ATTEMPTS,
    AUTH_THROTTLE_WINDOW_SECONDS,
    DATABASE_PATH,
    MAX_REQUEST_BODY_BYTES,
    SERVER_HOST,
    SERVER_PORT,
    SERVER_PORT_MAX,
    SERVER_PORT_MIN,
)
from ..repositories.auth import AuthError, AuthStore
from ..repositories.dashboard_store import DashboardStore
from ..services.connectivity import ConnectivityService
from ..services.device_management import DeviceManagementService
from ..services.discovery import DiscoveryService
from ..services.reports import ReportService
from .routes import handle_get, handle_post


LOGGER = logging.getLogger(__name__)


class WebServer(ThreadingHTTPServer):
    """Stateful local server; feature-specific HTTP routes live in ``routes/``."""

    daemon_threads = True

    def __init__(self, address, database, discovery=None, connectivity=None):
        self.auth = AuthStore(database)
        self.discovery = discovery if discovery is not None else DiscoveryService()
        self.connectivity = connectivity if connectivity is not None else ConnectivityService()
        self.dashboard = DashboardStore(self.auth)
        self.devices = DeviceManagementService(self.dashboard)
        self.reports = ReportService(self.dashboard)
        self.lock = threading.Lock()
        self.attempts = defaultdict(deque)
        self.network = self.dashboard.snapshot() | {
            "busy": False, "operation": None, "testing_device": None, "error": None,
        }
        super().__init__(address, RequestHandler)

    def throttle(self, address, identifier):
        now = time.monotonic()
        keys = ((f"ip:{address}", AUTH_THROTTLE_IP_ATTEMPTS),
                (f"name:{identifier.lower()[:254]}", AUTH_THROTTLE_IDENTIFIER_ATTEMPTS))
        with self.lock:
            for key in list(self.attempts):
                while self.attempts[key] and self.attempts[key][0] <= now - AUTH_THROTTLE_WINDOW_SECONDS:
                    self.attempts[key].popleft()
                if not self.attempts[key]:
                    del self.attempts[key]
            if any(len(self.attempts[key]) >= limit for key, limit in keys):
                raise AuthError("Too many attempts. Please try again in 10 minutes.", 429)
            for key, _ in keys:
                self.attempts[key].append(now)

    def reload_dashboard(self):
        """Publish a new snapshot while the caller holds ``lock``."""
        self.network = self.network | self.dashboard.snapshot()

    def operation_failed(self, kind, error, actor, device_id=None):
        with self.lock:
            self.network = self.network | {"busy": False, "operation": None,
                                           "testing_device": None, "error": str(error)}
            try:
                label = "Scan" if kind == "scan_failed" else "Ping test"
                self.dashboard.activity(kind, f"{label} failed: {error}", actor, device_id)
                self.reload_dashboard()
            except Exception:
                LOGGER.exception("Could not persist the failed network operation")

    def start_scan(self, actor="System"):
        with self.lock:
            if self.network["busy"]:
                raise AuthError("A network operation is already running. Please wait.", 409)
            self.network = self.network | {"busy": True, "operation": "scan", "error": None}

        def scan():
            try:
                network = self.discovery.detect_network()
                result = self.discovery.scan_network(network.subnet)
                with self.lock:
                    self.dashboard.save_scan(result, actor)
                    self.reload_dashboard()
                    self.network = self.network | {"busy": False, "operation": None, "error": None}
            except Exception as error:
                LOGGER.exception("Network discovery failed")
                self.operation_failed("scan_failed", error, actor)

        try:
            threading.Thread(target=scan, name="ugnay-web-discovery", daemon=True).start()
        except RuntimeError:
            with self.lock:
                self.network = self.network | {"busy": False, "operation": None,
                                               "error": "Could not start discovery. Please try again."}
            raise AuthError("Could not start discovery. Please try again.", 503) from None

    def start_ping(self, identifier, count, actor, timeout_seconds=None):
        if type(count) is not int or count not in (4, 10, 20):
            raise AuthError("Ping count must be 4, 10, or 20.")
        if timeout_seconds is not None and (type(timeout_seconds) is not int or timeout_seconds not in (1, 2, 5)):
            raise AuthError("Ping timeout must be 1, 2, or 5 seconds.")
        with self.lock:
            if self.network["busy"]:
                raise AuthError("A network operation is already running. Please wait.", 409)
            device = next((item for item in self.network["devices"] if item["id"] == identifier), None)
            if device is None:
                raise AuthError("This device is not in the latest scan. Scan again before testing it.", 409)
            self.network = self.network | {"busy": True, "operation": "ping",
                                           "testing_device": identifier, "error": None}

        def ping():
            try:
                options = {} if timeout_seconds is None else {"timeout_seconds": timeout_seconds}
                result = self.connectivity.test_connection(
                    Device(device["ip_address"], device["hostname"]), count, **options)
                if result.ip_address != device["ip_address"]:
                    raise ValueError("Ping service returned a result for a different device.")
                with self.lock:
                    self.dashboard.save_ping(identifier, result, actor)
                    self.reload_dashboard()
                    self.network = self.network | {"busy": False, "operation": None,
                                                   "testing_device": None, "error": None}
            except Exception as error:
                LOGGER.exception("Ping test failed")
                self.operation_failed("ping_failed", error, actor, identifier)

        try:
            threading.Thread(target=ping, name="ugnay-web-ping", daemon=True).start()
        except RuntimeError:
            with self.lock:
                self.network = self.network | {"busy": False, "operation": None, "testing_device": None}
            raise AuthError("Could not start the ping test. Please try again.", 503) from None


class RequestHandler(BaseHTTPRequestHandler):
    """Transport concerns only; ``routes`` own endpoint behavior."""

    server_version = "UGNAY"

    def log_message(self, format, *args):
        LOGGER.info("%s %s", self.client_address[0], format % args)

    def send(self, status, body, content_type="application/json; charset=utf-8", cookie=None, download_name=None):
        encoded = json.dumps(body).encode() if content_type.startswith("application/json") else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(encoded)

    def check_host(self):
        port = self.server.server_port
        if self.headers.get("Host") not in {f"{host}:{port}" for host in ALLOWED_HOSTS}:
            raise AuthError("This application accepts local requests only.", 403)

    def token(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            return cookie["ugnay_session"].value if "ugnay_session" in cookie else ""
        except CookieError:
            return ""

    def require(self, permission=None, mutation=False):
        user, csrf, expires = self.server.auth.session(self.token())
        if mutation and not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), csrf):
            raise AuthError("Your security token has changed. Refresh the page and try again.", 403)
        if permission and permission not in user["permissions"]:
            raise AuthError("Your account does not have permission for this action.", 403)
        return user, csrf, expires

    def require_workspace(self):
        user, _, _ = self.require("network.view")
        if user["role"] not in ("user", "admin"):
            raise AuthError("An approved user account is required for this workspace.", 403)
        return user

    def body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_REQUEST_BODY_BYTES:
                raise AuthError("Request is too large or empty.", 413)
            raw = self.rfile.read(length)
            if self.headers.get("Origin") != f"http://{self.headers.get('Host')}":
                raise AuthError("Request origin is not allowed.", 403)
            if self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                raise AuthError("Send an application/json request.", 415)
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError
            return value
        except AuthError:
            raise
        except (ValueError, UnicodeError):
            raise AuthError("Invalid JSON request.") from None

    def do_GET(self):
        self.dispatch(False)

    def do_POST(self):
        self.dispatch(True)

    def dispatch(self, mutation):
        try:
            self.check_host()
            path = urlsplit(self.path).path
            handled = handle_post(self, path, self.body()) if mutation else handle_get(self, path)
            if not handled:
                raise AuthError("Endpoint not found.", 404)
        except AuthError as error:
            self.send(error.status, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            LOGGER.exception("Request failed")
            self.send(500, {"error": "The request could not be completed. Please try again."})


def main():
    parser = argparse.ArgumentParser(description="UGNAY local web interface")
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--database", type=Path, default=DATABASE_PATH)
    parser.add_argument("--create-admin", action="store_true", help="Create an administrator interactively")
    parser.add_argument("--reset-password", metavar="USERNAME", help="Reset a local account password interactively")
    args = parser.parse_args()
    if args.create_admin or args.reset_password:
        auth = AuthStore(args.database)
        try:
            username = input("Administrator username: ").strip() if args.create_admin else args.reset_password
            email = input("Administrator email: ").strip() if args.create_admin else None
            password = getpass.getpass("New password (12-128 characters): ")
            if password != getpass.getpass("Confirm password: "):
                raise AuthError("Passwords do not match.")
            if args.create_admin:
                auth.create_user(username, email, password, role="admin")
            else:
                auth.reset_password(username, password)
            print("Administrator created." if args.create_admin else "Password updated; existing sessions revoked.")
        except AuthError as error:
            parser.exit(1, f"{error}\n")
        return
    if not SERVER_PORT_MIN <= args.port <= SERVER_PORT_MAX:
        parser.error(f"Port must be between {SERVER_PORT_MIN} and {SERVER_PORT_MAX}.")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    with WebServer((SERVER_HOST, args.port), args.database) as server:
        print(f"UGNAY is running at http://{SERVER_HOST}:{server.server_port}", flush=True)
        print("Press Ctrl+C to stop. Use --create-admin to create an administrator.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nUGNAY stopped.")
