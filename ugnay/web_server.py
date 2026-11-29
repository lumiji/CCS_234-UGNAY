"""Loopback-only HTTP host for UGNAY's HTML/CSS/JavaScript interface.

Uses only Python's standard library. This is a local application server,
not an internet deployment server.

Every privileged API action checks stored permissions.
"""

import argparse
from collections import defaultdict, deque
import getpass
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import logging
from pathlib import Path
import re
import threading
import time
from urllib.parse import urlsplit, parse_qs

from .auth import AuthError, AuthStore
from .discovery import DiscoveryService
from .connectivity import ConnectivityService
from .dashboard_store import DashboardStore
from .models import Device


ROOT = Path(__file__).resolve().parent.parent

LOGGER = logging.getLogger(__name__)


# ==================================================
# ADMINISTRATOR-ONLY IDENTIFICATION METADATA
# ==================================================

PRIVATE_IDENTITY_FIELDS = frozenset({
    "mac_address",
    "vendor",
    "kind",
    "device_type",
    "is_local_device",
    "is_gateway",
    "is_locally_administered",
    "identification_source",
    "interface_index",
    "interface_alias",
    "gateway_addresses",
})


def public_network(network):
    """Return basic network information without
    administrator-only adapter metadata.
    """

    if network is None:
        return None

    return {
        "local_ip": network.get("local_ip"),
        "subnet": network.get("subnet"),
    }


def public_identity_data(value):
    """Remove enhanced identification fields from
    non-administrator responses, including nested data.
    """

    if isinstance(value, dict):

        filtered = {
            key: public_identity_data(item)
            for key, item in value.items()
            if key not in PRIVATE_IDENTITY_FIELDS
        }

        # Avoid exposing vendor-derived device names
        # or MAC address suffixes to ordinary users.

        if "ip_address" in value and "name" in value:

            filtered["name"] = (
                value.get("label")
                or value.get("hostname")
                or "Unknown device"
            )

        return filtered

    if isinstance(value, (list, tuple)):

        return [
            public_identity_data(item)
            for item in value
        ]

    return value


# ==================================================
# PDF REPORT SNAPSHOT
# ==================================================

def pdf_snapshot(
    scan_report,
    selected_device_id=None,
):

    network = scan_report.get("network") or {}

    if selected_device_id is not None and not any(
        device["id"] == selected_device_id
        for device in scan_report["devices"]
    ):

        raise AuthError(
            "Selected device is not part of this scan.",
            404,
        )

    devices = []

    selected_ip = None

    for device in scan_report["devices"]:

        history = device.get("ping_history") or []

        if device["id"] == selected_device_id:

            selected_ip = device["ip_address"]

        devices.append({

            "name": (
                device.get("name")
                or device.get("hostname")
                or "Unknown device"
            ),

            "hostname": device.get("hostname"),

            "ip_address": device["ip_address"],

            "trust": (
                device.get("trust") or "review"
            ).capitalize(),

            "first_discovered": device.get("first_seen"),

            "last_scan_response": device.get("last_seen"),

            "ping_tests_conducted": len(history),

            "ping_history": history,

            "ping": history[0] if history else None,

        })

    return {

        "scan": {

            "local_ip": network.get("local_ip"),

            "subnet": network.get("subnet"),

            "scanned_at": scan_report.get("scanned_at"),

        },

        "selected_device_ip": selected_ip,

        "devices": devices,

    }


def report_logo_path():

    icons = ROOT / "icons"

    if not icons.is_dir():

        return None

    matches = sorted(
        icons.rglob("ugnay_logo_darkblue.png")
    )

    return matches[0] if matches else None


# ==================================================
# WEB SERVER
# ==================================================

class WebServer(ThreadingHTTPServer):

    daemon_threads = True

    def __init__(
        self,
        address,
        database,
        discovery=None,
        connectivity=None,
    ):

        self.auth = AuthStore(database)

        self.discovery = (
            discovery
            if discovery is not None
            else DiscoveryService()
        )

        self.connectivity = (
            connectivity
            if connectivity is not None
            else ConnectivityService()
        )

        self.dashboard = DashboardStore(self.auth)

        self.lock = threading.Lock()

        self.attempts = defaultdict(deque)

        self.network = self.dashboard.snapshot() | {

            "busy": False,

            "operation": None,

            "testing_device": None,

            "error": None,

        }

        super().__init__(
            address,
            Handler,
        )

    # ==================================================
    # LOGIN AND SESSION THROTTLING
    # ==================================================

    def throttle(
        self,
        address,
        identifier,
    ):

        now = time.monotonic()

        keys = (
            (f"ip:{address}", 30),
            (f"name:{identifier.lower()[:254]}", 10),
        )

        with self.lock:

            for key in list(self.attempts):

                while (
                    self.attempts[key]
                    and self.attempts[key][0] <= now - 600
                ):

                    self.attempts[key].popleft()

                if not self.attempts[key]:

                    del self.attempts[key]

            if any(
                len(self.attempts[key]) >= limit
                for key, limit in keys
            ):

                raise AuthError(
                    "Too many attempts. "
                    "Please try again in 10 minutes.",
                    429,
                )

            for key, _ in keys:

                self.attempts[key].append(now)

    # ==================================================
    # DASHBOARD STATE
    # ==================================================

    def reload_dashboard(self):

        """Caller holds self.lock so publication
        and metadata changes stay ordered.
        """

        self.network = (
            self.network
            | self.dashboard.snapshot()
        )

    # ==================================================
    # OPERATION FAILURE HANDLING
    # ==================================================

    def operation_failed(
        self,
        kind,
        error,
        actor,
        device_id=None,
    ):

        with self.lock:

            # Always restore controls, even if the
            # database caused the operation failure.

            self.network = self.network | {

                "busy": False,

                "operation": None,

                "testing_device": None,

                "error": str(error),

            }

            try:

                operation = (
                    "Scan"
                    if kind == "scan_failed"
                    else "Ping test"
                )

                self.dashboard.activity(
                    kind,
                    f"{operation} failed: {error}",
                    actor,
                    device_id,
                )

                self.reload_dashboard()

            except Exception:

                LOGGER.exception(
                    "Could not persist the failed "
                    "network operation"
                )

    # ==================================================
    # NETWORK DISCOVERY
    # ==================================================

    def start_scan(
        self,
        actor="System",
    ):

        with self.lock:

            if self.network["busy"]:

                raise AuthError(
                    "A network operation is already "
                    "running. Please wait.",
                    409,
                )

            self.network = self.network | {

                "busy": True,

                "operation": "scan",

                "error": None,

            }

        def scan():

            try:

                # Detect the currently connected adapter.

                network = self.discovery.detect_network()

                # Discover responding devices and retrieve
                # available device identification metadata.

                result = self.discovery.scan_network(
                    network.subnet
                )

                with self.lock:

                    # Store the enhanced discovery results.

                    self.dashboard.save_scan(
                        result,
                        actor,
                    )

                    self.reload_dashboard()

                    self.network = self.network | {

                        "busy": False,

                        "operation": None,

                        "error": None,

                    }

            except Exception as error:

                LOGGER.exception(
                    "Network discovery failed"
                )

                self.operation_failed(
                    "scan_failed",
                    error,
                    actor,
                )

        try:

            threading.Thread(

                target=scan,

                name="ugnay-web-discovery",

                daemon=True,

            ).start()

        except RuntimeError:

            with self.lock:

                self.network = self.network | {

                    "busy": False,

                    "operation": None,

                    "error": (
                        "Could not start discovery. "
                        "Please try again."
                    ),

                }

            raise AuthError(
                "Could not start discovery. "
                "Please try again.",
                503,
            ) from None

    # ==================================================
    # CONNECTIVITY AND PING TESTING
    # ==================================================

    def start_ping(
        self,
        identifier,
        count,
        actor,
        timeout_seconds=None,
    ):

        if (
            type(count) is not int
            or count not in (4, 10, 20)
        ):

            raise AuthError(
                "Ping count must be 4, 10, or 20."
            )

        if timeout_seconds is not None and (

            type(timeout_seconds) is not int

            or timeout_seconds not in (1, 2, 5)

        ):

            raise AuthError(
                "Ping timeout must be 1, 2, or 5 seconds."
            )

        with self.lock:

            if self.network["busy"]:

                raise AuthError(
                    "A network operation is already "
                    "running. Please wait.",
                    409,
                )

            device = next(

                (
                    device
                    for device in self.network["devices"]
                    if device["id"] == identifier
                ),

                None,

            )

            if device is None:

                raise AuthError(
                    "This device is not in the latest scan. "
                    "Scan again before testing it.",
                    409,
                )

            self.network = self.network | {

                "busy": True,

                "operation": "ping",

                "testing_device": identifier,

                "error": None,

            }

        def ping():

            try:

                options = (

                    {}

                    if timeout_seconds is None

                    else {
                        "timeout_seconds": timeout_seconds
                    }

                )

                # Connectivity testing only requires
                # the IP address and hostname.

                target = Device(

                    ip_address=device["ip_address"],

                    hostname=device.get("hostname"),

                )

                result = self.connectivity.test_connection(

                    target,

                    count,

                    **options,

                )

                if result.ip_address != device["ip_address"]:

                    raise ValueError(
                        "Ping service returned a result "
                        "for a different device."
                    )

                with self.lock:

                    self.dashboard.save_ping(

                        identifier,

                        result,

                        actor,

                    )

                    self.reload_dashboard()

                    self.network = self.network | {

                        "busy": False,

                        "operation": None,

                        "testing_device": None,

                        "error": None,

                    }

            except Exception as error:

                LOGGER.exception(
                    "Ping test failed"
                )

                self.operation_failed(

                    "ping_failed",

                    error,

                    actor,

                    identifier,

                )

        try:

            threading.Thread(

                target=ping,

                name="ugnay-web-ping",

                daemon=True,

            ).start()

        except RuntimeError:

            with self.lock:

                self.network = self.network | {

                    "busy": False,

                    "operation": None,

                    "testing_device": None,

                }

            raise AuthError(
                "Could not start the ping test. "
                "Please try again.",
                503,
            ) from None


# ==================================================
# HTTP REQUEST HANDLER
# ==================================================

class Handler(BaseHTTPRequestHandler):

    server_version = "UGNAY"

    # ==================================================
    # REQUEST LOGGING
    # ==================================================

    def log_message(
        self,
        format,
        *args,
    ):

        # Do not log request bodies, credentials,
        # or session cookies.

        LOGGER.info(

            "%s %s",

            self.client_address[0],

            format % args,

        )

    # ==================================================
    # HTTP RESPONSE
    # ==================================================

    def send(
        self,
        status,
        body,
        content_type="application/json; charset=utf-8",
        cookie=None,
        download_name=None,
    ):

        encoded = (

            json.dumps(body).encode()

            if content_type.startswith("application/json")

            else body

        )

        self.send_response(status)

        self.send_header(
            "Content-Type",
            content_type,
        )

        if download_name:

            self.send_header(

                "Content-Disposition",

                f'attachment; filename="{download_name}"',

            )

        self.send_header(
            "Content-Length",
            str(len(encoded)),
        )

        self.send_header(
            "Cache-Control",
            "no-store",
        )

        self.send_header(
            "X-Content-Type-Options",
            "nosniff",
        )

        self.send_header(
            "X-Frame-Options",
            "DENY",
        )

        self.send_header(
            "Referrer-Policy",
            "same-origin",
        )

        self.send_header(

            "Content-Security-Policy",

            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self'",

        )

        if cookie:

            self.send_header(
                "Set-Cookie",
                cookie,
            )

        self.end_headers()

        self.wfile.write(encoded)

    # ==================================================
    # LOCALHOST SECURITY
    # ==================================================

    def check_host(self):

        port = self.server.server_port

        if self.headers.get("Host") not in (

            f"127.0.0.1:{port}",

            f"localhost:{port}",

        ):

            raise AuthError(
                "This application accepts local requests only.",
                403,
            )

    # ==================================================
    # SESSION COOKIE
    # ==================================================

    def token(self):

        cookie = SimpleCookie()

        try:

            cookie.load(
                self.headers.get("Cookie", "")
            )

            return (

                cookie["ugnay_session"].value

                if "ugnay_session" in cookie

                else ""

            )

        except CookieError:

            return ""

    # ==================================================
    # PERMISSION AND CSRF VALIDATION
    # ==================================================

    def require(
        self,
        permission=None,
        mutation=False,
    ):

        user, csrf, expires = (
            self.server.auth.session(
                self.token()
            )
        )

        if mutation and not hmac.compare_digest(

            self.headers.get("X-CSRF-Token", ""),

            csrf,

        ):

            raise AuthError(

                "Your security token has changed. "
                "Refresh the page and try again.",

                403,

            )

        if (
            permission
            and permission not in user["permissions"]
        ):

            raise AuthError(

                "Your account does not have "
                "permission for this action.",

                403,

            )

        return user, csrf, expires

    # ==================================================
    # APPROVED WORKSPACE ACCESS
    # ==================================================

    def require_workspace(self):

        """Guests remain in the basic network view."""

        user, _, _ = self.require(
            "network.view"
        )

        if user["role"] not in (
            "user",
            "admin",
        ):

            raise AuthError(

                "An approved user account is "
                "required for this workspace.",

                403,

            )

        return user

    # ==================================================
    # ADMINISTRATOR ACCESS
    # ==================================================

    def require_admin(
        self,
        permission="dashboard.view",
        mutation=False,
    ):

        user, csrf, expires = self.require(

            permission,

            mutation=mutation,

        )

        if user["role"] != "admin":

            raise AuthError(

                "Administrator access is required "
                "for this action.",

                403,

            )

        return user, csrf, expires

    # ==================================================
    # NON-ADMINISTRATOR ACTIVITY FILTER
    # ==================================================

    @staticmethod
    def user_activity(activity):

        result = {

            key: value

            for key, value in activity.items()

            if key != "actor"

        }

        return public_identity_data(result)

    @classmethod
    def user_activities(cls, items):

        return [

            cls.user_activity(activity)

            for activity in items

            if activity.get("kind") != "device_identity_changed"

        ]

    # ==================================================
    # NON-ADMINISTRATOR DEVICE RESPONSE
    # ==================================================

    @classmethod
    def user_device(cls, device):

        filtered = public_identity_data(device)

        if "activities" in filtered:

            filtered["activities"] = cls.user_activities(

                device.get("activities") or []

            )

        return filtered

    # ==================================================
    # NON-ADMINISTRATOR REPORT RESPONSE
    # ==================================================

    @classmethod
    def user_report(cls, report):

        filtered = public_identity_data(report)

        if "network" in filtered:

            filtered["network"] = public_network(

                report.get("network")

            )

        if "devices" in filtered:

            filtered["devices"] = [

                cls.user_device(device)

                for device in report.get("devices", [])

            ]

        if "activities" in filtered:

            filtered["activities"] = cls.user_activities(

                report.get("activities") or []

            )

        return filtered

    # ==================================================
    # REQUEST BODY VALIDATION
    # ==================================================

    def body(self):

        try:

            length = int(

                self.headers.get(
                    "Content-Length",
                    "0",
                )

            )

            if not 0 < length <= 16384:

                raise AuthError(

                    "Request is too large or empty.",

                    413,

                )

            # Read the bounded request body before
            # rejecting request headers.

            raw = self.rfile.read(length)

            host = self.headers.get("Host")

            if self.headers.get("Origin") != f"http://{host}":

                raise AuthError(

                    "Request origin is not allowed.",

                    403,

                )

            if (

                self.headers.get("Content-Type", "")
                .split(";")[0]
                .strip()

                != "application/json"

            ):

                raise AuthError(

                    "Send an application/json request.",

                    415,

                )

            value = json.loads(raw)

            if not isinstance(value, dict):

                raise ValueError

            return value

        except AuthError:

            raise

        except (
            ValueError,
            UnicodeError,
        ):

            raise AuthError(

                "Invalid JSON request."

            ) from None

    # ==================================================
    # HTTP METHODS
    # ==================================================

    def do_GET(self):

        self.dispatch(False)

    def do_POST(self):

        self.dispatch(True)

    # ==================================================
    # API ROUTING
    # ==================================================

    def dispatch(
        self,
        mutation,
    ):

        try:

            self.check_host()

            path = urlsplit(self.path).path

            if mutation:

                self.mutate(
                    path,
                    self.body(),
                )

            # ==========================================
            # SESSION INFORMATION
            # ==========================================

            elif path == "/api/session":

                user, csrf, expires = self.require()

                self.send(

                    200,

                    {

                        "user": user,

                        "csrf_token": csrf,

                        "expires_at": expires,

                    },

                )

            # ==========================================
            # BASIC NETWORK ACCESS
            # ==========================================

            elif path == "/api/network":

                self.require("network.view")

                with self.server.lock:

                    current = self.server.network

                    # Basic access excludes administrator
                    # metadata, trust and activity records.

                    state = {

                        key: current[key]

                        for key in (

                            "busy",

                            "operation",

                            "testing_device",

                            "error",

                            "scanned_at",

                            "metrics",

                        )

                    }

                    state["network"] = public_network(

                        current.get("network")

                    )

                    state["devices"] = [

                        {

                            key: device.get(key)

                            for key in (

                                "id",

                                "ip_address",

                                "hostname",

                                "status",

                                "ping",

                            )

                        }

                        for device in current["devices"]

                    ]

                    self.send(
                        200,
                        state,
                    )

            # ==========================================
            # APPROVED USER DASHBOARD
            # ==========================================

            elif path == "/api/dashboard":

                self.require_workspace()

                with self.server.lock:

                    current = self.server.network

                    state = {

                        key: public_identity_data(
                            current[key]
                        )

                        for key in (

                            "busy",

                            "operation",

                            "testing_device",

                            "error",

                            "scanned_at",

                            "metrics",

                            "topology",

                            "scan_history",

                            "test_history",

                        )

                    }

                    state["network"] = public_network(

                        current.get("network")

                    )

                    state["devices"] = [

                        self.user_device(device)

                        for device in current["devices"]

                    ]

                    state["activities"] = self.user_activities(

                        current["activities"]

                    )

                    self.send(
                        200,
                        state,
                    )

            # ==========================================
            # APPROVED USER DEVICE DETAILS
            # ==========================================

            elif re.fullmatch(
                r"/api/devices/\d+",
                path,
            ):

                self.require_workspace()

                identifier = int(

                    path.rsplit("/", 1)[1]

                )

                with self.server.lock:

                    if not any(

                        device["id"] == identifier

                        for device in
                        self.server.network["devices"]

                    ):

                        raise AuthError(

                            "This device is not in "
                            "the latest scan.",

                            404,

                        )

                    device = self.server.dashboard.device_detail(

                        identifier

                    )

                self.send(

                    200,

                    {

                        "device": self.user_device(device),

                    },

                )

            # ==========================================
            # APPROVED USER REPORTS
            # ==========================================

            elif re.fullmatch(
                r"/api/reports/\d+",
                path,
            ):

                self.require_workspace()

                identifier = int(

                    path.rsplit("/", 1)[1]

                )

                report = self.server.dashboard.scan_report(

                    identifier

                )

                self.send(

                    200,

                    {

                        "report": self.user_report(report),

                    },

                )

            # ==========================================
            # ADMINISTRATOR DASHBOARD
            # ==========================================

            elif path == "/api/admin/dashboard":

                self.require_admin(
                    "dashboard.view"
                )

                with self.server.lock:

                    # Administrator receives the complete
                    # dashboard state, including enhanced
                    # device identification metadata.

                    state = self.server.network.copy()

                    self.send(
                        200,
                        state,
                    )

            # ==========================================
            # ADMINISTRATOR DEVICE DETAILS
            # ==========================================

            elif re.fullmatch(

                r"/api/admin/devices/\d+",

                path,

            ):

                self.require_admin(
                    "dashboard.view"
                )

                identifier = int(

                    path.rsplit("/", 1)[1]

                )

                device = self.server.dashboard.device_detail(

                    identifier

                )

                # Full device identification is available
                # to administrators.

                self.send(

                    200,

                    {

                        "device": device,

                    },

                )

            # ==========================================
            # ADMINISTRATOR PDF EXPORT
            # ==========================================

            elif re.fullmatch(

                r"/api/admin/reports/\d+/pdf",

                path,

            ):

                self.require_admin(
                    "dashboard.view"
                )

                scan_id = int(

                    path.split("/")[4]

                )

                query = parse_qs(

                    urlsplit(self.path).query,

                    keep_blank_values=True,

                )

                if (

                    set(query) - {"device_id"}

                    or len(query.get("device_id", [])) > 1

                ):

                    raise AuthError(

                        "Invalid report selection.",

                        400,

                    )

                selected = query.get(

                    "device_id",

                    [None],

                )[0]

                if selected is not None and (

                    not selected.isascii()

                    or not selected.isdecimal()

                ):

                    raise AuthError(

                        "Invalid selected device.",

                        400,

                    )

                # Retrieve saved historical scan data.

                report = self.server.dashboard.scan_report(

                    scan_id

                )

                # Prepare the data for PDF generation.

                snapshot = pdf_snapshot(

                    report,

                    int(selected)

                    if selected is not None

                    else None,

                )

                from .pdf_export import generate_pdf

                pdf_bytes = generate_pdf(

                    snapshot,

                    logo_path=report_logo_path(),

                )

                self.send(

                    200,

                    pdf_bytes,

                    "application/pdf",

                    download_name=(

                        f"UGNAY_Network_Health_Report_"
                        f"Scan{scan_id}.pdf"

                    ),

                )

            # ==========================================
            # ADMINISTRATOR REPORTS
            # ==========================================

            elif re.fullmatch(

                r"/api/admin/reports/\d+",

                path,

            ):

                self.require_admin(
                    "dashboard.view"
                )

                identifier = int(

                    path.rsplit("/", 1)[1]

                )

                report = self.server.dashboard.scan_report(

                    identifier

                )

                self.send(

                    200,

                    {

                        "report": report,

                    },

                )

            # ==========================================
            # ADMINISTRATOR SECURITY RECORDS
            # ==========================================

            elif path == "/api/admin/security":

                self.require_admin(
                    "dashboard.view"
                )

                self.send(

                    200,

                    self.server.dashboard.security_snapshot(),

                )

            # ==========================================
            # ADMINISTRATOR USER MANAGEMENT
            # ==========================================

            elif path == "/api/admin/users":

                self.require_admin(
                    "users.manage"
                )

                self.send(

                    200,

                    {

                        "users": self.server.auth.list_users(),

                    },

                )

            # ==========================================
            # UNKNOWN API ENDPOINT
            # ==========================================

            elif path.startswith("/api/"):

                raise AuthError(

                    "Endpoint not found.",

                    404,

                )

            else:

                self.static(path)

        except AuthError as error:

            self.send(

                error.status,

                {

                    "error": str(error),

                },

            )

        except (
            BrokenPipeError,
            ConnectionResetError,
        ):

            pass

        except Exception:

            LOGGER.exception(
                "Request failed"
            )

            self.send(

                500,

                {

                    "error": (

                        "The request could not be completed. "
                        "Please try again."

                    ),

                },

            )

    # ==================================================
    # STATIC WEB FILES
    # ==================================================

    def static(
        self,
        path,
    ):

        files = {

            "/": (
                "index.html",
                "text/html",
            ),

            "/index.html": (
                "index.html",
                "text/html",
            ),

            "/styles.css": (
                "styles.css",
                "text/css",
            ),

            "/app.js": (
                "app.js",
                "text/javascript",
            ),

            "/dashboard.css": (
                "dashboard.css",
                "text/css",
            ),

            "/dashboard.js": (
                "dashboard.js",
                "text/javascript",
            ),

            "/reports.js": (
                "reports.js",
                "text/javascript",
            ),

            "/security.js": (
                "security.js",
                "text/javascript",
            ),

        }

        if path in files:

            filename, mime = files[path]

            target = ROOT / "web" / filename

        elif re.fullmatch(

            r"/assets/[a-zA-Z0-9_.-]+\.(svg|png|jpg|jpeg|webp|ico)",

            path,

        ):

            target = ROOT / "web" / path.lstrip("/")

            mime = {

                ".svg": "image/svg+xml",

                ".png": "image/png",

                ".jpg": "image/jpeg",

                ".jpeg": "image/jpeg",

                ".webp": "image/webp",

                ".ico": "image/x-icon",

            }[target.suffix]

        else:

            raise AuthError(

                "Page not found.",

                404,

            )

        if not target.is_file():

            raise AuthError(

                "Asset not found.",

                404,

            )

        self.send(

            200,

            target.read_bytes(),

            f"{mime}; charset=utf-8",

        )

    # ==================================================
    # API MUTATIONS
    # ==================================================

    def mutate(
        self,
        path,
        data,
    ):

        # ==============================================
        # LOGIN, SIGNUP, AND GUEST ACCESS
        # ==============================================

        if path in (

            "/api/login",

            "/api/signup",

            "/api/guest",

        ):

            identifier = data.get(

                "identifier",

                data.get("username", ""),

            )

            # Throttle public account/session creation.

            self.server.throttle(

                self.client_address[0],

                str(identifier),

            )

            if path == "/api/signup":

                if data.get("password") != data.get(
                    "confirm_password"
                ):

                    raise AuthError(
                        "Your passwords do not match."
                    )

                # Public requests cannot select their role.

                user = self.server.auth.create_user(

                    data.get("username"),

                    data.get("email"),

                    data.get("password"),

                )

            elif path == "/api/login":

                user = self.server.auth.authenticate(

                    data.get("identifier"),

                    data.get("password"),

                )

            else:

                user = self.server.auth.create_guest(

                    data.get("username", "")

                )

            if self.token():

                self.server.auth.logout(
                    self.token()
                )

            remember = (

                data.get("remember") is True

                and user["role"] != "guest"

            )

            token, csrf, lifetime = (

                self.server.auth.new_session(

                    user,

                    remember,

                )

            )

            cookie = (

                f"ugnay_session={token}; "

                "Path=/; HttpOnly; SameSite=Strict"

            )

            if remember:

                cookie += f"; Max-Age={lifetime}"

            self.send(

                200,

                {

                    "user": user,

                    "csrf_token": csrf,

                    "expires_at": (

                        int(time.time()) + lifetime

                    ),

                },

                cookie=cookie,

            )

        # ==============================================
        # LOGOUT
        # ==============================================

        elif path == "/api/logout":

            self.require(
                mutation=True
            )

            self.server.auth.logout(
                self.token()
            )

            self.send(

                200,

                {

                    "ok": True,

                },

                cookie=(

                    "ugnay_session=; Path=/; Max-Age=0; "
                    "HttpOnly; SameSite=Strict"

                ),

            )

        # ==============================================
        # START NETWORK SCAN
        # ==============================================

        elif path == "/api/network/scan":

            actor, _, _ = self.require(

                "network.scan",

                mutation=True,

            )

            self.server.start_scan(

                actor["username"]

            )

            self.send(

                202,

                {

                    "ok": True,

                },

            )

        # ==============================================
        # RUN DEVICE PING TEST
        # ==============================================

        elif re.fullmatch(

            r"/api/devices/\d+/ping",

            path,

        ):

            actor, _, _ = self.require(

                "network.test",

                mutation=True,

            )

            identifier = int(

                path.split("/")[3]

            )

            self.server.start_ping(

                identifier,

                data.get("count", 4),

                actor["username"],

                data.get("timeout_seconds"),

            )

            self.send(

                202,

                {

                    "ok": True,

                },

            )

        # ==============================================
        # ADMINISTRATOR DEVICE RECOGNITION
        # ==============================================

        elif re.fullmatch(

            r"/api/devices/\d+",

            path,

        ):

            actor, _, _ = self.require_admin(

                "devices.manage",

                mutation=True,

            )

            identifier = int(

                path.rsplit("/", 1)[1]

            )

            # Automatically detected identity information
            # must not be overwritten through this endpoint.

            if set(data) - {"label", "trust"}:

                raise AuthError(

                    "Only the device label and trust "
                    "status may be edited.",

                    400,

                )

            with self.server.lock:

                device = self.server.dashboard.update_device(

                    identifier,

                    data,

                    actor["username"],

                )

                self.server.reload_dashboard()

            self.send(

                200,

                {

                    "device": device,

                },

            )

        # ==============================================
        # ADMINISTRATOR FORGET DEVICE
        # ==============================================

        elif re.fullmatch(

            r"/api/admin/devices/\d+/forget",

            path,

        ):

            actor, _, _ = self.require_admin(

                "devices.manage",

                mutation=True,

            )

            if data:

                raise AuthError(

                    "Forgetting a device does not "
                    "accept additional fields."

                )

            identifier = int(

                path.split("/")[4]

            )

            with self.server.lock:

                if self.server.network["busy"]:

                    raise AuthError(

                        "Wait for the current scan or "
                        "ping test to finish before "
                        "forgetting a device.",

                        409,

                    )

                self.server.dashboard.forget_device(

                    identifier,

                    actor["username"],

                )

                self.server.reload_dashboard()

            self.send(

                200,

                {

                    "ok": True,

                },

            )

        # ==============================================
        # ADMINISTRATOR DELETE ACCOUNT
        # ==============================================

        elif re.fullmatch(

            r"/api/admin/users/\d+/delete",

            path,

        ):

            actor, _, _ = self.require_admin(

                "users.manage",

                mutation=True,

            )

            if data:

                raise AuthError(

                    "Deleting an account does not "
                    "accept additional fields."

                )

            self.server.auth.delete_user(

                actor["id"],

                int(path.split("/")[4]),

            )

            self.send(

                200,

                {

                    "ok": True,

                },

            )

        # ==============================================
        # ADMINISTRATOR UPDATE ACCOUNT
        # ==============================================

        elif re.fullmatch(

            r"/api/admin/users/\d+",

            path,

        ):

            actor, _, _ = self.require_admin(

                "users.manage",

                mutation=True,

            )

            identifier = int(

                path.rsplit("/", 1)[1]

            )

            user = self.server.auth.update_user(

                actor["id"],

                identifier,

                data,

            )

            self.send(

                200,

                {

                    "user": user,

                },

            )

        else:

            raise AuthError(

                "Endpoint not found.",

                404,

            )


# ==================================================
# APPLICATION ENTRY POINT
# ==================================================

def main():

    parser = argparse.ArgumentParser(

        description="UGNAY local web interface"

    )

    parser.add_argument(

        "--desktop",

        action="store_true",

        help="Launch the original Tkinter interface",

    )

    parser.add_argument(

        "--port",

        type=int,

        default=8000,

    )

    parser.add_argument(

        "--database",

        type=Path,

        default=ROOT / "data" / "ugnay.sqlite3",

    )

    parser.add_argument(

        "--create-admin",

        action="store_true",

        help="Create an administrator interactively",

    )

    parser.add_argument(

        "--reset-password",

        metavar="USERNAME",

        help="Reset a local account password interactively",

    )

    args = parser.parse_args()

    # ==================================================
    # ORIGINAL DESKTOP APPLICATION
    # ==================================================

    if args.desktop:

        from .app import UgnayApp

        UgnayApp(
            demo=False
        ).mainloop()

        return

    # ==================================================
    # ADMINISTRATOR ACCOUNT UTILITIES
    # ==================================================

    if args.create_admin or args.reset_password:

        auth = AuthStore(
            args.database
        )

        try:

            username = (

                input("Administrator username: ").strip()

                if args.create_admin

                else args.reset_password

            )

            email = (

                input("Administrator email: ").strip()

                if args.create_admin

                else None

            )

            password = getpass.getpass(

                "New password (12–128 characters): "

            )

            if password != getpass.getpass(

                "Confirm password: "

            ):

                raise AuthError(
                    "Passwords do not match."
                )

            if args.create_admin:

                auth.create_user(

                    username,

                    email,

                    password,

                    role="admin",

                )

            else:

                auth.reset_password(

                    username,

                    password,

                )

            print(

                "Administrator created."

                if args.create_admin

                else (

                    "Password updated; "
                    "existing sessions revoked."

                )

            )

        except AuthError as error:

            parser.exit(

                1,

                f"{error}\n",

            )

        return

    # ==================================================
    # PORT VALIDATION
    # ==================================================

    if not 1 <= args.port <= 65535:

        parser.error(

            "Port must be between 1 and 65535."

        )

    # ==================================================
    # START LOCAL WEB SERVER
    # ==================================================

    logging.basicConfig(

        level=logging.INFO,

        format="%(message)s",

    )

    with WebServer(

        ("127.0.0.1", args.port),

        args.database,

    ) as server:

        print(

            f"UGNAY is running at "
            f"http://127.0.0.1:{server.server_port}",

            flush=True,

        )

        print(

            "Press Ctrl+C to stop. "
            "Use --create-admin to create an administrator.",

            flush=True,

        )

        try:

            server.serve_forever()

        except KeyboardInterrupt:

            print("\nUGNAY stopped.")


if __name__ == "__main__":

    main()