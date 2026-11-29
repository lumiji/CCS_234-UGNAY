"""Single source of configuration for the local UGNAY web deployment.

These defaults deliberately keep UGNAY local-only. Deployment-specific values
can be changed here without searching through route, repository, or service code.
"""

from importlib.resources import files
from pathlib import Path


# Project locations
PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent
DATA_DIR = PROJECT_ROOT / "data"
DATABASE_PATH = DATA_DIR / "ugnay.sqlite3"

# Packaged resources. These are Traversable objects, not assumed filesystem
# paths, so they work from installed wheels and zip-based deployments.
SCHEMA_RESOURCE = files("ugnay.repositories").joinpath("schema.sql")
STATIC_RESOURCE_DIR = files("ugnay.web").joinpath("static")
PDF_LOGO_RESOURCE = STATIC_RESOURCE_DIR.joinpath("assets", "ugnay_logo_darkblue.png")
WINDOWS_NETWORK_HELPER_RESOURCE = files("ugnay.platform").joinpath("windows_network.py")
ICMP_PROBE_HELPER_RESOURCE = files("ugnay.platform").joinpath("icmp_probe.py")

# Local HTTP server limits
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 8000
SERVER_PORT_MIN = 1
SERVER_PORT_MAX = 65535
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})
MAX_REQUEST_BODY_BYTES = 16_384
AUTH_THROTTLE_WINDOW_SECONDS = 600
AUTH_THROTTLE_IP_ATTEMPTS = 30
AUTH_THROTTLE_IDENTIFIER_ATTEMPTS = 10

# Data retention and display limits
NETWORK_ACTIVITY_RETENTION = 1_000
PING_TEST_RETENTION = 1_000
SCAN_RETENTION = 100
ACTIVITY_FEED_LIMIT = 50
SCAN_HISTORY_LIMIT = 30
TEST_HISTORY_LIMIT = 30
DEVICE_ACTIVITY_LIMIT = 20
DEVICE_PING_HISTORY_LIMIT = 3

# Authentication and session lifetime settings
PASSWORD_PBKDF2_ITERATIONS = 600_000
GUEST_SESSION_SECONDS = 2 * 60 * 60
STANDARD_SESSION_SECONDS = 8 * 60 * 60
REMEMBERED_SESSION_SECONDS = 30 * 24 * 60 * 60
