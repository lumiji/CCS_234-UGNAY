"""Stable filesystem locations used by the web application."""

from pathlib import Path


PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent
DATA_ROOT = PROJECT_ROOT / "data"
WEB_ROOT = PROJECT_ROOT / "web"
ICONS_ROOT = PROJECT_ROOT / "icons"
SCHEMA_PATH = PACKAGE_ROOT / "repositories" / "schema.sql"
WINDOWS_NETWORK_HELPER = PACKAGE_ROOT / "platform" / "windows_network.py"
ICMP_PROBE_HELPER = PACKAGE_ROOT / "platform" / "icmp_probe.py"
