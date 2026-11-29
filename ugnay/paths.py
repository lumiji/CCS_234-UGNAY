"""Compatibility aliases; new code should import settings from ``ugnay.config``."""

from .config import (
    DATA_DIR as DATA_ROOT,
    ICMP_PROBE_HELPER_RESOURCE as ICMP_PROBE_HELPER,
    PROJECT_ROOT,
    SCHEMA_RESOURCE as SCHEMA_PATH,
    STATIC_RESOURCE_DIR as WEB_ROOT,
    WINDOWS_NETWORK_HELPER_RESOURCE as WINDOWS_NETWORK_HELPER,
)

