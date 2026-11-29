"""Compatibility aliases; new code should import settings from ``ugnay.config``."""

from .config import (
    DATA_DIR as DATA_ROOT,
    PROJECT_ROOT,
    SCHEMA_RESOURCE as SCHEMA_PATH,
    STATIC_RESOURCE_DIR as WEB_ROOT,
)

