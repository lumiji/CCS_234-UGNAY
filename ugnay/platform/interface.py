"""Small boundary between network services and operating-system adapters."""

from typing import Protocol, runtime_checkable


class PlatformError(RuntimeError):
    """Base error raised by an operating-system network adapter."""


class PlatformUnsupportedError(PlatformError):
    """Raised when no adapter is available for the current operating system."""


class PlatformTimeoutError(PlatformError):
    """Raised when an isolated platform helper exceeds its deadline."""


class PlatformHelperError(PlatformError):
    """Raised when a platform helper cannot start or exits unsuccessfully."""


class PlatformResponseError(PlatformError):
    """Raised when a helper returns malformed data."""


@runtime_checkable
class NetworkPlatform(Protocol):
    """Minimum operating-system functionality needed for network discovery."""

    def network_records(self) -> list[dict]:
        """Return raw local network-adapter records."""

    def icmp_probe(self, address: str, timeout_ms: int, process_timeout: float) -> dict:
        """Return the raw result of a single ICMP probe."""

    def neighbor_macs(self) -> dict[str, str]:
        """Return normalized MAC addresses currently known by the local neighbor cache."""
