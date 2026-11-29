"""Platform interfaces and operating-system-specific implementations."""

import sys

from .interface import NetworkPlatform, PlatformUnsupportedError


def current_network_platform() -> NetworkPlatform:
    """Return the network adapter supported by the running operating system."""
    if sys.platform == "win32":
        from .windows import WindowsNetworkPlatform
        return WindowsNetworkPlatform()
    raise PlatformUnsupportedError("Native network discovery currently supports Windows only.")


__all__ = ["NetworkPlatform", "PlatformUnsupportedError", "current_network_platform"]
