
"""
Member 1 Implementation: Network discovery service for UGNAY.

This module detects the computer's active local IPv4 network and
discovers devices within a specified subnet using ICMP ping requests.

It also attempts to retrieve device hostnames and handles timeouts
and execution errors during network discovery.

Actual Windows network detection and ICMP probing are delegated
to separate helper scripts to keep potentially blocking operations
isolated from the main application.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from datetime import datetime
from ipaddress import IPv4Address, IPv4Interface, ip_address, ip_network
import json
from math import isfinite
import subprocess
import sys
from ..domain.models import Device, DiscoveryResult, NetworkInfo
from ..platform import current_network_platform
from ..platform.interface import (
    NetworkPlatform,
    PlatformHelperError,
    PlatformError,
    PlatformResponseError,
    PlatformTimeoutError,
    PlatformUnsupportedError,
)
from .device_identity import identify_mac

# Python script used to perform reverse DNS hostname resolution.
_HOSTNAME_QUERY = """
import json
import socket
import sys

try:
    hostname = socket.gethostbyaddr(sys.argv[1])[0]
except OSError:
    hostname = None
print(json.dumps(hostname))
"""

# Windows ICMP IPStatus codes indicating that the target did not return
# a successful echo reply. These are treated as nonresponsive devices.
_ICMP_NO_RESPONSE_STATUSES = frozenset({
    11002,  # DestinationNetworkUnreachable
    11003,  # DestinationHostUnreachable
    11004,  # DestinationProtocolUnreachable
    11005,  # DestinationPortUnreachable
    11010,  # TimedOut
    11013,  # TtlExpired
    11014,  # TtlReassemblyTimeExceeded
    11040,  # DestinationUnreachable
    11041,  # TimeExceeded
})


class NetworkDetectionError(RuntimeError):
    """Raised when the local adapter configuration cannot provide a usable IPv4 network."""


class NetworkScanError(RuntimeError):
    """Raised when device discovery cannot execute reliably."""


class DiscoveryService:
    """
    Handles local network detection and device discovery.

    Identifies an active IPv4 network adapter, scans a
    specified subnet, checks candidate devices using ICMP, and attempts
    to retrieve their hostnames.

    Configuration options control concurrency, timeouts, interface
    selection, and the maximum number of addresses to scan.
    """

    def __init__(
        self,
        *,
        interface_alias: str | None = None,
        max_workers: int = 8,
        icmp_timeout_ms: int = 1000,
        process_timeout: float = 15.0,
        hostname_timeout: float = 2.0,
        max_hosts: int = 1024,
        platform: NetworkPlatform | None = None,
    ):
        # Validate the requested network adapter name, if one was provided.
        if interface_alias is not None and (
            not isinstance(interface_alias, str) or not interface_alias.strip()
        ):
            raise ValueError("interface_alias must be a nonempty interface name.")

        # Ensure worker count, scan limit, and ICMP timeout are positive integers.
        for name, value in (
            ("max_workers", max_workers),
            ("max_hosts", max_hosts),
            ("icmp_timeout_ms", icmp_timeout_ms)
        ):
            if type(value) is not int or value < 1:
                raise ValueError(f"{name} must be a positive integer.")

        # Prevent values that exceed the maximum timeout supported by Windows ICMP.
        if icmp_timeout_ms > 2**31 - 1:
            raise ValueError("icmp_timeout_ms exceeds the Windows ICMP timeout limit.")

        # Process and hostname timeouts must be positive, finite numbers.
        for name, value in (
            ("process_timeout", process_timeout),
            ("hostname_timeout", hostname_timeout)
        ):
            if type(value) not in (int, float) or not isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be a positive, finite number of seconds.")

        # The process timeout must allow additional time for the helper process
        # to start and return its result after the ICMP request finishes.
        if process_timeout < icmp_timeout_ms / 1000 + 1:
            raise ValueError("process_timeout must allow at least 1 second of overhead beyond the ICMP timeout.")

        # Store the configuration values for use during network discovery.
        self.interface_alias = interface_alias
        self.max_workers = max_workers
        self.icmp_timeout_ms = icmp_timeout_ms
        self.process_timeout = process_timeout
        self.hostname_timeout = hostname_timeout
        self.max_hosts = max_hosts
        self.platform = platform if platform is not None else current_network_platform()

        # Cached network information avoids repeatedly detecting the adapter
        # when multiple operations use the same DiscoveryService instance.
        self._network: NetworkInfo | None = None

    def detect_network(self) -> NetworkInfo:
        """
        Detect the computer's active local IPv4 network.

        Retrieves adapter information through the Windows network helper,
        validates available IPv4 addresses, and selects the most suitable
        network interface.

        If an interface alias is specified, only that exact adapter name
        is considered. Otherwise, physical Ethernet/Wi-Fi adapters and
        preferred non-link-local addresses receive higher priority.
        """

        # Clear previously cached network information before detecting again.
        self._network = None

        try:
            records = self.platform.network_records()
        except PlatformUnsupportedError as error:
            raise NetworkDetectionError(str(error)) from error
        except PlatformTimeoutError as error:
            raise NetworkDetectionError("The native Windows network configuration helper timed out. Try scanning again.") from error
        except PlatformHelperError as error:
            message = "Windows could not read network configuration"
            if str(error):
                message += f": {error}"
            raise NetworkDetectionError(message) from error
        except PlatformResponseError as error:
            raise NetworkDetectionError(str(error)) from error

        # Stores valid network adapter candidates together with their priorities.
        candidates = []

        for row in records:
            try:
                # Read the adapter's identifying information.
                alias = row["InterfaceAlias"]

                if not isinstance(alias, str):
                    raise ValueError("Invalid interface name")

                # If the user selected a specific adapter, ignore other interfaces.
                if self.interface_alias is not None and alias.casefold() != self.interface_alias.casefold():
                    continue

                # Ignore disconnected, down, or software loopback interfaces.
                if row["Status"] != "Up" or row["InterfaceType"] == 24:
                    continue

                # Only consider preferred IPv4 addresses that Windows allows
                # to use as the source address for outgoing network traffic.
                if row["AddressState"] != "Preferred" or row["SkipAsSource"] is not False:
                    continue

                # Parse the adapter's IP address and exclude addresses that
                # cannot be used as a normal local host address.
                address = ip_address(row["IPAddress"])

                if (
                    address.version != 4
                    or address.is_loopback
                    or address.is_unspecified
                    or address.is_multicast
                ):
                    continue

                # Exclude the limited broadcast address.
                if str(address) == "255.255.255.255":
                    continue

                # Retrieve and validate the adapter's subnet and priority metadata.
                prefix = row["PrefixLength"]
                metric = row["InterfaceMetric"]
                index = row["InterfaceIndex"]
                interface_type = row["InterfaceType"]
                hardware = row["HardwareInterface"]

                if (
                    type(prefix) is not int or not 0 <= prefix <= 32
                    or type(metric) is not int or metric < 0
                    or type(index) is not int or index < 1
                    or type(interface_type) is not int or interface_type < 1
                    or type(hardware) is not bool
                ):
                    raise ValueError("Invalid interface metadata")

                # Combine the IP address and prefix length to determine
                # the actual network range of the adapter.
                interface = IPv4Interface(f"{address}/{prefix}")

                # Give physical Ethernet and Wi-Fi adapters higher priority.
                physical_lan = hardware and interface_type in (6, 71)

                # Lower priority values are preferred:
                # 1. Physical Ethernet/Wi-Fi adapters
                # 2. Non-link-local IPv4 addresses
                # 3. Lower interface metrics
                # 4. Lower interface indices
                # 5. Lower numeric IP addresses
                priority = (
                    not physical_lan,
                    address.is_link_local,
                    metric,
                    index,
                    int(address)
                )

                # Store the adapter's priority and corresponding network details.
                candidates.append((
                    priority,
                    NetworkInfo(str(address), str(interface.network),
                                tuple(row.get("GatewayAddresses") or ()))
                ))

            except (KeyError, ValueError, TypeError) as error:
                raise NetworkDetectionError("Windows returned invalid IPv4 interface data.") from error

        # Stop if no adapter satisfies the selection criteria.
        if not candidates:
            if self.interface_alias is not None:
                raise NetworkDetectionError(
                    f"No connected interface named {self.interface_alias!r} has a usable IPv4 address."
                )
            raise NetworkDetectionError("No connected network adapter with a usable IPv4 address was found.")

        # Select the adapter with the highest priority and cache its network details.
        self._network = min(candidates, key=lambda candidate: candidate[0])[1]

        return self._network

    def scan_network(self, subnet: str) -> DiscoveryResult:
        """
        Scan an IPv4 subnet and return all devices that respond to ICMP.

        Validates the requested subnet, detects the local network if necessary,
        and checks candidate IP addresses concurrently.

        Host bits in the supplied CIDR address are normalized to the
        corresponding network address. The requested prefix length is preserved.
        """

        # Ensure the subnet is provided as a string in IPv4 CIDR notation.
        if not isinstance(subnet, str):
            raise ValueError("The subnet must be an IPv4 network in CIDR notation.")

        try:
            # Parse the subnet and normalize host bits to the network address.
            # strict=False allows inputs such as 192.168.1.25/24.
            network = ip_network(subnet, strict=False)

        except ValueError as error:
            raise ValueError(f"Invalid IPv4 subnet: {subnet!r}.") from error

        # This discovery implementation only supports IPv4 addresses.
        if network.version != 4:
            raise ValueError("Device discovery supports IPv4 subnets only.")

        # Calculate the number of candidate host addresses.
        # /31 and /32 networks are handled separately because their addresses
        # are not excluded using the traditional network/broadcast rule.
        host_count = network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2

        # Prevent excessively large scans from consuming too many resources.
        if host_count > self.max_hosts:
            raise ValueError(
                f"Subnet {network} contains {host_count:,} candidate hosts, exceeding "
                f"the configured limit of {self.max_hosts:,}. Choose a smaller range "
                "or explicitly increase max_hosts."
            )

        # Reuse the previously detected network information when available.
        # Otherwise, detect the local network before starting the scan.
        detected = self._network if self._network is not None else self.detect_network()

        # Dictionary used to collect discovered devices using their IP addresses
        # as keys, preventing duplicate device entries.
        devices_by_ip: dict[str, Device] = {}

        # Use multiple worker threads to check several devices simultaneously.
        # This reduces the total scanning time compared with sequential probing.
        with ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="ugnay-discovery"
        ) as executor:

            # Submit one discovery task for every candidate IP address.
            futures = [
                executor.submit(self._discover_device, str(address))
                for address in network.hosts()
            ]

            try:
                # Process each task as soon as it finishes rather than
                # waiting for results in the original submission order.
                for future in as_completed(futures):
                    device = future.result()

                    # Only store devices that successfully responded to ICMP.
                    if device is not None:
                        devices_by_ip[device.ip_address] = device

            except Exception:
                # Cancel tasks that have not started if a discovery task fails.
                # Already running helper processes remain subject to their deadlines.
                for future in futures:
                    future.cancel()

                raise

        # Sort discovered devices by their numeric IP addresses for consistent
        # display and reporting in the application.
        # Ping probes populate the neighbor cache. Enrich the resulting devices
        # with best-effort MAC data without turning cache availability into a
        # discovery requirement.
        lookup_macs = getattr(self.platform, "neighbor_macs", None)
        try:
            macs = lookup_macs() if lookup_macs else {}
        except PlatformError:
            macs = {}
        enriched_devices = []
        for device in devices_by_ip.values():
            identity = identify_mac(macs.get(device.ip_address))
            enriched_devices.append(replace(
                device,
                mac_address=identity["mac_address"],
                vendor=identity["vendor"],
                is_locally_administered=identity["is_locally_administered"],
                is_local_device=device.ip_address == detected.local_ip,
                is_gateway=device.ip_address in detected.gateway_addresses,
                identification_source=(
                    "IEEE vendor registry" if identity["vendor"] else None
                ),
            ))

        devices = tuple(sorted(
            enriched_devices,
            key=lambda device: int(IPv4Address(device.ip_address))
        ))

        # Package the scan information and discovered devices into a shared
        # DiscoveryResult object for use by other application components.
        return DiscoveryResult(
            network=replace(detected, subnet=str(network)),
            scanned_at=datetime.now().astimezone(),
            devices=devices,
        )

    def _discover_device(self, ip_address: str) -> Device | None:
        """
        Check an individual IP address and create a device record if it responds.

        This method first performs an ICMP probe. If the device responds,
        it records the detection time and attempts to retrieve its hostname.

        """

        # Ignore devices that fail the ICMP connectivity check.
        if not self._probe_host(ip_address):
            return None

        # Record when the device was successfully detected.
        last_seen = datetime.now().astimezone()

        # Attempt to retrieve the device's hostname through reverse lookup.
        hostname = self._resolve_hostname(ip_address)

        # Create a Device object using the discovered network information.
        return Device(
            ip_address=ip_address,
            hostname=hostname,
            last_seen=last_seen,
            result=None,
        )

    def _probe_host(self, ip_address: str) -> bool:
        """
        Send an ICMP echo request to determine whether a device responds.

        The ICMP helper runs in a separate process with a configurable timeout.
        It retries once if the helper process times out.

        """

        # Normalize the supplied address to a valid IPv4 address string.
        address = str(IPv4Address(ip_address))

        # Allow up to two attempts in case the isolated helper process times out.
        for attempt in range(2):
            try:
                reply = self.platform.icmp_probe(
                    address, self.icmp_timeout_ms, self.process_timeout
                )
                break
            except PlatformUnsupportedError as error:
                raise NetworkScanError(str(error)) from error
            except PlatformTimeoutError as error:
                # subprocess.run terminates and waits for the timed-out helper.
                # Retry once, but do not mistake repeated execution failures
                # for a device that simply does not respond.
                if attempt:
                    raise NetworkScanError(
                        f"The ICMP probe helper for {address} exceeded {self.process_timeout:g}s "
                        "on both attempts. Check local system load or application restrictions."
                    ) from error

            except PlatformHelperError as error:
                message = f"Windows could not execute the ICMP probe for {address}"
                if str(error):
                    message += f": {error}"
                raise NetworkScanError(message) from error
            except PlatformResponseError as error:
                raise NetworkScanError(f"The ICMP probe for {address} returned invalid response data.") from error

        try:
            # Ensure that the helper returned the expected response structure.
            if not isinstance(reply, dict) or type(reply.get("Status")) is not int:
                raise ValueError("Missing ICMP status")

            # Windows IPStatus.Success has a value of 0.
            # Recognized network-related failures mean the target did not respond.
            if reply["Status"] in _ICMP_NO_RESPONSE_STATUSES:
                return False

            # Other non-success status codes indicate an unexpected ICMP
            # backend condition, so they are reported as execution errors.
            if reply["Status"] != 0:
                raise NetworkScanError(
                    f"The ICMP backend failed for {address} (Windows status {reply['Status']})."
                )

            # Confirm that the address returned by the helper matches
            # the address that was originally tested.
            return IPv4Address(reply["Address"]) == IPv4Address(address)

        except (KeyError, TypeError, ValueError) as error:
            # Handle missing, malformed, or invalid ICMP response data.
            raise NetworkScanError(f"The ICMP probe for {address} returned invalid response data.") from error

    def _resolve_hostname(self, ip_address: str) -> str | None:
        """
        Attempt to retrieve a device's hostname using reverse DNS lookup.

        Hostname resolution is optional. A device can still be discovered
        using its IP address even if its hostname cannot be retrieved.

        """

        # Normalize the target IP address before passing it to the resolver.
        address = str(IPv4Address(ip_address))

        try:
            # Run the reverse lookup in an isolated Python process.
            # The process timeout prevents a slow DNS lookup from delaying
            # the entire network discovery operation indefinitely.
            completed = subprocess.run(
                [sys.executable, "-I", "-c", _HOSTNAME_QUERY, address],
                capture_output=True,
                encoding="utf-8",
                check=True,
                timeout=self.hostname_timeout,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

            # Decode the hostname returned by the isolated resolver.
            hostname = json.loads(completed.stdout)

        # Hostname lookup is best-effort. If it fails, continue without a hostname.
        except (OSError, subprocess.SubprocessError, ValueError, TypeError):
            return None

        # Return only a valid, nonempty hostname that differs from the IP address.
        if isinstance(hostname, str) and hostname.strip() and hostname.strip() != address:
            return hostname.strip()

        # The device remains discoverable even when no hostname is available.
        return None
