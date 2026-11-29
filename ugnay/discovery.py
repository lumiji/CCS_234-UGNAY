from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from datetime import datetime
from ipaddress import IPv4Address, IPv4Interface, ip_address, ip_network
import json
import logging
from math import isfinite
from pathlib import Path
import re
import subprocess
import sys

from .models import Device, DiscoveryResult, NetworkInfo
from .device_identity import identify_mac


LOGGER = logging.getLogger(__name__)


# Native Windows network configuration helper.
_NETWORK_HELPER = Path(__file__).with_name(
    "windows_network.py"
).resolve()


# Native Windows ICMP helper.
_PROBE_HELPER = Path(__file__).with_name(
    "icmp_probe.py"
).resolve()


# Isolate hostname resolution to enforce a process timeout.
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


# Windows IPStatus values indicating no echo response.
_ICMP_NO_RESPONSE_STATUSES = frozenset({
    11002,
    11003,
    11004,
    11005,
    11010,
    11013,
    11014,
    11040,
    11041,
})


# Match IPv4 and MAC address columns in the Windows ARP table.
_ARP_ENTRY_PATTERN = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"([0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5})"
    r"(?:\s|$)"
)


class NetworkDetectionError(RuntimeError):
    """The local adapter configuration could not produce
    a usable IPv4 network."""


class NetworkScanError(RuntimeError):
    """Discovery could not execute reliably;
    this is not an empty scan result."""


class DiscoveryService:

    def __init__(
        self,
        *,
        interface_alias: str | None = None,
        max_workers: int = 8,
        icmp_timeout_ms: int = 1000,
        process_timeout: float = 15.0,
        hostname_timeout: float = 2.0,
        max_hosts: int = 1024,
    ):

        if interface_alias is not None and (
            not isinstance(interface_alias, str)
            or not interface_alias.strip()
        ):
            raise ValueError(
                "interface_alias must be a nonempty interface name."
            )

        for name, value in (
            ("max_workers", max_workers),
            ("max_hosts", max_hosts),
            ("icmp_timeout_ms", icmp_timeout_ms),
        ):
            if type(value) is not int or value < 1:
                raise ValueError(
                    f"{name} must be a positive integer."
                )

        if icmp_timeout_ms > 2**31 - 1:
            raise ValueError(
                "icmp_timeout_ms exceeds the Windows ICMP timeout limit."
            )

        for name, value in (
            ("process_timeout", process_timeout),
            ("hostname_timeout", hostname_timeout),
        ):
            if (
                type(value) not in (int, float)
                or not isfinite(value)
                or value <= 0
            ):
                raise ValueError(
                    f"{name} must be a positive, finite number of seconds."
                )

        if process_timeout < icmp_timeout_ms / 1000 + 1:
            raise ValueError(
                "process_timeout must allow at least 1 second "
                "of overhead beyond the ICMP timeout."
            )

        self.interface_alias = interface_alias
        self.max_workers = max_workers
        self.icmp_timeout_ms = icmp_timeout_ms
        self.process_timeout = process_timeout
        self.hostname_timeout = hostname_timeout
        self.max_hosts = max_hosts

        self._network: NetworkInfo | None = None

    # ==================================================
    # MAC ADDRESS NORMALIZATION
    # ==================================================

    @staticmethod
    def _normalize_mac(value) -> str | None:
        """Validate and normalize a 48-bit unicast MAC address."""

        if not isinstance(value, str):
            return None

        value = value.strip().replace("-", ":").upper()

        if not re.fullmatch(
            r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}",
            value,
        ):
            return None

        if value in (
            "00:00:00:00:00:00",
            "FF:FF:FF:FF:FF:FF",
        ):
            return None

        first_octet = int(value.split(":")[0], 16)

        # Reject multicast MAC addresses.
        if first_octet & 0x01:
            return None

        return value

    # ==================================================
    # LOCALLY ADMINISTERED MAC CHECK
    # ==================================================

    @staticmethod
    def _is_locally_administered(
        mac_address: str | None,
    ) -> bool | None:
        """Check the locally administered bit.

        A locally administered address may be randomized,
        but this does not prove randomization.
        """

        if not mac_address:
            return None

        first_octet = int(
            mac_address.split(":")[0],
            16,
        )

        return bool(first_octet & 0x02)

    # ==================================================
    # DEFAULT GATEWAY NORMALIZATION
    # ==================================================

    @staticmethod
    def _normalize_gateways(values) -> tuple[str, ...]:
        """Return valid, unique IPv4 gateway addresses."""

        if not isinstance(values, (list, tuple)):
            return ()

        gateways = []

        for value in values:

            try:
                address = IPv4Address(value)

                if (
                    address.is_unspecified
                    or address.is_multicast
                    or address.is_loopback
                    or str(address) == "255.255.255.255"
                ):
                    continue

                gateway = str(address)

                if gateway not in gateways:
                    gateways.append(gateway)

            except (ValueError, TypeError):
                continue

        return tuple(gateways)

    # ==================================================
    # LOCAL NETWORK DETECTION
    # ==================================================

    def detect_network(self) -> NetworkInfo:
        """Read a connected Windows interface's actual IPv4
        configuration, including MAC address and gateways.
        """

        self._network = None

        if sys.platform != "win32":
            raise NetworkDetectionError(
                "Local network detection currently supports Windows only."
            )

        try:
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-X",
                    "utf8",
                    str(_NETWORK_HELPER),
                ],
                capture_output=True,
                encoding="utf-8",
                check=True,
                timeout=60,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )

        except subprocess.TimeoutExpired as error:
            raise NetworkDetectionError(
                "The native Windows network configuration helper "
                "timed out. Try scanning again."
            ) from error

        except subprocess.CalledProcessError as error:

            detail = (
                error.stderr or ""
            ).strip().splitlines()

            message = (
                "Windows could not read network configuration"
            )

            if detail:
                message += f": {detail[0]}"

            raise NetworkDetectionError(message) from error

        except OSError as error:
            raise NetworkDetectionError(
                f"Could not start Windows network detection: {error}"
            ) from error

        except UnicodeError as error:
            raise NetworkDetectionError(
                "Windows returned unreadable network configuration."
            ) from error

        try:
            records = json.loads(completed.stdout)

        except (ValueError, TypeError) as error:
            raise NetworkDetectionError(
                "Windows returned invalid network configuration JSON."
            ) from error

        if isinstance(records, dict):
            records = [records]

        if (
            not isinstance(records, list)
            or any(
                not isinstance(row, dict)
                for row in records
            )
        ):
            raise NetworkDetectionError(
                "Windows returned an unexpected "
                "network configuration format."
            )

        candidates = []

        for row in records:

            try:

                alias = row["InterfaceAlias"]

                if not isinstance(alias, str):
                    raise ValueError("Invalid interface name")

                if (
                    self.interface_alias is not None
                    and alias.casefold()
                    != self.interface_alias.casefold()
                ):
                    continue

                if (
                    row["Status"] != "Up"
                    or row["InterfaceType"] == 24
                ):
                    continue

                if (
                    row["AddressState"] != "Preferred"
                    or row["SkipAsSource"] is not False
                ):
                    continue

                address = ip_address(row["IPAddress"])

                if (
                    address.version != 4
                    or address.is_loopback
                    or address.is_unspecified
                    or address.is_multicast
                ):
                    continue

                if str(address) == "255.255.255.255":
                    continue

                prefix = row["PrefixLength"]
                metric = row["InterfaceMetric"]
                index = row["InterfaceIndex"]
                interface_type = row["InterfaceType"]
                hardware = row["HardwareInterface"]

                if (
                    type(prefix) is not int
                    or not 0 <= prefix <= 32
                    or type(metric) is not int
                    or metric < 0
                    or type(index) is not int
                    or index < 1
                    or type(interface_type) is not int
                    or interface_type < 1
                    or type(hardware) is not bool
                ):
                    raise ValueError(
                        "Invalid interface metadata"
                    )

                interface = IPv4Interface(
                    f"{address}/{prefix}"
                )

                physical_lan = (
                    hardware
                    and interface_type in (6, 71)
                )

                priority = (
                    not physical_lan,
                    address.is_link_local,
                    metric,
                    index,
                    int(address),
                )

                # Enhanced network identification metadata.
                mac_address = self._normalize_mac(
                    row.get("MACAddress")
                )

                gateway_addresses = (
                    self._normalize_gateways(
                        row.get("GatewayAddresses", [])
                    )
                )

                network_info = NetworkInfo(
                    local_ip=str(address),
                    subnet=str(interface.network),
                    interface_index=index,
                    interface_alias=alias,
                    mac_address=mac_address,
                    gateway_addresses=gateway_addresses,
                )

                candidates.append(
                    (priority, network_info)
                )

            except (
                KeyError,
                ValueError,
                TypeError,
            ) as error:

                raise NetworkDetectionError(
                    "Windows returned invalid IPv4 interface data."
                ) from error

        if not candidates:

            if self.interface_alias is not None:
                raise NetworkDetectionError(
                    f"No connected interface named "
                    f"{self.interface_alias!r} "
                    "has a usable IPv4 address."
                )

            raise NetworkDetectionError(
                "No connected network adapter with a usable "
                "IPv4 address was found."
            )

        self._network = min(
            candidates,
            key=lambda candidate: candidate[0],
        )[1]

        return self._network

    # ==================================================
    # NETWORK SCANNING
    # ==================================================

    def scan_network(self, subnet: str) -> DiscoveryResult:
        """Discover ICMP responders and enrich them with
        available device identification metadata.
        """

        if not isinstance(subnet, str):
            raise ValueError(
                "The subnet must be an IPv4 network "
                "in CIDR notation."
            )

        try:
            network = ip_network(
                subnet,
                strict=False,
            )

        except ValueError as error:
            raise ValueError(
                f"Invalid IPv4 subnet: {subnet!r}."
            ) from error

        if network.version != 4:
            raise ValueError(
                "Device discovery supports IPv4 subnets only."
            )

        host_count = (
            network.num_addresses
            if network.prefixlen >= 31
            else network.num_addresses - 2
        )

        if host_count > self.max_hosts:
            raise ValueError(
                f"Subnet {network} contains "
                f"{host_count:,} candidate hosts, exceeding "
                f"the configured limit of {self.max_hosts:,}. "
                "Choose a smaller range or explicitly "
                "increase max_hosts."
            )

        if sys.platform != "win32":
            raise NetworkScanError(
                "Device discovery currently supports Windows only."
            )

        detected = (
            self._network
            if self._network is not None
            else self.detect_network()
        )

        devices_by_ip: dict[str, Device] = {}

        # Existing concurrent ICMP discovery.
        with ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="ugnay-discovery",
        ) as executor:

            futures = [
                executor.submit(
                    self._discover_device,
                    str(address),
                )
                for address in network.hosts()
            ]

            try:

                for future in as_completed(futures):

                    device = future.result()

                    if device is not None:
                        devices_by_ip[
                            device.ip_address
                        ] = device

            except Exception:

                for future in futures:
                    future.cancel()

                raise

        # Read the ARP cache after ICMP discovery.
        # Successful local communication may populate
        # additional IP-to-MAC mappings.
        mac_addresses = self._resolve_mac_addresses(
            detected.local_ip
        )

        # Only associate remote MAC addresses with devices
        # on the selected adapter's actual local subnet.
        local_network = ip_network(
            detected.subnet,
            strict=False,
        )

        enriched_devices = []

        # Enhance each discovered device using:
        # - MAC address
        # - Registered vendor
        # - Local computer identification
        # - Default gateway identification
        # - Locally administered MAC indicator
        # - Identification source

        for device in devices_by_ip.values():

            enriched_device = self._identify_device(
                device=device,
                network_info=detected,
                mac_addresses=mac_addresses,
                local_network=local_network,
            )

            enriched_devices.append(enriched_device)

        devices = tuple(
            sorted(
                enriched_devices,
                key=lambda device: int(
                    IPv4Address(device.ip_address)
                ),
            )
        )

        return DiscoveryResult(
            network=replace(
                detected,
                subnet=str(network),
            ),
            scanned_at=datetime.now().astimezone(),
            devices=devices,
        )

    # ==================================================
    # ICMP-BASED DEVICE DISCOVERY
    # ==================================================

    def _discover_device(
        self,
        ip_address: str,
    ) -> Device | None:
        """Build an untested device record only after
        observing an ICMP response.
        """

        if not self._probe_host(ip_address):
            return None

        last_seen = datetime.now().astimezone()

        hostname = self._resolve_hostname(
            ip_address
        )

        return Device(
            ip_address=ip_address,
            hostname=hostname,
            kind="unknown",
            last_seen=last_seen,
            result=None,
        )

    # ==================================================
    # ARP CACHE MAC ADDRESS RETRIEVAL
    # ==================================================

    def _resolve_mac_addresses(
        self,
        local_ip: str,
    ) -> dict[str, str]:
        """Read available IPv4-to-MAC mappings from
        the selected Windows interface's ARP cache.

        This is a best-effort enrichment step.
        Failure does not invalidate ICMP discovery.
        """

        if sys.platform != "win32":
            return {}

        try:

            local_ip = str(
                IPv4Address(local_ip)
            )

            completed = subprocess.run(
                [
                    "arp",
                    "-a",
                    "-N",
                    local_ip,
                ],
                capture_output=True,
                text=True,
                errors="replace",
                check=True,
                timeout=10,
                creationflags=getattr(
                    subprocess,
                    "CREATE_NO_WINDOW",
                    0,
                ),
            )

        except (
            OSError,
            subprocess.SubprocessError,
            ValueError,
        ):

            return {}

        mac_addresses = {}

        for line in completed.stdout.splitlines():

            match = _ARP_ENTRY_PATTERN.match(line)

            if not match:
                continue

            raw_ip, raw_mac = match.groups()

            try:

                address = IPv4Address(raw_ip)

                if (
                    address.is_multicast
                    or address.is_unspecified
                    or address.is_loopback
                    or str(address) == "255.255.255.255"
                ):
                    continue

            except ValueError:
                continue

            mac_address = self._normalize_mac(
                raw_mac
            )

            if mac_address is None:
                continue

            mac_addresses[str(address)] = mac_address

        return mac_addresses

    # ==================================================
    # ENHANCED DEVICE IDENTIFICATION
    # ==================================================

    def _identify_device(
        self,
        *,
        device: Device,
        network_info: NetworkInfo,
        mac_addresses: dict[str, str],
        local_network,
    ) -> Device:
        """Enrich a discovered device with available
        identity information without guessing its type.

        Vendor information is obtained from the offline
        IEEE MAC address assignment database.
        """

        address = IPv4Address(
            device.ip_address
        )

        is_local_device = (
            device.ip_address
            == network_info.local_ip
        )

        is_gateway = (
            device.ip_address
            in network_info.gateway_addresses
        )

        hostname = device.hostname

        # Identify the computer running UGNAY.

        if is_local_device:

            mac_address = network_info.mac_address

            kind = "computer"

            identification_source = "Local adapter"

        # Identify the configured default gateway.

        elif is_gateway:

            mac_address = (
                mac_addresses.get(device.ip_address)
                if address in local_network
                else None
            )

            kind = "gateway"

            identification_source = "Adapter gateway"

        # Identify other responding network devices.

        else:

            mac_address = (
                mac_addresses.get(device.ip_address)
                if address in local_network
                else None
            )

            # Do not assume that a discovered device
            # is a phone, laptop, printer, or television.
            # Vendor information alone cannot establish
            # the actual device category.

            kind = "unknown"

            if hostname and mac_address:

                identification_source = (
                    "Reverse DNS and ARP cache"
                )

            elif mac_address:

                identification_source = "ARP cache"

            elif hostname:

                identification_source = "Reverse DNS"

            else:

                identification_source = "ICMP only"

        # ==================================================
        # OFFLINE VENDOR IDENTIFICATION
        # ==================================================

        mac_address = self._normalize_mac(mac_address)

        vendor = None

        locally_administered = (
            self._is_locally_administered(
                mac_address
            )
        )

        if mac_address is not None:

            try:

                identity = identify_mac(
                    mac_address
                )

                mac_address = identity["mac_address"]

                vendor = identity["vendor"]

                locally_administered = (
                    identity["is_locally_administered"]
                )

            except Exception:

                # Vendor lookup is optional enrichment.
                # A lookup failure must not invalidate
                # a successful ICMP network scan.

                LOGGER.exception(
                    "Vendor identification failed for device %s",
                    device.ip_address,
                )

                vendor = None

            if vendor:

                identification_source = (
                    f"{identification_source} + IEEE vendor registry"
                )

        # Preserve existing device information while
        # adding the newly identified metadata.

        return replace(
            device,
            hostname=hostname,
            kind=kind,
            mac_address=mac_address,
            vendor=vendor,
            is_local_device=is_local_device,
            is_gateway=is_gateway,
            is_locally_administered=locally_administered,
            identification_source=identification_source,
        )

    # ==================================================
    # NATIVE WINDOWS ICMP PROBE
    # ==================================================

    def _probe_host(self, ip_address: str) -> bool:
        """Send one ICMP echo. Only IPStatus.Success
        from the target counts as a response.
        """

        address = str(
            IPv4Address(ip_address)
        )

        if sys.platform != "win32":
            raise NetworkScanError(
                "Device discovery currently supports Windows only."
            )

        for attempt in range(2):

            try:

                completed = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-X",
                        "utf8",
                        str(_PROBE_HELPER),
                    ],
                    input=json.dumps({
                        "IPAddress": address,
                        "TimeoutMs": self.icmp_timeout_ms,
                    }),
                    capture_output=True,
                    encoding="utf-8",
                    check=True,
                    timeout=self.process_timeout,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )

                break

            except subprocess.TimeoutExpired as error:

                if attempt:

                    raise NetworkScanError(
                        f"The ICMP probe helper for {address} "
                        f"exceeded {self.process_timeout:g}s "
                        "on both attempts. Check local system "
                        "load or application restrictions."
                    ) from error

            except subprocess.CalledProcessError as error:

                detail = (
                    error.stderr or ""
                ).strip().splitlines()

                message = (
                    f"Windows could not execute "
                    f"the ICMP probe for {address}"
                )

                if detail:
                    message += f": {detail[0]}"

                raise NetworkScanError(
                    message
                ) from error

            except (OSError, UnicodeError) as error:

                raise NetworkScanError(
                    f"Could not run the ICMP probe "
                    f"for {address}: {error}"
                ) from error

        try:

            reply = json.loads(
                completed.stdout
            )

            if (
                not isinstance(reply, dict)
                or type(reply.get("Status")) is not int
            ):

                raise ValueError(
                    "Missing ICMP status"
                )

            if (
                reply["Status"]
                in _ICMP_NO_RESPONSE_STATUSES
            ):

                return False

            if reply["Status"] != 0:

                raise NetworkScanError(
                    f"The ICMP backend failed for {address} "
                    f"(Windows status {reply['Status']})."
                )

            return (
                IPv4Address(reply["Address"])
                == IPv4Address(address)
            )

        except (
            KeyError,
            TypeError,
            ValueError,
        ) as error:

            raise NetworkScanError(
                f"The ICMP probe for {address} "
                "returned invalid response data."
            ) from error

    # ==================================================
    # REVERSE HOSTNAME RESOLUTION
    # ==================================================

    def _resolve_hostname(
        self,
        ip_address: str,
    ) -> str | None:
        """Best-effort reverse lookup with a killable
        process and a hard timeout.
        """

        address = str(
            IPv4Address(ip_address)
        )

        try:

            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    _HOSTNAME_QUERY,
                    address,
                ],
                capture_output=True,
                encoding="utf-8",
                check=True,
                timeout=self.hostname_timeout,
                creationflags=getattr(
                    subprocess,
                    "CREATE_NO_WINDOW",
                    0,
                ),
            )

            hostname = json.loads(
                completed.stdout
            )

        except (
            OSError,
            subprocess.SubprocessError,
            ValueError,
            TypeError,
        ):

            return None

        if (
            isinstance(hostname, str)
            and hostname.strip()
            and hostname.strip() != address
        ):

            return hostname.strip()

        return None