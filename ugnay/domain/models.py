
"""
Shared data contracts used by the three UGNAY team members.

This module defines the common data structures exchanged between
the application's components, such as device discovery, network
testing, and report generation.

It contains data definitions only; no networking operations or
calculations are performed here.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class DeviceStatus(str, Enum):
    """Defines the possible network connection states of a device."""

    RESPONDING = "Responding"      # Device successfully responds to ping requests.
    PACKET_LOSS = "Packet loss"    # Device responds, but some ping requests time out.
    UNREACHABLE = "Unreachable"    # Device does not respond to ping requests.
    NOT_TESTED = "Not tested"      # Device has been discovered but not tested yet.


@dataclass(frozen=True)
class NetworkInfo:
    """
    Stores information about the local network.

    Attributes:
        local_ip: IP address assigned to the local computer.
        subnet: Subnet address or network range used to identify
                devices within the same local network.
    """
    local_ip: str
    subnet: str
    gateway_addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class PingReply:
    """
    Represents the response to an individual ping request.

    Attributes:
        sequence: The sequence number of the ping request.
        latency_ms: Response time in milliseconds.
    """
    sequence: int
    latency_ms: Optional[float]


@dataclass(frozen=True)
class PingResult:
    """
    Stores the complete results of testing a device's connectivity.

    Attributes:
        ip_address: IP address of the tested device.
        tested_at: Date and time when the ping test was performed.
        replies: Individual responses received from ping requests.
        average_latency_ms: Average response time in milliseconds.
        maximum_latency_ms: Highest recorded response time in milliseconds.
        packet_loss_percent: Percentage of ping requests that timed out.
        status: Overall connectivity status based on the test results.
    """
    ip_address: str
    tested_at: datetime
    replies: tuple[PingReply, ...]
    average_latency_ms: Optional[float]
    maximum_latency_ms: Optional[float]
    packet_loss_percent: float
    status: DeviceStatus


@dataclass(frozen=True)
class Device:
    """
    Represents a device discovered within the local network.

    Attributes:
        ip_address: Unique IP address identifying the device.
        hostname: Device's network name, if successfully identified.
        kind: General classification of the discovered device.
        last_seen: Date and time when the device was last detected.
        result: Most recent ping test result, if available.
    """
    ip_address: str
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    kind: str = "unknown"
    last_seen: Optional[datetime] = None
    result: Optional[PingResult] = None
    vendor: Optional[str] = None
    is_locally_administered: Optional[bool] = None
    identification_source: Optional[str] = None
    is_local_device: bool = False
    is_gateway: bool = False

    @property
    def display_name(self) -> str:
        """Returns the hostname or a fallback label if unavailable."""
        return self.hostname or "Hostname unavailable"

    @property
    def status(self) -> DeviceStatus:
        """Returns the device's latest status or NOT_TESTED if no ping result exists."""
        return self.result.status if self.result else DeviceStatus.NOT_TESTED


@dataclass(frozen=True)
class DiscoveryResult:
    """
    Contains the results of scanning the local network.

    Attributes:
        network: Network information associated with the scan.
        scanned_at: Date and time when the network scan was completed.
        devices: Collection of devices discovered during the scan.
    """
    network: NetworkInfo
    scanned_at: datetime
    devices: tuple[Device, ...] = ()


@dataclass(frozen=True)
class Recommendation:
    """
    Represents a system-generated recommendation based on network conditions.

    Attributes:
        title: Short heading describing the recommendation.
        message: Detailed explanation or suggested action for the user.
        severity: Classification of the recommendation's importance.
                  Possible values include info, success, warning, and error.
    """
    title: str
    message: str
    severity: str = "info"


@dataclass(frozen=True)
class Report:
    """
    Stores the summarized results of a network health report.

    Attributes:
        report_id: Unique identifier assigned to the generated report.
        generated_at: Date and time when the report was created.
        device_count: Total number of devices included in the report.
        average_latency_ms: Overall average network response time, if available.
        packet_loss_percent: Overall packet loss percentage, if available.
        health: General network health classification.
        text: Formatted textual summary of the network assessment.
        recommendations: Collection of recommendations associated with the report.
    """
    report_id: str
    generated_at: datetime
    device_count: int
    average_latency_ms: Optional[float]
    packet_loss_percent: Optional[float]
    health: str
    text: str
    recommendations: tuple[Recommendation, ...] = field(default_factory=tuple)
