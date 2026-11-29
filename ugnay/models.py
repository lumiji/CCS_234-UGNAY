"""Shared contracts for the three members. No networking or calculations here."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class DeviceStatus(str, Enum):
    RESPONDING = "Responding"
    PACKET_LOSS = "Packet loss"
    UNREACHABLE = "Unreachable"
    NOT_TESTED = "Not tested"


@dataclass(frozen=True)
class NetworkInfo:
    local_ip: str
    subnet: str

    # Additional network identification metadata.
    interface_index: Optional[int] = None
    interface_alias: Optional[str] = None
    mac_address: Optional[str] = None
    gateway_addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class PingReply:
    sequence: int
    latency_ms: Optional[float]


@dataclass(frozen=True)
class PingResult:
    ip_address: str
    tested_at: datetime
    replies: tuple[PingReply, ...]
    average_latency_ms: Optional[float]
    maximum_latency_ms: Optional[float]
    packet_loss_percent: float
    status: DeviceStatus


@dataclass(frozen=True)
class Device:
    ip_address: str
    hostname: Optional[str] = None
    kind: str = "unknown"
    last_seen: Optional[datetime] = None
    result: Optional[PingResult] = None

    # Enhanced device identification.
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    is_local_device: bool = False
    is_gateway: bool = False
    is_locally_administered: Optional[bool] = None
    identification_source: Optional[str] = None

    @property
    def display_name(self) -> str:
        if self.is_local_device:
            return self.hostname or "This computer"

        if self.is_gateway:
            return self.hostname or "Default gateway"

        if self.hostname:
            return self.hostname

        if self.vendor:
            return f"{self.vendor} device"

        return "Unknown device"

    @property
    def status(self) -> DeviceStatus:
        return (
            self.result.status
            if self.result
            else DeviceStatus.NOT_TESTED
        )


@dataclass(frozen=True)
class DiscoveryResult:
    network: NetworkInfo
    scanned_at: datetime
    devices: tuple[Device, ...] = ()


@dataclass(frozen=True)
class Recommendation:
    title: str
    message: str
    severity: str = "info"


@dataclass(frozen=True)
class Report:
    report_id: str
    generated_at: datetime
    device_count: int
    average_latency_ms: Optional[float]
    packet_loss_percent: Optional[float]
    health: str
    text: str
    recommendations: tuple[Recommendation, ...] = field(
        default_factory=tuple
    )