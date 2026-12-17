"""Immutable data types shared across NetSentinel modules."""

import ipaddress
import socket
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final, Self

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

IP_ADDRESS_TYPES = (ipaddress.IPv4Address, ipaddress.IPv6Address)


class ScanStatus(StrEnum):
    """Outcome of probing one TCP port on one address."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    ERROR = "error"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True, slots=True)
class HostName:
    """A syntactically valid, IDNA-encoded, lower-case hostname."""

    name: str

    def __str__(self) -> str:
        return self.name


type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

type TargetSpec = IPAddress | HostName | IPNetwork


@dataclass(frozen=True, slots=True)
class ErrorInfo:
    """Details of an operating-system error, kept for reporting."""

    type_name: str
    message: str
    errno: int | None = None
    winerror: int | None = None

    @classmethod
    def from_exception(cls, exc: BaseException) -> Self:
        errno_value = getattr(exc, "errno", None)
        winerror_value = getattr(exc, "winerror", None)
        strerror = getattr(exc, "strerror", None)
        message = strerror if isinstance(strerror, str) and strerror else str(exc)
        return cls(
            type_name=type(exc).__name__,
            message=message or type(exc).__name__,
            errno=errno_value if isinstance(errno_value, int) else None,
            winerror=winerror_value if isinstance(winerror_value, int) else None,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "type": self.type_name,
            "message": self.message,
            "errno": self.errno,
            "winerror": self.winerror,
        }


@dataclass(frozen=True, slots=True)
class ResolvedAddress:
    """One resolved address, with the socket address used to connect to it."""

    family: int
    ip: IPAddress
    sockaddr: tuple[str | int, ...]

    def __post_init__(self) -> None:
        if self.family == socket.AF_INET:
            if not isinstance(self.ip, ipaddress.IPv4Address) or len(self.sockaddr) != 2:
                raise ValueError("AF_INET requires an IPv4 address and a 2-tuple sockaddr")
        elif self.family == socket.AF_INET6:
            if not isinstance(self.ip, ipaddress.IPv6Address) or len(self.sockaddr) != 4:
                raise ValueError("AF_INET6 requires an IPv6 address and a 4-tuple sockaddr")
        else:
            raise ValueError(f"unsupported address family: {self.family!r}")

    @property
    def ip_text(self) -> str:
        return str(self.ip)

    def sockaddr_for_port(self, port: int) -> tuple[str | int, ...]:
        """Return the stored socket address with only the port replaced."""
        return (self.sockaddr[0], port, *self.sockaddr[2:])


@dataclass(frozen=True, slots=True)
class Target:
    """A user-supplied target and the addresses it resolved to."""

    label: str
    addresses: tuple[ResolvedAddress, ...]


# How ``ScanResult.service`` was obtained. Only port-number inference exists.
SERVICE_BASIS_PORT: Final = "port"


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Result of one probe, or of a target that could not be resolved.

    ``service`` is the conventional service name for an OPEN port's number
    (see ``netsentinel.known_ports``), or ``None``. It is inferred from the
    port number alone; nothing confirms which application is listening.
    """

    target: str
    address: str | None
    port: int | None
    status: ScanStatus
    elapsed_ms: float | None = None
    error: ErrorInfo | None = None
    service: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "address": self.address,
            "port": self.port,
            "status": str(self.status),
            "elapsed_ms": None if self.elapsed_ms is None else round(self.elapsed_ms, 3),
            "error": None if self.error is None else self.error.to_dict(),
            "service": self.service,
            "service_basis": None if self.service is None else SERVICE_BASIS_PORT,
        }


@dataclass(frozen=True, slots=True)
class SkippedAddress:
    """A network or broadcast address left out of an IPv4 CIDR range."""

    target: str
    address: str
    reason: str  # "network" or "broadcast"


@dataclass(frozen=True, slots=True)
class ScanSummary:
    """All results of one run, in target, address and port order.

    ``skipped`` lists the network and broadcast addresses left out of IPv4
    CIDR ranges. It is reported on stderr only, never in the report itself.
    """

    started_at: datetime
    finished_at: datetime
    results: tuple[ScanResult, ...]
    interrupted: bool = False
    skipped: tuple[SkippedAddress, ...] = ()

    def counts(self) -> dict[ScanStatus, int]:
        totals = dict.fromkeys(ScanStatus, 0)
        for result in self.results:
            totals[result.status] += 1
        return totals
