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

# Reported as the banner status of an OPEN result without banner information.
BANNER_NOT_REQUESTED: Final = "not_requested"


class BannerStatus(StrEnum):
    """Outcome of banner collection for one OPEN port."""

    RECEIVED = "received"  # at least one byte was read
    NO_DATA = "no_data"  # connected; the peer closed before sending anything
    TIMEOUT = "timeout"  # connected; the read deadline passed with nothing read
    ERROR = "error"  # the new connection failed, or failed before any byte
    SKIPPED = "skipped"  # not attempted: the connection limit was reached
    INTERRUPTED = "interrupted"  # not attempted or not finished: Ctrl+C


def escape_bytes(data: bytes) -> str:
    """Return ``data`` as printable ASCII, one escape per unprintable byte.

    Printable ASCII bytes stay as they are, ``\\`` becomes ``\\\\`` and every
    other byte becomes ``\\t``, ``\\n``, ``\\r`` or ``\\xNN``. Because the
    backslash is doubled, the original bytes can always be recovered. This is
    the same escaping the reports apply to text, for bytes read as Latin-1.
    """
    parts: list[str] = []
    for char in data.decode("latin-1"):
        if char == "\\":
            parts.append("\\\\")
        elif " " <= char <= "~":
            parts.append(char)
        else:
            parts.append(char.encode("unicode_escape").decode("ascii"))
    return "".join(parts)


@dataclass(frozen=True, slots=True)
class BannerInfo:
    """What one banner read found. ``data`` is untrusted bytes from the peer.

    ``data`` holds the exact bytes read (including any CR and the LF that
    ended the read) and is non-empty only for RECEIVED. ``truncated`` means
    reading stopped at the byte limit without an LF. ``error`` is set only
    for ERROR.
    """

    status: BannerStatus
    data: bytes = b""
    truncated: bool = False
    error: ErrorInfo | None = None

    def __post_init__(self) -> None:
        if type(self.status) is not BannerStatus:
            raise TypeError("status must be a BannerStatus")
        if type(self.data) is not bytes:
            raise TypeError("data must be bytes")
        if type(self.truncated) is not bool:
            raise TypeError("truncated must be a bool")
        if self.error is not None and type(self.error) is not ErrorInfo:
            raise TypeError("error must be an ErrorInfo or None")
        received = self.status is BannerStatus.RECEIVED
        if received != bool(self.data):
            raise ValueError("data must be non-empty exactly when the status is received")
        if self.truncated and not received:
            raise ValueError("only a received banner can be truncated")
        if (self.status is BannerStatus.ERROR) != (self.error is not None):
            raise ValueError("error must be set exactly when the status is error")

    @property
    def text(self) -> str:
        """``data`` escaped to printable ASCII (see ``escape_bytes``)."""
        return escape_bytes(self.data)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Result of one probe, or of a target that could not be resolved.

    ``service`` is the conventional service name for an OPEN port's number
    (see ``netsentinel.known_ports``), or ``None``. It is inferred from the
    port number alone; nothing confirms which application is listening.

    ``banner`` is what banner collection found for an OPEN port, or ``None``
    when it was not requested. A banner is data the peer sent; it is not
    verified and never changes ``status`` or ``service``.
    """

    target: str
    address: str | None
    port: int | None
    status: ScanStatus
    elapsed_ms: float | None = None
    error: ErrorInfo | None = None
    service: str | None = None
    banner: BannerInfo | None = None

    @property
    def banner_status(self) -> str | None:
        """The reported banner status: a ``BannerStatus`` value,
        ``"not_requested"`` for an OPEN result without banner information,
        or ``None`` for any other result without it."""
        if self.banner is not None:
            return self.banner.status.value
        if self.status is ScanStatus.OPEN:
            return BANNER_NOT_REQUESTED
        return None

    def to_dict(self) -> dict[str, object]:
        banner = self.banner
        return {
            "target": self.target,
            "address": self.address,
            "port": self.port,
            "status": str(self.status),
            "elapsed_ms": None if self.elapsed_ms is None else round(self.elapsed_ms, 3),
            "error": None if self.error is None else self.error.to_dict(),
            "service": self.service,
            "service_basis": None if self.service is None else SERVICE_BASIS_PORT,
            "banner_status": self.banner_status,
            "banner": None if banner is None or not banner.data else banner.text,
            "banner_bytes": None if banner is None else len(banner.data),
            "banner_truncated": None if banner is None else banner.truncated,
            "banner_error": (
                None if banner is None or banner.error is None else banner.error.to_dict()
            ),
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

    ``banner_interrupted`` means the run was interrupted during banner
    collection, after every port had been scanned: the port results are
    complete. It is only ever set together with ``interrupted``.

    ``profile`` is the name of the built-in scan profile whose ports were
    scanned, or ``None`` when the ports were given explicitly.
    """

    started_at: datetime
    finished_at: datetime
    results: tuple[ScanResult, ...]
    interrupted: bool = False
    skipped: tuple[SkippedAddress, ...] = ()
    banner_interrupted: bool = False
    profile: str | None = None

    def counts(self) -> dict[ScanStatus, int]:
        totals = dict.fromkeys(ScanStatus, 0)
        for result in self.results:
            totals[result.status] += 1
        return totals
