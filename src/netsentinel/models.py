"""Immutable data types shared across NetSentinel modules."""

import errno
import ipaddress
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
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
        # Only an exact int is an error code: a bool, an IntEnum or another
        # int subclass from an unusual exception is recorded as no code, so
        # reports never carry anything but an integer or null (F-07).
        return cls(
            type_name=type(exc).__name__,
            message=message or type(exc).__name__,
            errno=errno_value if type(errno_value) is int else None,
            winerror=winerror_value if type(winerror_value) is int else None,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "type": self.type_name,
            "message": self.message,
            "errno": self.errno,
            "winerror": self.winerror,
        }


class ErrorCategory(StrEnum):
    """The cause of an error, as far as its codes or type show it.

    Derived from the error information already recorded (never stored, never
    from the message text, which the operating system may translate). An
    error whose codes are missing, unknown or contradictory is ``OTHER``.
    """

    RESOLUTION_FAILED = "resolution_failed"
    RESOLUTION_TIMEOUT = "resolution_timeout"
    RESOLUTION_CAPACITY = "resolution_capacity"
    PERMISSION_DENIED = "permission_denied"
    LOCAL_RESOURCES = "local_resources"
    ADDRESS_UNAVAILABLE = "address_unavailable"
    HOST_UNREACHABLE = "host_unreachable"
    NETWORK_UNREACHABLE = "network_unreachable"
    CONNECTION_REFUSED = "connection_refused"
    CONNECTION_RESET = "connection_reset"
    OTHER = "other"


# The categories a failed name lookup can have, in report order.
RESOLUTION_ERROR_CATEGORIES: Final = (
    ErrorCategory.RESOLUTION_FAILED,
    ErrorCategory.RESOLUTION_TIMEOUT,
    ErrorCategory.RESOLUTION_CAPACITY,
    ErrorCategory.OTHER,
)
# The categories a socket error (a probe's or a banner read's) can have.
SOCKET_ERROR_CATEGORIES: Final = (
    ErrorCategory.PERMISSION_DENIED,
    ErrorCategory.LOCAL_RESOURCES,
    ErrorCategory.ADDRESS_UNAVAILABLE,
    ErrorCategory.HOST_UNREACHABLE,
    ErrorCategory.NETWORK_UNREACHABLE,
    ErrorCategory.CONNECTION_REFUSED,
    ErrorCategory.CONNECTION_RESET,
    ErrorCategory.OTHER,
)

# Symbolic error names and their categories: the POSIX names, and the
# Winsock names that Python reports on Windows. A name not listed here
# (a timeout, EADDRINUSE, EINVAL, ...) is OTHER.
_ERROR_NAMES: Final[Mapping[str, ErrorCategory]] = MappingProxyType(
    {
        "EACCES": ErrorCategory.PERMISSION_DENIED,
        "EPERM": ErrorCategory.PERMISSION_DENIED,
        "WSAEACCES": ErrorCategory.PERMISSION_DENIED,
        "EMFILE": ErrorCategory.LOCAL_RESOURCES,
        "ENFILE": ErrorCategory.LOCAL_RESOURCES,
        "ENOBUFS": ErrorCategory.LOCAL_RESOURCES,
        "ENOMEM": ErrorCategory.LOCAL_RESOURCES,
        "WSAEMFILE": ErrorCategory.LOCAL_RESOURCES,
        "WSAENOBUFS": ErrorCategory.LOCAL_RESOURCES,
        "EADDRNOTAVAIL": ErrorCategory.ADDRESS_UNAVAILABLE,
        "EAFNOSUPPORT": ErrorCategory.ADDRESS_UNAVAILABLE,
        "WSAEADDRNOTAVAIL": ErrorCategory.ADDRESS_UNAVAILABLE,
        "WSAEAFNOSUPPORT": ErrorCategory.ADDRESS_UNAVAILABLE,
        "EHOSTUNREACH": ErrorCategory.HOST_UNREACHABLE,
        "EHOSTDOWN": ErrorCategory.HOST_UNREACHABLE,
        "WSAEHOSTUNREACH": ErrorCategory.HOST_UNREACHABLE,
        "WSAEHOSTDOWN": ErrorCategory.HOST_UNREACHABLE,
        "ENETUNREACH": ErrorCategory.NETWORK_UNREACHABLE,
        "ENETDOWN": ErrorCategory.NETWORK_UNREACHABLE,
        "WSAENETUNREACH": ErrorCategory.NETWORK_UNREACHABLE,
        "WSAENETDOWN": ErrorCategory.NETWORK_UNREACHABLE,
        "ECONNREFUSED": ErrorCategory.CONNECTION_REFUSED,
        "WSAECONNREFUSED": ErrorCategory.CONNECTION_REFUSED,
        "ECONNRESET": ErrorCategory.CONNECTION_RESET,
        "ECONNABORTED": ErrorCategory.CONNECTION_RESET,
        "WSAECONNRESET": ErrorCategory.CONNECTION_RESET,
        "WSAECONNABORTED": ErrorCategory.CONNECTION_RESET,
    }
)

# Windows error numbers (``winerror``) are the same on every Windows
# version, so they are listed here explicitly (Microsoft's Winsock error
# codes). Only Windows sets ``winerror``.
_WINSOCK_CODES: Final[Mapping[int, str]] = MappingProxyType(
    {
        10013: "WSAEACCES",
        10024: "WSAEMFILE",
        10047: "WSAEAFNOSUPPORT",
        10049: "WSAEADDRNOTAVAIL",
        10050: "WSAENETDOWN",
        10051: "WSAENETUNREACH",
        10053: "WSAECONNABORTED",
        10054: "WSAECONNRESET",
        10055: "WSAENOBUFS",
        10061: "WSAECONNREFUSED",
        10064: "WSAEHOSTDOWN",
        10065: "WSAEHOSTUNREACH",
    }
)

# NetSentinel's own lookup errors (``netsentinel.errors``), by class name.
_RESOLUTION_TYPES: Final[Mapping[str, ErrorCategory]] = MappingProxyType(
    {
        "ResolutionError": ErrorCategory.RESOLUTION_FAILED,
        "ResolutionTimeout": ErrorCategory.RESOLUTION_TIMEOUT,
        "ResolutionCapacityError": ErrorCategory.RESOLUTION_CAPACITY,
    }
)


def _code_category(value: object, names: Mapping[int, str]) -> ErrorCategory | None:
    """The category of one error code, or ``None`` if it is missing or unknown."""
    if type(value) is not int:
        return None
    name = names.get(value)
    return None if name is None else _ERROR_NAMES.get(name)


def socket_error_category(
    error: ErrorInfo, errno_names: Mapping[int, str] = errno.errorcode
) -> ErrorCategory:
    """The category of a socket error, from its ``errno`` and ``winerror``.

    ``errno`` numbers differ between systems (no route to host is 113 on
    Linux, 65 on macOS and 10065 on Windows), so ``errno`` is read through
    the running system's own table of names (``errno.errorcode``; tests pass
    another system's table). ``winerror`` is read through the fixed Winsock
    table. If the two codes give different categories, or neither is
    known, the result is ``OTHER``. The type name and message are not used.
    """
    from_errno = _code_category(error.errno, errno_names)
    from_winerror = _code_category(error.winerror, _WINSOCK_CODES)
    if from_errno is None:
        return from_winerror or ErrorCategory.OTHER
    if from_winerror is None or from_winerror is from_errno:
        return from_errno
    return ErrorCategory.OTHER


def resolution_error_category(error: ErrorInfo) -> ErrorCategory:
    """The category of a failed lookup, from NetSentinel's own error class name."""
    name = error.type_name
    if type(name) is not str:
        return ErrorCategory.OTHER
    return _RESOLUTION_TYPES.get(name, ErrorCategory.OTHER)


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

    @property
    def error_category(self) -> ErrorCategory | None:
        """The category of ``error`` (see ``socket_error_category``), or ``None``."""
        return None if self.error is None else socket_error_category(self.error)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Result of one probe, or of a target that could not be resolved.

    ``service`` is the conventional service name for an OPEN port's number
    (see ``netsentinel.known_ports``), or ``None``. It is inferred from the
    port number alone; nothing confirms which application is listening.

    ``banner`` is what banner collection found for an OPEN port, or ``None``
    when it was not requested. A banner is data the peer sent; it is not
    verified and never changes ``status`` or ``service``.

    ``error_category`` is derived from ``status`` and ``error``; it is never
    stored.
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

    @property
    def error_category(self) -> ErrorCategory | None:
        """The category of this result's error.

        An UNRESOLVED result has a lookup category and an ERROR result a
        socket category; either is ``OTHER`` if its error information is
        missing. Any other result has a category only if it carries error
        information (NetSentinel never attaches any), and otherwise ``None``.
        """
        if self.error is not None:
            return self._category(self.error)
        if self.status in (ScanStatus.UNRESOLVED, ScanStatus.ERROR):
            return ErrorCategory.OTHER
        return None

    def _category(self, error: ErrorInfo) -> ErrorCategory:
        if self.status is ScanStatus.UNRESOLVED:
            return resolution_error_category(error)
        return socket_error_category(error)

    def to_dict(self) -> dict[str, object]:
        banner = self.banner
        return {
            "target": self.target,
            "address": self.address,
            "port": self.port,
            "status": str(self.status),
            "elapsed_ms": None if self.elapsed_ms is None else round(self.elapsed_ms, 3),
            "error": (
                None if self.error is None else _error_dict(self.error, self._category(self.error))
            ),
            "service": self.service,
            "service_basis": None if self.service is None else SERVICE_BASIS_PORT,
            "banner_status": self.banner_status,
            "banner": None if banner is None or not banner.data else banner.text,
            "banner_bytes": None if banner is None else len(banner.data),
            "banner_truncated": None if banner is None else banner.truncated,
            "banner_error": (
                None
                if banner is None or banner.error is None
                else _error_dict(banner.error, socket_error_category(banner.error))
            ),
        }


def _error_dict(error: ErrorInfo, category: ErrorCategory) -> dict[str, object]:
    """An error's JSON object: its recorded fields, then the derived category."""
    return {**error.to_dict(), "category": str(category)}


@dataclass(frozen=True, slots=True)
class SkippedAddress:
    """A network or broadcast address left out of an IPv4 CIDR range."""

    target: str
    address: str
    reason: str  # "network" or "broadcast"


class HostClassification(StrEnum):
    """What the TCP results of one scanned address show (``--discover``).

    Derived only from the probes already run; no probe is ever added for it.
    None of these says what the host is or whether it is up: a firewall,
    proxy or other middlebox can answer for an address, and silence can
    mean filtering just as well as no host.
    """

    TCP_RESPONSIVE = "tcp_responsive"  # at least one connection was accepted
    TCP_RESPONSE_OBSERVED = "tcp_response_observed"  # refused, never accepted
    NO_RESPONSE_OBSERVED = "no_response_observed"  # every planned port timed out
    INCONCLUSIVE = "inconclusive"  # nothing seen, and the evidence is incomplete


class EvidenceGap(StrEnum):
    """Why the TCP evidence for one address is incomplete."""

    UNRESOLVED = "unresolved"  # the target had no address to probe
    PROBE_ERROR = "probe_error"  # a probe failed with a local or network error
    NOT_TESTED = "not_tested"  # a planned probe has no result (interrupted)


_MIN_PORT: Final = 1
_MAX_PORT: Final = 65535


def _check_count(name: str, value: object) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be an int")
    if value < 0:
        raise ValueError(f"{name} must not be negative")


@dataclass(frozen=True, slots=True)
class HostEvidence:
    """The raw TCP evidence for one scanned address of one target.

    The counts cover the planned ports of this address: each planned port is
    exactly one of open (listed in ``open_ports``), closed (refused),
    filtered (timed out), error, or not tested (no result because the scan
    was interrupted). An unresolved target has ``address`` ``None`` and every
    planned port not tested.

    ``classification`` and ``gaps`` are derived from these fields by fixed
    rules, so they can never disagree with the evidence:

    1. any open port: ``tcp_responsive``;
    2. otherwise any closed port: ``tcp_response_observed``;
    3. otherwise every planned port filtered: ``no_response_observed``;
    4. otherwise (errors, untested ports, no address): ``inconclusive``.

    Errors and untested ports are never counted as timeouts.
    """

    target: str
    address: str | None
    ports_planned: int
    open_ports: tuple[int, ...] = ()
    closed: int = 0
    filtered: int = 0
    errors: int = 0
    not_tested: int = 0

    def __post_init__(self) -> None:
        if type(self.target) is not str:
            raise TypeError("target must be a str")
        if self.address is not None and type(self.address) is not str:
            raise TypeError("address must be a str or None")
        for name in ("ports_planned", "closed", "filtered", "errors", "not_tested"):
            _check_count(name, getattr(self, name))
        if self.ports_planned < 1:
            raise ValueError("ports_planned must be at least 1")
        if type(self.open_ports) is not tuple:
            raise TypeError("open_ports must be a tuple")
        for port in self.open_ports:
            if type(port) is not int:
                raise TypeError("open_ports must hold ints")
            if not _MIN_PORT <= port <= _MAX_PORT:
                raise ValueError(f"open port {port} is outside {_MIN_PORT}-{_MAX_PORT}")
        if list(self.open_ports) != sorted(set(self.open_ports)):
            raise ValueError("open_ports must be strictly ascending")
        accounted = len(self.open_ports) + self.closed + self.filtered + self.errors
        if accounted + self.not_tested != self.ports_planned:
            raise ValueError("the port counts must add up to ports_planned")
        if self.address is None and accounted:
            raise ValueError("an unresolved target cannot have probe results")

    @property
    def ports_tested(self) -> int:
        """Planned ports with a result (open, closed, filtered or error)."""
        return self.ports_planned - self.not_tested

    @property
    def gaps(self) -> tuple[EvidenceGap, ...]:
        """Why the evidence is incomplete, in a fixed order; empty if complete."""
        if self.address is None:
            return (EvidenceGap.UNRESOLVED,)
        gaps: list[EvidenceGap] = []
        if self.errors:
            gaps.append(EvidenceGap.PROBE_ERROR)
        if self.not_tested:
            gaps.append(EvidenceGap.NOT_TESTED)
        return tuple(gaps)

    @property
    def classification(self) -> HostClassification:
        """The classification rules in the class docstring, in that order."""
        if self.open_ports:
            return HostClassification.TCP_RESPONSIVE
        if self.closed:
            return HostClassification.TCP_RESPONSE_OBSERVED
        if self.filtered == self.ports_planned:
            return HostClassification.NO_RESPONSE_OBSERVED
        return HostClassification.INCONCLUSIVE

    def to_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "address": self.address,
            "classification": str(self.classification),
            "ports_planned": self.ports_planned,
            "ports_tested": self.ports_tested,
            "open": len(self.open_ports),
            "closed": self.closed,
            "filtered": self.filtered,
            "error": self.errors,
            "not_tested": self.not_tested,
            "open_ports": list(self.open_ports),
            "complete": not self.gaps,
            "gaps": [str(gap) for gap in self.gaps],
        }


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

    ``hosts`` is the host-level TCP evidence, one entry per planned address
    (and per unresolved target) in plan order, when host discovery was
    requested; otherwise ``None``. It is derived from ``results`` and the
    scan plan only.
    """

    started_at: datetime
    finished_at: datetime
    results: tuple[ScanResult, ...]
    interrupted: bool = False
    skipped: tuple[SkippedAddress, ...] = ()
    banner_interrupted: bool = False
    profile: str | None = None
    hosts: tuple[HostEvidence, ...] | None = None

    def counts(self) -> dict[ScanStatus, int]:
        totals = dict.fromkeys(ScanStatus, 0)
        for result in self.results:
            totals[result.status] += 1
        return totals
