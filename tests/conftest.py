"""Shared fixtures: a loopback-only network guard plus fake DNS, sockets and clocks.

No test in this suite needs the real network. The autouse guard turns any
attempt to reach a non-loopback address into a test failure.
"""

import ipaddress
import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

EAI_NONAME = getattr(socket, "EAI_NONAME", -2)


def _is_loopback(host: object) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(str(host).split("%", 1)[0]).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def block_external_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that tries to contact a non-loopback address."""
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_getaddrinfo = socket.getaddrinfo
    # Saved so the guard below can pass loopback calls through.
    real_create_connection = socket.create_connection  # noqa: TID251

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        if not _is_loopback(address[0]):
            raise AssertionError(f"test attempted a non-loopback connection to {address!r}")
        return real_connect(self, address)

    def guarded_connect_ex(self: socket.socket, address: Any) -> Any:
        if not _is_loopback(address[0]):
            raise AssertionError(f"test attempted a non-loopback connection to {address!r}")
        return real_connect_ex(self, address)

    def guarded_getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if not _is_loopback(host):
            raise AssertionError(f"test attempted a real DNS lookup for {host!r}")
        return real_getaddrinfo(host, *args, **kwargs)

    def guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        if not _is_loopback(address[0]):
            raise AssertionError(f"test attempted a non-loopback connection to {address!r}")
        return real_create_connection(address, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)


def addrinfo_entry(ip: str) -> tuple[Any, ...]:
    """Build one getaddrinfo() result tuple for an IP string."""
    address = ipaddress.ip_address(ip)
    if address.version == 4:
        return (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 0))
    return (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 0, 0, 0))


class Answers:
    """A sequence of DNS answers, one per call; the last answer repeats."""

    def __init__(self, *answers: Any) -> None:
        self._answers = list(answers)

    def next(self) -> Any:
        if len(self._answers) > 1:
            return self._answers.pop(0)
        return self._answers[0]


class FakeDNS:
    """Scripted stand-in for socket.getaddrinfo.

    Table values: a list of IP strings, an exception instance, a list of raw
    getaddrinfo tuples (``raw=True``), or an ``Answers`` sequence. Unknown
    hosts raise ``socket.gaierror``.
    """

    def __init__(self, table: dict[str, Any] | None = None, *, raw: bool = False) -> None:
        self.table = dict(table or {})
        self.raw = raw
        self.calls: list[tuple[Any, ...]] = []

    def __call__(  # noqa: PLR0917 - mirrors socket.getaddrinfo's signature
        self,
        host: str,
        port: Any,
        family: int = 0,
        type: int = 0,  # same name as in socket.getaddrinfo
        proto: int = 0,
        flags: int = 0,
    ) -> list[tuple[Any, ...]]:
        self.calls.append((host, port, family, type, proto))
        if host not in self.table:
            raise socket.gaierror(EAI_NONAME, "Name or service not known")
        answer = self.table[host]
        if isinstance(answer, Answers):
            answer = answer.next()
        if isinstance(answer, BaseException):
            raise answer
        entries = list(answer) if self.raw else [addrinfo_entry(ip) for ip in answer]
        if family not in (0, socket.AF_UNSPEC):
            entries = [entry for entry in entries if entry[0] == family]
        return entries

    @property
    def hosts(self) -> list[str]:
        return [call[0] for call in self.calls]


class FakeSocket:
    """Records how the scanner uses a socket; never touches the network."""

    def __init__(self, network: "FakeNetwork", family: int, type_: int) -> None:
        self.network = network
        self.family = family
        self.type = type_
        self.timeout: float | None = None
        self.connected_to: tuple[Any, ...] | None = None
        self.closed = False

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def connect(self, address: tuple[Any, ...]) -> None:
        self.connected_to = address
        self.network.connects.append((self.family, address))
        outcome = self.network.outcome_for(address)
        if outcome is not None:
            raise outcome

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> "FakeSocket":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class FakeNetwork:
    """Socket factory whose connect outcomes are scripted per (ip, port).

    An outcome is ``None`` (open), an exception instance or an exception class.
    The default outcome is a refused connection (closed).
    """

    def __init__(
        self,
        outcomes: dict[tuple[str, int], Any] | None = None,
        *,
        default: Any = ConnectionRefusedError,
        create_error: BaseException | None = None,
    ) -> None:
        self.outcomes = dict(outcomes or {})
        self.default = default
        self.create_error = create_error
        self.sockets: list[FakeSocket] = []
        self.connects: list[tuple[int, tuple[Any, ...]]] = []

    def __call__(self, family: int, type_: int) -> FakeSocket:
        if self.create_error is not None:
            raise self.create_error
        sock = FakeSocket(self, family, type_)
        self.sockets.append(sock)
        return sock

    def outcome_for(self, address: tuple[Any, ...]) -> BaseException | None:
        outcome = self.outcomes.get((address[0], address[1]), self.default)
        if isinstance(outcome, type):
            return outcome()
        return outcome

    @property
    def endpoints(self) -> list[tuple[Any, Any]]:
        return [(address[0], address[1]) for _family, address in self.connects]


class FakeClock:
    """Monotonic clock that advances by ``step`` seconds on every call."""

    def __init__(self, start: float = 100.0, step: float = 0.25) -> None:
        self.value = start
        self.step = step

    def __call__(self) -> float:
        current = self.value
        self.value += self.step
        return current


@pytest.fixture
def fake_dns() -> Callable[..., FakeDNS]:
    return FakeDNS


@pytest.fixture
def answers() -> type[Answers]:
    return Answers


@pytest.fixture
def fake_network() -> Callable[..., FakeNetwork]:
    return FakeNetwork


@pytest.fixture
def fake_clock() -> Callable[..., FakeClock]:
    return FakeClock


@pytest.fixture
def make_addrinfo() -> Callable[[str], tuple[Any, ...]]:
    return addrinfo_entry


@pytest.fixture
def fixed_now() -> Callable[[], datetime]:
    """A wall clock returning 2026-01-01T00:00:00Z, then one second later each call."""
    moments = [datetime(2026, 1, 1, tzinfo=UTC)]

    def now() -> datetime:
        current = moments[-1]
        moments.append(current + timedelta(seconds=1))
        return current

    return now
