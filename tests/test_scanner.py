import errno
import ipaddress
import socket
from collections.abc import Callable
from typing import Any

import pytest

from netsentinel.models import ResolvedAddress, ScanStatus, Target
from netsentinel.scanner import classify_exception, probe_port, scan

V4 = ResolvedAddress(socket.AF_INET, ipaddress.IPv4Address("10.0.0.5"), ("10.0.0.5", 0))
V6 = ResolvedAddress(socket.AF_INET6, ipaddress.IPv6Address("fd00::5"), ("fd00::5", 0, 0, 0))


def _oserror_with_winerror(code: int) -> OSError:
    exc = OSError("socket error")
    exc.winerror = code  # type: ignore[attr-defined]
    return exc


# --- classification --------------------------------------------------------


@pytest.mark.parametrize(
    ("exc", "status"),
    [
        (ConnectionRefusedError(), ScanStatus.CLOSED),
        (ConnectionRefusedError(10061, "refused"), ScanStatus.CLOSED),
        (TimeoutError(), ScanStatus.FILTERED),
        (socket.timeout(), ScanStatus.FILTERED),  # noqa: UP041 - the old alias, on purpose
        (OSError(errno.ETIMEDOUT, "timed out"), ScanStatus.FILTERED),
        (_oserror_with_winerror(10060), ScanStatus.FILTERED),
        (ConnectionResetError(), ScanStatus.ERROR),
        (ConnectionAbortedError(), ScanStatus.ERROR),
        (PermissionError(13, "denied"), ScanStatus.ERROR),
        (OSError(errno.EHOSTUNREACH, "host unreachable"), ScanStatus.ERROR),
        (OSError(errno.ENETUNREACH, "network unreachable"), ScanStatus.ERROR),
        (_oserror_with_winerror(10065), ScanStatus.ERROR),
        (_oserror_with_winerror(10051), ScanStatus.ERROR),
        (_oserror_with_winerror(10013), ScanStatus.ERROR),
        (_oserror_with_winerror(10049), ScanStatus.ERROR),
        (OSError("generic"), ScanStatus.ERROR),
    ],
)
def test_classify_exception(exc: OSError, status: ScanStatus) -> None:
    assert classify_exception(exc)[0] is status


def _plain_oserror(code: int) -> OSError:
    """A plain OSError whose errno is ``code``, without Python's subclass mapping."""
    exc = OSError("socket error")
    exc.errno = code
    return exc


@pytest.mark.parametrize("posix_etimedout", [False, True])
def test_wsaetimedout_in_errno_is_filtered(
    monkeypatch: pytest.MonkeyPatch, posix_etimedout: bool
) -> None:
    """10060 (WSAETIMEDOUT) in ``errno`` is a timeout on every platform.

    In CPython on Windows, ``errno.ETIMEDOUT`` is the Winsock value 10060 (the
    Microsoft C runtime's own ETIMEDOUT is 138), so the first case alone would
    pass even without the explicit 10060 check. The second case simulates a
    platform where ``errno.ETIMEDOUT`` is not 10060 (110, as on Linux).
    """
    if posix_etimedout:
        monkeypatch.setattr(errno, "ETIMEDOUT", 110)
    exc = _plain_oserror(10060)
    assert type(exc) is OSError
    assert classify_exception(exc) == (ScanStatus.FILTERED, None)
    assert classify_exception(_plain_oserror(errno.ETIMEDOUT))[0] is ScanStatus.FILTERED


@pytest.mark.parametrize("code", [10051, 10065, 10013, 10049, 10054])
def test_other_windows_codes_in_errno_stay_errors(code: int) -> None:
    status, info = classify_exception(_plain_oserror(code))
    assert status is ScanStatus.ERROR
    assert info is not None
    assert info.errno == code


def test_errors_keep_codes_but_closed_and_filtered_do_not() -> None:
    status, info = classify_exception(OSError(errno.EHOSTUNREACH, "host unreachable"))
    assert status is ScanStatus.ERROR
    assert info is not None
    assert info.errno == errno.EHOSTUNREACH
    assert info.message == "host unreachable"
    assert classify_exception(ConnectionRefusedError())[1] is None
    assert classify_exception(TimeoutError())[1] is None


def test_winerror_kept_in_error_info() -> None:
    _status, info = classify_exception(_oserror_with_winerror(10065))
    assert info is not None
    assert info.winerror == 10065


# --- probe_port ------------------------------------------------------------


@pytest.mark.parametrize(
    ("outcome", "status"),
    [
        (None, ScanStatus.OPEN),
        (ConnectionRefusedError, ScanStatus.CLOSED),
        (TimeoutError, ScanStatus.FILTERED),
        (OSError(errno.EHOSTUNREACH, "unreachable"), ScanStatus.ERROR),
    ],
)
def test_probe_outcomes(
    fake_network: Callable[..., Any], outcome: Any, status: ScanStatus
) -> None:
    net = fake_network({("10.0.0.5", 80): outcome})
    result = probe_port("host.test", V4, 80, timeout=1.5, socket_factory=net)
    assert result.status is status
    assert result.target == "host.test"
    assert result.address == "10.0.0.5"
    assert result.port == 80
    (sock,) = net.sockets
    assert sock.timeout == 1.5
    assert sock.closed


def test_probe_connects_to_stored_ipv4_sockaddr(fake_network: Callable[..., Any]) -> None:
    net = fake_network()
    probe_port("t", V4, 8080, timeout=1, socket_factory=net)
    assert net.connects == [(socket.AF_INET, ("10.0.0.5", 8080))]
    assert net.sockets[0].type == socket.SOCK_STREAM


def test_probe_connects_to_stored_ipv6_sockaddr(fake_network: Callable[..., Any]) -> None:
    address = ResolvedAddress(
        socket.AF_INET6, ipaddress.IPv6Address("fd00::5"), ("fd00::5", 0, 9, 0)
    )
    net = fake_network()
    probe_port("t", address, 22, timeout=1, socket_factory=net)
    assert net.connects == [(socket.AF_INET6, ("fd00::5", 22, 9, 0))]


def test_socket_creation_failure_is_error(fake_network: Callable[..., Any]) -> None:
    net = fake_network(create_error=OSError(errno.EAFNOSUPPORT, "family not supported"))
    result = probe_port("t", V6, 80, timeout=1, socket_factory=net)
    assert result.status is ScanStatus.ERROR
    assert result.error is not None
    assert result.error.errno == errno.EAFNOSUPPORT


def test_elapsed_time_uses_injected_clock(
    fake_network: Callable[..., Any], fake_clock: Callable[..., Any]
) -> None:
    result = probe_port(
        "t", V4, 80, timeout=1, socket_factory=fake_network(), clock=fake_clock(step=0.5)
    )
    assert result.elapsed_ms == pytest.approx(500.0)


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit])
def test_interrupts_propagate_and_socket_is_closed(
    fake_network: Callable[..., Any], interrupt: type[BaseException]
) -> None:
    net = fake_network({("10.0.0.5", 80): interrupt})
    with pytest.raises(interrupt):
        probe_port("t", V4, 80, timeout=1, socket_factory=net)
    assert net.sockets[0].closed


def test_programming_errors_propagate(fake_network: Callable[..., Any]) -> None:
    net = fake_network({("10.0.0.5", 80): ValueError("bug")})
    with pytest.raises(ValueError, match="bug"):
        probe_port("t", V4, 80, timeout=1, socket_factory=net)
    assert net.sockets[0].closed


def test_default_socket_factory_resolved_at_call_time(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any]
) -> None:
    net = fake_network({("10.0.0.5", 80): None})
    monkeypatch.setattr(socket, "socket", net)
    assert probe_port("t", V4, 80, timeout=1).status is ScanStatus.OPEN
    assert len(net.sockets) == 1


# --- scan ------------------------------------------------------------------


def test_scan_is_sequential_in_target_address_port_order(
    fake_network: Callable[..., Any],
) -> None:
    net = fake_network({("10.0.0.5", 22): None})
    targets = [Target("a", (V4, V6)), Target("b", (V4,))]
    results = scan(targets, [22, 80], timeout=1, socket_factory=net)
    assert [(r.target, r.address, r.port) for r in results] == [
        ("a", "10.0.0.5", 22),
        ("a", "10.0.0.5", 80),
        ("a", "fd00::5", 22),
        ("a", "fd00::5", 80),
        ("b", "10.0.0.5", 22),
        ("b", "10.0.0.5", 80),
    ]
    assert [r.status for r in results][:2] == [ScanStatus.OPEN, ScanStatus.CLOSED]
    assert all(sock.closed for sock in net.sockets)


def test_scan_never_resolves_names(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any]
) -> None:
    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("scanner must not resolve names")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "gethostbyname", forbidden)
    results = scan([Target("host.test", (V4,))], [80], timeout=1, socket_factory=fake_network())
    assert len(results) == 1


def test_scan_with_no_targets_returns_nothing(fake_network: Callable[..., Any]) -> None:
    assert scan([], [80], timeout=1, socket_factory=fake_network()) == ()
