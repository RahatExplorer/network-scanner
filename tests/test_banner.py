"""Tests for ``_banner.grab_banner``: one bounded, read-only banner connection.

Every socket here is a strict scripted fake: it has only ``settimeout``,
``connect``, ``recv`` and closing, and any other attribute (``send``,
``sendall``, ``shutdown``, ``setsockopt``, ...) fails the test. Time is a
manual clock that a read advances by its scripted delay, and a read that
would wait longer than the socket's timeout raises ``TimeoutError`` after
advancing the clock by exactly that timeout, like a real socket.
"""

import ipaddress
import logging
from typing import Any

import pytest

from netsentinel import _banner
from netsentinel._ratelimit import _StartGate, new_gate
from netsentinel.config import BANNER_MAX_BYTES, BANNER_READ_SECONDS
from netsentinel.models import BannerInfo, BannerStatus, ResolvedAddress
from netsentinel.resolver import resolve_literal

CONNECT_TIMEOUT = 3.0
V4 = resolve_literal(ipaddress.ip_address("127.0.0.1"))
V6 = resolve_literal(ipaddress.ip_address("::1"))


class ManualClock:
    def __init__(self, start: float = 50.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class StrictSocket:
    """A socket that follows a script; see the module docstring."""

    def __init__(self, factory: "Script", family: int, type_: int) -> None:
        self.factory = factory
        self.family = family
        self.type = type_
        self.timeout: float | None = None
        self.timeouts: list[float] = []
        self.connected_to: tuple[Any, ...] | None = None
        self.recv_sizes: list[int] = []
        self.closed = False
        self.replies = list(factory.replies)

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"banner collection used socket.{name}")

    def settimeout(self, value: float) -> None:
        assert not self.closed
        self.timeout = value
        self.timeouts.append(value)

    def connect(self, address: tuple[Any, ...]) -> None:
        assert not self.closed
        self.connected_to = address
        if self.factory.connect_error is not None:
            raise self.factory.connect_error

    def recv(self, size: int) -> bytes:
        assert self.connected_to is not None, "recv before connect"
        assert not self.closed, "recv after close"
        assert self.timeout is not None
        assert 0 < self.timeout <= BANNER_READ_SECONDS
        assert 0 < size <= BANNER_MAX_BYTES
        self.recv_sizes.append(size)
        clock = self.factory.clock
        if not self.replies:  # silence: wait out the timeout
            clock.now += self.timeout
            raise TimeoutError("timed out")
        delay, reply, *after = self.replies[0]
        if delay >= self.timeout:
            clock.now += self.timeout
            self.replies[0] = (delay - self.timeout, reply, *after)
            raise TimeoutError("timed out")
        self.replies.pop(0)
        clock.now += delay
        if isinstance(reply, (type, BaseException)):
            raise reply
        if self.factory.honour_size and len(reply) > size:
            self.replies.insert(0, (0.0, reply[size:]))
            reply = reply[:size]
        clock.now += sum(after)  # time that passes after recv returned
        return bytes(reply)

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> "StrictSocket":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class Script:
    """Socket factory; each socket replays ``replies``.

    A reply is ``(delay, reply)`` or ``(delay, reply, after)``: ``after``
    seconds pass once ``recv`` has returned, before the reader runs again.
    """

    def __init__(
        self,
        replies: list[tuple[Any, ...]] | None = None,
        *,
        connect_error: BaseException | None = None,
        create_error: BaseException | None = None,
        honour_size: bool = True,
    ) -> None:
        self.replies = list(replies or [])
        self.connect_error = connect_error
        self.create_error = create_error
        self.honour_size = honour_size
        self.clock = ManualClock()
        self.sockets: list[StrictSocket] = []

    def __call__(self, family: int, type_: int) -> StrictSocket:
        if self.create_error is not None:
            raise self.create_error
        sock = StrictSocket(self, family, type_)
        self.sockets.append(sock)
        return sock

    @property
    def only(self) -> StrictSocket:
        assert len(self.sockets) == 1
        return self.sockets[0]


@pytest.fixture
def gate() -> _StartGate:
    return new_gate(100.0, None)  # the autouse fixture gives it virtual time


def _grab(
    script: Script, gate: _StartGate, address: ResolvedAddress = V4, port: int = 22
) -> BannerInfo | None:
    return _banner.grab_banner(
        address,
        port,
        timeout=CONNECT_TIMEOUT,
        gate=gate,
        socket_factory=script,
        clock=script.clock,
    )


def _received(data: bytes, *, truncated: bool = False) -> BannerInfo:
    return BannerInfo(BannerStatus.RECEIVED, data, truncated=truncated)


# --- what is kept -----------------------------------------------------------------


def test_one_line_banner_is_kept_exactly_including_crlf(gate: _StartGate) -> None:
    script = Script([(0.0, b"SSH-2.0-OpenSSH_9.6\r\n")])
    assert _grab(script, gate) == _received(b"SSH-2.0-OpenSSH_9.6\r\n")
    sock = script.only
    assert sock.connected_to == ("127.0.0.1", 22)
    assert sock.timeouts == [CONNECT_TIMEOUT, BANNER_READ_SECONDS]
    assert sock.recv_sizes == [BANNER_MAX_BYTES]
    assert sock.closed


def test_bytes_after_the_first_lf_are_discarded(gate: _StartGate) -> None:
    script = Script([(0.0, b"220 ready\r\n221 more\r\n"), (0.0, b"never read")])
    assert _grab(script, gate) == _received(b"220 ready\r\n")
    assert script.only.recv_sizes == [BANNER_MAX_BYTES]


def test_line_split_over_several_reads(gate: _StartGate) -> None:
    script = Script([(0.0, b"SSH-"), (0.1, b"2.0\r"), (0.1, b"\nextra")])
    assert _grab(script, gate) == _received(b"SSH-2.0\r\n")
    assert script.only.recv_sizes == [1024, 1020, 1016]


def test_lone_lf_is_a_banner(gate: _StartGate) -> None:
    assert _grab(Script([(0.0, b"\n")]), gate) == _received(b"\n")


def test_binary_greeting_is_kept_byte_for_byte(gate: _StartGate) -> None:
    greeting = bytes(range(10)) + bytes(range(11, 256))  # everything but LF
    script = Script([(0.0, greeting), (0.0, b"")])
    assert _grab(script, gate) == _received(greeting)


@pytest.mark.parametrize(
    ("size", "kept", "truncated"),
    [(1023, 1023, False), (1024, 1024, True), (1025, 1024, True), (5000, 1024, True)],
)
def test_byte_limit(gate: _StartGate, size: int, kept: int, truncated: bool) -> None:
    script = Script([(0.0, b"a" * size), (0.0, b"")])
    assert _grab(script, gate) == _received(b"a" * kept, truncated=truncated)
    assert all(size <= BANNER_MAX_BYTES for size in script.only.recv_sizes)


def test_reads_never_ask_for_more_than_the_bytes_left(gate: _StartGate) -> None:
    script = Script([(0.0, b"a" * 1000), (0.0, b"b" * 100)])
    assert _grab(script, gate) == _received(b"a" * 1000 + b"b" * 24, truncated=True)
    assert script.only.recv_sizes == [1024, 24]


def test_lf_as_the_last_allowed_byte_is_not_truncation(gate: _StartGate) -> None:
    data = b"a" * (BANNER_MAX_BYTES - 1) + b"\n"
    assert _grab(Script([(0.0, data + b"more")]), gate) == _received(data)


def test_a_read_returning_more_than_asked_is_cut_to_the_limit(gate: _StartGate) -> None:
    script = Script([(0.0, b"a" * 1000), (0.0, b"b" * 500)], honour_size=False)
    info = _grab(script, gate)
    assert info == _received(b"a" * 1000 + b"b" * 24, truncated=True)


def test_ipv6_banner_uses_the_planned_socket_address(gate: _StartGate) -> None:
    script = Script([(0.0, b"hello\n")])
    assert _grab(script, gate, V6, 2222) == _received(b"hello\n")
    assert script.only.connected_to == V6.sockaddr_for_port(2222)
    assert script.only.family == V6.family


# --- how a read ends without an LF --------------------------------------------------


def test_peer_closing_before_any_byte_is_no_data(gate: _StartGate) -> None:
    assert _grab(Script([(0.0, b"")]), gate) == BannerInfo(BannerStatus.NO_DATA)


def test_peer_closing_after_data_keeps_the_data(gate: _StartGate) -> None:
    script = Script([(0.0, b"partial"), (0.2, b"")])
    assert _grab(script, gate) == _received(b"partial")


def test_silence_for_the_whole_window_is_timeout(gate: _StartGate) -> None:
    script = Script()
    start = script.clock.now
    assert _grab(script, gate) == BannerInfo(BannerStatus.TIMEOUT)
    assert script.clock.now == start + BANNER_READ_SECONDS


def test_data_then_silence_is_received(gate: _StartGate) -> None:
    script = Script([(0.5, b"MySQL\x00\x0a")])  # LF inside binary data still ends it
    assert _grab(script, gate) == _received(b"MySQL\x00\n")
    script = Script([(0.5, b"no newline")])
    start = script.clock.now
    assert _grab(script, gate) == _received(b"no newline")
    assert script.clock.now == start + BANNER_READ_SECONDS


def test_one_deadline_for_the_whole_read(gate: _StartGate) -> None:
    script = Script([(0.5, b"a")] * 10)
    start = script.clock.now
    assert _grab(script, gate) == _received(b"aaa")
    assert script.clock.now == start + BANNER_READ_SECONDS
    assert script.only.timeouts == [CONNECT_TIMEOUT, 2.0, 1.5, 1.0, 0.5]


def test_last_moment_of_the_window_is_still_read(gate: _StartGate) -> None:
    script = Script([(1.0, b"a"), (0.999, b"b")])
    info = _grab(script, gate)
    assert info == _received(b"ab")
    assert script.only.recv_sizes == [1024, 1023, 1022]


def test_deadline_passing_between_reads_ends_the_read(gate: _StartGate) -> None:
    script = Script([(0.5, b"a", 1.5), (0.0, b"never")])
    assert _grab(script, gate) == _received(b"a")
    assert script.only.recv_sizes == [1024]


def test_reset_after_data_keeps_the_data(gate: _StartGate) -> None:
    script = Script([(0.0, b"abc"), (0.0, ConnectionResetError(104, "reset"))])
    assert _grab(script, gate) == _received(b"abc")


def test_reset_before_any_data_is_an_error(gate: _StartGate) -> None:
    info = _grab(Script([(0.0, ConnectionResetError(10054, "reset by peer"))]), gate)
    assert info is not None
    assert info.status is BannerStatus.ERROR
    assert info.error is not None
    assert (info.error.type_name, info.error.errno) == ("ConnectionResetError", 10054)


# --- the connection itself ----------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "type_name"),
    [
        (ConnectionRefusedError(111, "Connection refused"), "ConnectionRefusedError"),
        (TimeoutError("timed out"), "TimeoutError"),
        (OSError(113, "No route to host"), "OSError"),
    ],
)
def test_failed_connection_is_an_error_and_reads_nothing(
    gate: _StartGate, error: OSError, type_name: str
) -> None:
    script = Script([(0.0, b"never")], connect_error=error)
    info = _grab(script, gate)
    assert info is not None
    assert info.status is BannerStatus.ERROR
    assert info.error is not None
    assert info.error.type_name == type_name
    assert script.only.recv_sizes == []
    assert script.only.timeouts == [CONNECT_TIMEOUT]
    assert script.only.closed


def test_socket_creation_failure_is_an_error(gate: _StartGate) -> None:
    script = Script(create_error=OSError(24, "Too many open files"))
    info = _grab(script, gate)
    assert info is not None
    assert info.status is BannerStatus.ERROR
    assert info.error is not None
    assert info.error.errno == 24
    assert script.sockets == []


def test_cancelled_gate_creates_no_socket_and_returns_none(gate: _StartGate) -> None:
    gate.cancel()
    script = Script([(0.0, b"never\n")])
    assert _grab(script, gate) is None
    assert script.sockets == []


def test_each_read_takes_exactly_one_gate_ticket(gate: _StartGate) -> None:
    script = Script([(0.0, b"x\n")])
    _grab(script, gate)
    _grab(script, gate)
    assert gate.issue() == 2


@pytest.mark.parametrize("where", ["connect", "recv"])
def test_ctrl_c_closes_the_socket_and_propagates(gate: _StartGate, where: str) -> None:
    if where == "connect":
        script = Script(connect_error=KeyboardInterrupt())  # type: ignore[arg-type]
    else:
        script = Script([(0.0, b"partial"), (0.0, KeyboardInterrupt)])
    with pytest.raises(KeyboardInterrupt):
        _grab(script, gate)
    assert script.only.closed


def test_unexpected_exception_closes_the_socket_and_propagates(gate: _StartGate) -> None:
    script = Script([(0.0, RuntimeError("bug"))])
    with pytest.raises(RuntimeError, match="bug"):
        _grab(script, gate)
    assert script.only.closed


# --- nothing is sent, nothing is logged ------------------------------------------------


def test_the_strict_socket_refuses_every_sending_method() -> None:
    sock = Script()(V4.family, 1)
    for name in ("send", "sendall", "sendto", "sendmsg", "sendfile", "shutdown", "setsockopt"):
        with pytest.raises(AssertionError, match=f"socket.{name}"):
            getattr(sock, name)


def test_banner_content_is_never_logged(gate: _StartGate, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    _grab(Script([(0.0, b"SECRET-BANNER\r\n")]), gate)
    _grab(Script([(0.0, ConnectionResetError(104, "reset"))]), gate)
    assert caplog.records == []
