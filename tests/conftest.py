"""Shared fixtures: a loopback-only network guard plus fake DNS, sockets and clocks.

No test in this suite needs the real network. The autouse guard turns any
attempt to reach a non-loopback address into a test failure.

A second autouse fixture gives the rate limiter virtual time in every test
not marked ``loopback``: the real gate and the real single-worker pacer still
run, but their waits advance a ``VirtualTime`` instead of sleeping.
"""

import ipaddress
import socket
import threading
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
    """Records how the scanner uses a socket; never touches the network.

    Only ``settimeout``, ``connect``, ``recv`` and closing exist. Using any
    other socket attribute (``send``, ``sendall``, ``shutdown``,
    ``setsockopt``, ...) fails the test, so a fake-socket test also proves
    that nothing was sent.
    """

    def __init__(self, network: "FakeNetwork", family: int, type_: int) -> None:
        self.network = network
        self.family = family
        self.type = type_
        self.timeout: float | None = None
        self.timeouts: list[float] = []
        self.connected_to: tuple[Any, ...] | None = None
        self.closed = False
        self.replies: list[Any] = []
        self.recv_sizes: list[int] = []

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"the scanner used socket.{name}")

    def settimeout(self, value: float) -> None:
        self.timeout = value
        self.timeouts.append(value)

    def connect(self, address: tuple[Any, ...]) -> None:
        self.connected_to = address
        self.network.connects.append((self.family, address))
        outcome = self.network.outcome_for(address)
        self.replies = self.network.replies_for(address)
        if outcome is not None:
            raise outcome

    def recv(self, size: int) -> bytes:
        """Return the next scripted reply (bytes, or an exception to raise).

        A reply longer than ``size`` is split, like a real stream. With no
        reply left, the read times out.
        """
        assert self.connected_to is not None, "recv before connect"
        assert not self.closed, "recv after close"
        self.recv_sizes.append(size)
        self.network.recvs.append(((self.connected_to[0], self.connected_to[1]), size))
        if not self.replies:
            raise TimeoutError("timed out")
        reply = self.replies.pop(0)
        if isinstance(reply, (type, BaseException)):
            raise reply
        if len(reply) > size:
            self.replies.insert(0, reply[size:])
            reply = reply[:size]
        return bytes(reply)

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

    ``replies`` scripts what ``recv`` returns on every connection to an
    endpoint (see ``FakeSocket.recv``); without a script a read times out.
    ``later`` gives the outcome of the second and later connections to an
    endpoint, e.g. a port that closed between the scan and banner reading.
    """

    def __init__(
        self,
        outcomes: dict[tuple[str, int], Any] | None = None,
        *,
        default: Any = ConnectionRefusedError,
        create_error: BaseException | None = None,
        replies: dict[tuple[str, int], list[Any]] | None = None,
        later: dict[tuple[str, int], Any] | None = None,
    ) -> None:
        self.outcomes = dict(outcomes or {})
        self.default = default
        self.create_error = create_error
        self.replies = dict(replies or {})
        self.later = dict(later or {})
        self.sockets: list[FakeSocket] = []
        self.connects: list[tuple[int, tuple[Any, ...]]] = []
        self.recvs: list[tuple[tuple[Any, Any], int]] = []

    def __call__(self, family: int, type_: int) -> FakeSocket:
        if self.create_error is not None:
            raise self.create_error
        sock = FakeSocket(self, family, type_)
        self.sockets.append(sock)
        return sock

    def outcome_for(self, address: tuple[Any, ...]) -> BaseException | None:
        endpoint = (address[0], address[1])
        outcome = self.outcomes.get(endpoint, self.default)
        if endpoint in self.later and self.endpoints.count(endpoint) > 1:
            outcome = self.later[endpoint]
        if isinstance(outcome, type):
            return outcome()
        return outcome

    def replies_for(self, address: tuple[Any, ...]) -> list[Any]:
        return list(self.replies.get((address[0], address[1]), []))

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


# --- rate-limiter time -------------------------------------------------------

# Real seconds a test may block on a thread hand-off before it fails. It only
# turns a hang into a failure; it never decides an outcome.
REAL_LIMIT = 10.0


class Waiter:
    """One thread registered in ``VirtualTime.wait``."""

    def __init__(self, who: int, deadline: float | None) -> None:
        self.who = who
        self.deadline = deadline
        self.checks = 0


class VirtualTime:
    """Thread-safe virtual time for the rate limiter; implements the pacer.

    * ``monotonic()`` reads virtual time.
    * ``sleep(d)`` advances virtual time by ``d`` (used through the real
      single-worker pacer). A sleep that would not advance time fails the
      test, and ``interrupt_on_sleep = k`` raises ``KeyboardInterrupt`` on
      the k-th sleep (1-based) instead, like Ctrl+C.
    * ``wait(cond, deadline, who)`` is the threaded wait. It returns at once
      if the deadline has passed. Otherwise it registers ``who`` (keeping
      the record while the deadline stays the same), waits on ``cond`` for
      one short real-time poll and returns, like a spurious wake-up: the gate
      re-checks tickets, cancellation and virtual time after every return,
      so a notification that coincides with a poll timeout is never lost.
      ``checks`` counts the polls. The poll length only affects how quickly
      a waiter notices; virtual time and the gate's state decide outcomes.
    * ``advance``/``advance_to`` move time forward; the controller uses only
      the internal lock, never the gate's, so it cannot deadlock a worker.
    * ``wait_for(predicate)`` blocks the controller until the predicate on
      this object holds.

    Lock order is always the gate's condition first, then the internal lock.
    """

    POLL = 0.002

    def __init__(self, start: float = 0.0) -> None:
        self._lock = threading.Lock()
        self._changed = threading.Condition(self._lock)
        self._now = start
        self.waiters: dict[int, Waiter] = {}
        self.sleeps: list[float] = []
        self.interrupt_on_sleep: int | None = None

    def monotonic(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._lock:
            assert seconds >= 0
            self._now += seconds
            self._changed.notify_all()

    def advance_to(self, moment: float) -> None:
        with self._lock:
            assert moment >= self._now, (moment, self._now)
            self._now = moment
            self._changed.notify_all()

    def sleep(self, seconds: float) -> None:
        with self._lock:
            self.sleeps.append(seconds)
            if self.interrupt_on_sleep == len(self.sleeps):
                raise KeyboardInterrupt
            assert seconds > 0, "the limiter slept without advancing time"
            self._now += seconds
            self._changed.notify_all()

    def wait(self, condition: threading.Condition, deadline: float | None, who: int) -> None:
        with self._lock:
            if deadline is not None and deadline <= self._now:
                return
            record = self.waiters.get(who)
            if record is None or record.deadline != deadline:
                record = Waiter(who, deadline)
                self.waiters[who] = record
                self._changed.notify_all()
        condition.wait(timeout=self.POLL)
        with self._lock:
            record.checks += 1
            self._changed.notify_all()

    def wait_for(self, predicate: Callable[["VirtualTime"], object]) -> None:
        """Block until ``predicate(self)`` holds (evaluated under the lock)."""
        with self._changed:
            if not self._changed.wait_for(lambda: predicate(self), timeout=REAL_LIMIT):
                raise AssertionError("timed out waiting for the scripted state")

    def waiting(self, who: int, *, deadline: bool = False) -> bool:
        """Whether ``who`` has waited (with a deadline, if asked). Lock held.

        Records are not removed when a ticket passes the gate, so only ask
        about tickets that have not been admitted yet.
        """
        record = self.waiters.get(who)
        return record is not None and (not deadline or record.deadline is not None)


class AutoThreadedTime(VirtualTime):
    """Virtual time for whole multi-worker scans.

    A rate wait (with a deadline) moves virtual time straight to the deadline
    and returns; only the gate's head ticket ever waits with a deadline, and
    it does so holding the gate, so creation times are exact and repeatable.
    A wait for one's turn (no deadline) is one short real ``cond.wait`` that
    then returns, like a spurious wake-up; the gate re-checks its state.
    """

    def __init__(self, start: float = 0.0) -> None:
        super().__init__(start)
        self.jumps: list[float] = []

    def wait(self, condition: threading.Condition, deadline: float | None, who: int) -> None:
        if deadline is None:
            condition.wait(timeout=self.POLL)
            return
        with self._lock:
            if deadline > self._now:
                self.jumps.append(deadline - self._now)
                self._now = deadline
                self._changed.notify_all()


class ProbeLock:
    """An instrumented, non-reentrant lock for the gate's condition.

    Each blocking ``acquire`` first sets ``attempting(thread name)``; if the
    test has called ``hold(name)``, it then sets ``blocked(name)`` and waits
    for ``permit(name)`` before taking the lock. ``Condition`` re-acquires
    through this ``acquire`` after every wait, so wake-ups are controllable.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._guard = threading.Lock()
        self._owner: int | None = None
        self._attempting: dict[str, threading.Event] = {}
        self._blocked: dict[str, threading.Event] = {}
        self._held: dict[str, threading.Event] = {}

    def attempting(self, name: str) -> threading.Event:
        with self._guard:
            return self._attempting.setdefault(name, threading.Event())

    def blocked(self, name: str) -> threading.Event:
        with self._guard:
            return self._blocked.setdefault(name, threading.Event())

    def hold(self, name: str) -> None:
        with self._guard:
            self._held[name] = threading.Event()

    def permit(self, name: str) -> None:
        with self._guard:
            self._held.pop(name).set()

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        if blocking:
            name = threading.current_thread().name
            with self._guard:
                permit = self._held.get(name)
            self.attempting(name).set()
            if permit is not None:
                self.blocked(name).set()
                if not permit.wait(REAL_LIMIT):
                    raise AssertionError(f"{name} was never permitted to take the lock")
        acquired = self._lock.acquire(blocking, timeout)
        if acquired:
            self._owner = threading.get_ident()
        return acquired

    def release(self) -> None:
        self._owner = None
        self._lock.release()

    def _is_owned(self) -> bool:
        return self._owner == threading.get_ident()

    def held_by_me(self) -> bool:
        return self._is_owned()

    def __enter__(self) -> bool:
        return self.acquire()

    def __exit__(self, *exc_info: object) -> None:
        self.release()


class LimiterTime:
    """The virtual times handed to scans that use the default pacer."""

    def __init__(self) -> None:
        self.instances: list[VirtualTime] = []

    @property
    def last(self) -> VirtualTime:
        return self.instances[-1]


@pytest.fixture(autouse=True)
def limiter_time(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> LimiterTime:
    """Give the rate limiter virtual time, except in ``loopback`` tests.

    Only the time source changes: the scan still builds the real gate. One
    worker gets the real single-worker pacer, whose sleeps advance a fresh
    ``VirtualTime``; several workers get a fresh ``AutoThreadedTime``.
    """
    from netsentinel import _ratelimit

    log = LimiterTime()
    if request.node.get_closest_marker("loopback") is None:

        def virtual_pacer() -> _ratelimit._SleepPacer:
            clock = VirtualTime()
            log.instances.append(clock)
            return _ratelimit._SleepPacer(monotonic=clock.monotonic, sleep=clock.sleep)

        def virtual_threaded_pacer() -> AutoThreadedTime:
            clock = AutoThreadedTime()
            log.instances.append(clock)
            return clock

        monkeypatch.setattr(_ratelimit, "default_pacer", virtual_pacer)
        monkeypatch.setattr(_ratelimit, "default_threaded_pacer", virtual_threaded_pacer)
    return log


@pytest.fixture
def virtual_time() -> type[VirtualTime]:
    return VirtualTime


@pytest.fixture
def probe_lock() -> type[ProbeLock]:
    return ProbeLock


@pytest.fixture
def auto_threaded_time() -> type[AutoThreadedTime]:
    return AutoThreadedTime
