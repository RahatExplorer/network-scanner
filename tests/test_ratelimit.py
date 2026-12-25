"""Phase 3 P1.2: the global probe-start rate limit.

Everything runs in virtual time with fake sockets; no test sleeps for real or
depends on real timing. The threaded scripts (S1-S6) hand control between
threads with events and an instrumented lock; virtual time and those
hand-offs, never the operating system's scheduling, decide every outcome.
Set ``NETSENTINEL_RACE_REPEAT=N`` to run each threaded script N times.
"""

import itertools
import os
import socket
import threading
from collections.abc import Callable, Iterable
from typing import Any, Self

import pytest

from netsentinel import cli, service
from netsentinel._ratelimit import (
    WAIT_SLICE_SECONDS,
    _ConditionPacer,
    _SleepPacer,
    _StartGate,
    default_pacer,
    new_gate,
)
from netsentinel.config import DEFAULT_RATE, MAX_RATE, MIN_RATE, ScanConfig
from netsentinel.errors import ConfigError
from netsentinel.models import ResolvedAddress, ScanStatus, Target
from netsentinel.scanner import iter_scan
from netsentinel.service import ScanDeps, ScanInterrupted, ScanRequest, run_scan
from netsentinel.validator import parse_rate

# Real seconds a hand-off may take before the test fails; never decides an outcome.
REAL_LIMIT = 10.0

RATE = 4.0  # an exact interval of 0.25 s
INTERVAL = 0.25
STEP = 0.125  # scripted durations are multiples of 1/8 s, so every timestamp is exact
N = 32
REPEAT = int(os.environ.get("NETSENTINEL_RACE_REPEAT", "1"))
RUNS = range(REPEAT)

ADDRESS = "10.0.0.1"


def _paced(clock: Any) -> _SleepPacer:
    """The real single-worker pacer, driven by virtual time."""
    return _SleepPacer(monotonic=clock.monotonic, sleep=clock.sleep)


def _accumulate(start: float, step: float, count: int) -> list[float]:
    """Expected creation times: each start is the previous end plus the interval."""
    times = [start]
    for _ in range(count - 1):
        times.append(times[-1] + step)
    return times


class Recorder:
    """A socket factory that records the virtual time of each creation."""

    def __init__(self, now: Callable[[], float], net: Any, *, advance: Any = None) -> None:
        self.now = now
        self.net = net
        self.advance = advance
        self.times: list[float] = []

    def __call__(self, family: int, type_: int) -> Any:
        self.times.append(self.now())
        if self.advance is not None:
            self.advance()
        return self.net(family, type_)


def _scan(
    clock: Any,
    net: Any,
    *,
    ports: Iterable[int] = (80,),
    config: ScanConfig | None = None,
    elapsed: Any = None,
    advance: Any = None,
) -> tuple[Any, Recorder]:
    recorder = Recorder(clock.monotonic, net, advance=advance)
    request = ScanRequest((ADDRESS,), tuple(ports), config or ScanConfig())
    deps = ScanDeps(socket_factory=recorder, clock=elapsed, pacer=_paced(clock))
    return run_scan(request, deps), recorder


def _latest_limiter_clock(limiter_time: Any) -> Callable[[], float]:
    """Read the virtual time of the scan's limiter, looked up when called
    (the scan creates it only when it starts)."""

    def now() -> float:
        return float(limiter_time.last.monotonic())

    return now


# --- validation ----------------------------------------------------------------


def test_rate_limits_and_default() -> None:
    assert (DEFAULT_RATE, MIN_RATE, MAX_RATE) == (10.0, 0.1, 100.0)
    assert ScanConfig().rate == 10.0
    assert isinstance(ScanConfig(rate=4).rate, float)


@pytest.mark.parametrize(
    ("text", "rate"),
    [
        ("0.1", 0.1),
        ("0.10", 0.1),
        ("100", 100.0),
        ("100.0", 100.0),
        ("10", 10.0),
        ("4.5", 4.5),
        (" 10 ", 10.0),
    ],
)
def test_parse_rate_accepts_plain_decimals_in_range(text: str, rate: float) -> None:
    assert parse_rate(text) == rate


@pytest.mark.parametrize(
    "text",
    [
        *["", " ", "-1", "+1", "1e1", "1E1", "inf", "nan", "Infinity", "1_0", "0x10", ".5"],
        *["5.", "\t10", "10\n", "\u00a010", "\uff11\uff10", "10/s", "1,5", "--1"],
    ],
)
def test_parse_rate_refuses_anything_but_plain_decimals(text: str) -> None:
    with pytest.raises(ConfigError, match=r"rate must be a number of probes per second, got"):
        parse_rate(text)


@pytest.mark.parametrize("text", ["0", "0.0", "0.09", "0.099", "100.01", "101", "1000"])
def test_parse_rate_refuses_zero_and_out_of_range(text: str) -> None:
    with pytest.raises(ConfigError, match=r"rate must be between 0\.1 and 100 probes per second"):
        parse_rate(text)


@pytest.mark.parametrize(
    "value", [True, False, None, "10", float("inf"), float("-inf"), float("nan"), 10**400]
)
def test_config_refuses_non_numbers_and_non_finite_rates(value: Any) -> None:
    with pytest.raises(ConfigError, match="rate must be a"):
        ScanConfig(rate=value)


@pytest.mark.parametrize("value", [0, -1, 0.09, 100.5])
def test_config_refuses_out_of_range_rates(value: float) -> None:
    with pytest.raises(ConfigError, match="between"):
        ScanConfig(rate=value)


def test_parse_rate_checks_numbers_too() -> None:
    assert parse_rate(4) == 4.0
    with pytest.raises(ConfigError):
        parse_rate(True)


class _NoSockets:
    def __call__(self, *_args: Any) -> Any:
        raise AssertionError("a socket was created")


@pytest.mark.parametrize(
    "argv",
    [
        ["--rate", "0"],
        ["--rate=-1"],
        ["--rate", "-1"],
        ["--rate", "101"],
        ["--rate", "0.09"],
        ["--rate", "1e1"],
        ["--rate", "inf"],
        ["--rate", "nan"],
        ["--rate", ""],
        ["--rate", "\t10"],
    ],
)
def test_cli_invalid_rate_exits_2_without_dns_or_sockets(
    argv: list[str], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    import io

    dns = fake_dns()
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets(), now=fixed_now)
    code = cli.main(["-p", "80", *argv, "localhost"], stdout=out, stderr=err, deps=deps)
    assert code == 2
    assert out.getvalue() == ""
    assert "rate" in err.getvalue() or "expected one argument" in err.getvalue()
    assert dns.calls == []


@pytest.mark.parametrize("rate", ["0.1", "100"])
def test_cli_accepts_the_rate_limits(
    rate: str,
    fake_network: Callable[..., Any],
    fixed_now: Any,
    limiter_time: Any,
) -> None:
    import io

    net = fake_network()
    recorder = Recorder(_latest_limiter_clock(limiter_time), net)
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(socket_factory=recorder, now=fixed_now)
    code = cli.main(["-p", "80-82", "--rate", rate, ADDRESS], stdout=out, stderr=err, deps=deps)
    assert code == 0, err.getvalue()
    assert recorder.times == _accumulate(0.0, 1.0 / float(rate), 3)


def test_cli_default_rate_is_ten_per_second(
    fake_network: Callable[..., Any], fixed_now: Any, limiter_time: Any
) -> None:
    import io

    net = fake_network()
    recorder = Recorder(_latest_limiter_clock(limiter_time), net)
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(socket_factory=recorder, now=fixed_now)
    code = cli.main(["-p", "80-84", ADDRESS], stdout=out, stderr=err, deps=deps)
    assert code == 0, err.getvalue()
    assert recorder.times == _accumulate(0.0, 0.1, 5)
    assert limiter_time.last.sleeps == pytest.approx([0.1] * 4)
    assert len(net.connects) == 5


def test_cli_help_documents_rate() -> None:
    import io

    out = io.StringIO()
    assert cli.main(["--help"], stdout=out, stderr=io.StringIO()) == 0
    text = " ".join(out.getvalue().split())
    assert "--rate N probe starts per second for the whole scan, 0.1-100 (default 10)" in text


# --- one thread: exact timing ----------------------------------------------------


def test_default_rate_spaces_creations_by_a_tenth_of_a_second(
    virtual_time: Any, fake_network: Callable[..., Any]
) -> None:
    clock = virtual_time()
    _summary, recorder = _scan(clock, fake_network(), ports=range(80, 84))
    assert recorder.times == _accumulate(0.0, 0.1, 4)


def test_rate_4_starts_at_0_025_05(virtual_time: Any, fake_network: Callable[..., Any]) -> None:
    clock = virtual_time()
    _summary, recorder = _scan(
        clock, fake_network(), ports=(80, 81, 82), config=ScanConfig(rate=RATE)
    )
    assert recorder.times == [0.0, 0.25, 0.5]
    assert clock.sleeps == [0.25, 0.25]


def test_first_probe_starts_immediately(
    virtual_time: Any, fake_network: Callable[..., Any]
) -> None:
    clock = virtual_time(start=7.0)
    _summary, recorder = _scan(clock, fake_network(), config=ScanConfig(rate=MIN_RATE))
    assert recorder.times == [7.0]
    assert clock.sleeps == []


@pytest.mark.parametrize(("rate", "interval"), [(MIN_RATE, 10.0), (MAX_RATE, 0.01)])
def test_minimum_and_maximum_rates(
    rate: float, interval: float, virtual_time: Any, fake_network: Callable[..., Any]
) -> None:
    clock = virtual_time()
    _summary, recorder = _scan(
        clock, fake_network(), ports=(80, 81, 82), config=ScanConfig(rate=rate)
    )
    assert 1.0 / rate == interval
    assert recorder.times == _accumulate(0.0, interval, 3)


def test_slow_creation_pushes_the_next_start_from_its_end(
    virtual_time: Any, fake_network: Callable[..., Any]
) -> None:
    clock = virtual_time()
    _summary, recorder = _scan(
        clock,
        fake_network(),
        ports=(80, 81, 82),
        config=ScanConfig(rate=RATE),
        advance=lambda: clock.advance(STEP),
    )
    # Each creation takes 0.125 s; the next starts 0.25 s after it ended.
    assert recorder.times == [0.0, 0.375, 0.75]


def test_after_idle_time_exactly_one_probe_starts_at_once(virtual_time: Any) -> None:
    clock = virtual_time()
    gate = _StartGate(RATE, _paced(clock))
    starts: list[float] = []

    def create() -> str:
        starts.append(clock.monotonic())
        return "socket"

    assert gate.open(0, create, lambda: None) == "socket"
    clock.advance(5.0)
    gate.open(1, create, lambda: None)
    gate.open(2, create, lambda: None)
    assert starts == [0.0, 5.0, 5.25]
    assert clock.sleeps == [0.25]


def test_limiter_waits_are_excluded_from_elapsed_ms(
    virtual_time: Any, fake_network: Callable[..., Any], fake_clock: Callable[..., Any]
) -> None:
    clock = virtual_time()
    elapsed = fake_clock(start=100.0, step=0.25)
    summary, recorder = _scan(
        clock, fake_network(), ports=(80, 81, 82), config=ScanConfig(rate=MIN_RATE), elapsed=elapsed
    )
    assert recorder.times == [0.0, 10.0, 20.0]  # 20 virtual seconds of limiter waits
    assert [r.elapsed_ms for r in summary.results] == [250.0, 250.0, 250.0]
    assert elapsed.value == 100.0 + 0.25 * 2 * 3  # exactly two reads per probe


def test_two_clock_reads_per_probe_even_when_creation_fails(
    virtual_time: Any, fake_network: Callable[..., Any], fake_clock: Callable[..., Any]
) -> None:
    clock = virtual_time()
    elapsed = fake_clock(start=0.0, step=0.25)
    net = fake_network(create_error=OSError(24, "Too many open files"))
    summary, recorder = _scan(
        clock, net, ports=(80, 81), config=ScanConfig(rate=RATE), elapsed=elapsed
    )
    assert [r.status for r in summary.results] == [ScanStatus.ERROR, ScanStatus.ERROR]
    assert recorder.times == [0.0, 0.25]
    assert elapsed.value == 0.25 * 2 * 2


def test_elapsed_start_is_read_inside_the_gate_right_before_creation(virtual_time: Any) -> None:
    clock = virtual_time()
    gate = _StartGate(RATE, _paced(clock))
    events: list[tuple[str, float]] = []
    gate.open(0, lambda: events.append(("create", clock.monotonic())), lambda: None)
    gate.open(
        1,
        lambda: events.append(("create", clock.monotonic())),
        lambda: events.append(("start", clock.monotonic())),
    )
    assert events == [("create", 0.0), ("start", 0.25), ("create", 0.25)]


def test_rate_limited_results_match_unlimited_semantics(
    virtual_time: Any, fake_network: Callable[..., Any], fake_clock: Callable[..., Any]
) -> None:
    outcomes = {(ADDRESS, 22): None, (ADDRESS, 23): TimeoutError, (ADDRESS, 24): PermissionError}
    slow, _ = _scan(
        virtual_time(),
        fake_network(outcomes),
        ports=(21, 22, 23, 24),
        config=ScanConfig(rate=MIN_RATE),
        elapsed=fake_clock(),
    )
    fast, _ = _scan(
        virtual_time(),
        fake_network(outcomes),
        ports=(21, 22, 23, 24),
        config=ScanConfig(rate=MAX_RATE),
        elapsed=fake_clock(),
    )
    assert slow.results == fast.results
    assert [str(r.status) for r in slow.results] == ["closed", "open", "filtered", "error"]


def test_the_limiter_never_sleeps_without_advancing_time(
    virtual_time: Any, fake_network: Callable[..., Any]
) -> None:
    clock = virtual_time()
    _scan(clock, fake_network(), ports=range(1, 41), config=ScanConfig(rate=MAX_RATE))
    assert len(clock.sleeps) == 39
    assert all(seconds > 0 for seconds in clock.sleeps)
    with pytest.raises(AssertionError, match="without advancing time"):
        clock.sleep(0.0)


# --- the gate on its own ---------------------------------------------------------


def test_gate_refuses_non_positive_rates() -> None:
    for rate in (0.0, -1.0, float("nan")):
        with pytest.raises(ValueError, match="positive"):
            _StartGate(rate, _SleepPacer())
    assert _StartGate(RATE, _SleepPacer()).interval == INTERVAL


def test_tickets_are_issued_in_order(virtual_time: Any) -> None:
    gate = _StartGate(RATE, _paced(virtual_time()))
    assert [gate.issue() for _ in range(4)] == [0, 1, 2, 3]


def test_a_used_ticket_is_refused(virtual_time: Any) -> None:
    gate = _StartGate(RATE, _paced(virtual_time()))
    gate.open(0, lambda: "socket", lambda: None)
    with pytest.raises(ValueError, match="already been used"):
        gate.open(0, lambda: "socket", lambda: None)


def test_single_worker_pacer_refuses_to_wait_for_another_worker(virtual_time: Any) -> None:
    gate = _StartGate(RATE, _paced(virtual_time()))
    created: list[int] = []
    with pytest.raises(RuntimeError, match="would wait for another worker"):
        gate.open(1, lambda: created.append(1), lambda: None)
    assert created == []


@pytest.mark.parametrize("error", [OSError(24, "Too many open files"), RuntimeError("bug")])
@pytest.mark.parametrize("where", ["create", "on_start"])
def test_exceptions_release_the_ticket(virtual_time: Any, error: Exception, where: str) -> None:
    clock = virtual_time()
    gate = _StartGate(RATE, _paced(clock))

    def fail() -> Any:
        raise error

    create, on_start = (fail, lambda: None) if where == "create" else (lambda: "unused", fail)
    with pytest.raises(type(error)):
        gate.open(0, create, on_start)
    starts: list[float] = []
    gate.open(1, lambda: starts.append(clock.monotonic()), lambda: None)
    assert starts == [0.25]  # still paced from the failed attempt


def test_a_cancelled_gate_creates_nothing_and_reads_no_clock(virtual_time: Any) -> None:
    gate = _StartGate(RATE, _paced(virtual_time()))
    assert not gate.cancelled
    gate.cancel()
    assert gate.cancelled
    calls: list[str] = []
    assert gate.open(0, lambda: calls.append("create"), lambda: calls.append("start")) is None
    assert calls == []


def test_a_ticket_after_cancellation_never_creates(virtual_time: Any) -> None:
    clock = virtual_time()
    gate = _StartGate(RATE, _paced(clock))
    gate.open(0, lambda: "socket", lambda: None)
    gate.cancel()
    assert gate.open(1, lambda: pytest.fail("created after cancel"), lambda: None) is None
    assert clock.sleeps == []


# --- pacers --------------------------------------------------------------------


def test_default_pacer_is_the_real_single_worker_pacer() -> None:
    pacer = default_pacer()
    assert isinstance(pacer, _SleepPacer)
    assert isinstance(pacer.monotonic(), float)
    pacer.sleep(0)  # time.sleep(0) returns at once


def test_new_gate_uses_the_given_pacer_or_the_default(virtual_time: Any, limiter_time: Any) -> None:
    clock = virtual_time(start=3.0)
    gate = new_gate(RATE, _paced(clock))
    starts: list[float] = []
    gate.open(0, lambda: starts.append(clock.monotonic()), lambda: None)
    assert starts == [3.0]
    before = len(limiter_time.instances)
    new_gate(RATE, None)
    assert len(limiter_time.instances) == before + 1


def test_sleep_pacer_sleeps_only_until_the_deadline() -> None:
    now = [10.0]
    slept: list[float] = []
    pacer = _SleepPacer(monotonic=lambda: now[0], sleep=slept.append)
    condition = threading.Condition()
    pacer.wait(condition, 9.0, 0)
    pacer.wait(condition, 10.0, 0)
    pacer.wait(condition, 10.5, 0)
    assert slept == [0.5]
    pacer.sleep(2.0)
    assert slept == [0.5, 2.0]
    assert pacer.monotonic() == 10.0


def test_condition_pacer_passes_time_through() -> None:
    slept: list[float] = []
    pacer = _ConditionPacer(monotonic=lambda: 4.0, sleep=slept.append)
    assert pacer.monotonic() == 4.0
    pacer.sleep(1.5)
    assert slept == [1.5]
    real = _ConditionPacer()
    assert isinstance(real.monotonic(), float)
    real.sleep(0)


def test_condition_pacer_returns_at_once_for_a_past_deadline() -> None:
    pacer = _ConditionPacer(monotonic=lambda: 4.0)
    condition = threading.Condition()
    with condition:
        pacer.wait(condition, 4.0, 0)
        pacer.wait(condition, 3.0, 0)


@pytest.mark.parametrize("deadline", [None, 1000.0])
def test_condition_pacer_wait_releases_the_lock_and_wakes_on_notify(
    deadline: float | None,
) -> None:
    pacer = _ConditionPacer(monotonic=lambda: 0.0)
    condition = threading.Condition()

    def notify() -> None:
        with condition:  # only possible once the waiter has released the lock
            condition.notify_all()

    helper = threading.Thread(target=notify, daemon=True)
    with condition:
        helper.start()
        pacer.wait(condition, deadline, 0)
    helper.join(REAL_LIMIT)
    assert not helper.is_alive()


class _RecordingCondition:
    """Stands in for the gate's condition: records each wait's timeout and
    advances a virtual clock by it, as if nothing woke the waiter early."""

    def __init__(self) -> None:
        self.now = 0.0
        self.timeouts: list[float | None] = []

    def monotonic(self) -> float:
        return self.now

    def wait(self, timeout: float | None = None) -> bool:
        assert timeout is not None, "an unbounded wait cannot notice Ctrl+C on Windows"
        self.timeouts.append(timeout)
        self.now += timeout
        return False


class _SlicedPacer(_ConditionPacer):
    """The real ``_ConditionPacer.wait``, run against a ``_RecordingCondition``."""

    def __init__(self, condition: _RecordingCondition) -> None:
        super().__init__(monotonic=condition.monotonic)
        self.condition = condition

    def wait(self, condition: threading.Condition, deadline: float | None, who: int) -> None:
        del condition  # the gate's real condition: replaced by the recording one
        super().wait(self.condition, deadline, who)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("deadline", "expected"),
    [
        (None, [WAIT_SLICE_SECONDS]),  # waiting for another ticket
        (1000.0, [WAIT_SLICE_SECONDS]),  # a long rate wait: one slice only
        (0.0625, [0.0625]),  # shorter than a slice: exactly up to the deadline
        (0.0, []),  # the deadline has come: no wait
        (-1.0, []),  # past: no wait
    ],
)
def test_condition_pacer_never_waits_longer_than_one_slice(
    deadline: float | None, expected: list[float]
) -> None:
    assert WAIT_SLICE_SECONDS == 0.1
    condition = _RecordingCondition()
    _ConditionPacer(monotonic=condition.monotonic).wait(
        condition,  # type: ignore[arg-type]
        deadline,
        0,
    )
    assert condition.timeouts == expected


def test_sliced_waits_keep_the_interval_and_the_ticket_order() -> None:
    condition = _RecordingCondition()
    gate = _StartGate(0.1, _SlicedPacer(condition))  # a 10 s interval: the longest one
    created: list[tuple[int, float]] = []

    def opener(ticket: int) -> Callable[[], int]:
        def create() -> int:
            created.append((ticket, condition.now))
            return ticket

        return create

    for ticket in (gate.issue(), gate.issue(), gate.issue()):
        assert gate.open(ticket, opener(ticket), lambda: None) == ticket
    assert [ticket for ticket, _ in created] == [0, 1, 2]
    starts = [start for _, start in created]
    assert starts[0] == 0.0  # the first socket at once, without waiting
    for earlier, later in itertools.pairwise(starts):
        # Never early, and late by less than one slice.
        assert 10.0 <= later - earlier < 10.0 + WAIT_SLICE_SECONDS
    assert condition.timeouts, "the rate limit must have waited"
    assert max(t for t in condition.timeouts if t is not None) <= WAIT_SLICE_SECONDS
    assert len(condition.timeouts) >= 2 * 10.0 / WAIT_SLICE_SECONDS  # in slices, not at once


# --- the scan path -----------------------------------------------------------------


def _target(count: int = 1) -> list[Target]:
    import ipaddress

    addresses = tuple(
        ResolvedAddress(socket.AF_INET, ipaddress.IPv4Address(f"10.0.0.{i}"), (f"10.0.0.{i}", 0))
        for i in range(1, count + 1)
    )
    return [Target("10.0.0.0/29", addresses)]


def test_iter_scan_issues_one_ticket_per_probe_in_plan_order(
    virtual_time: Any, fake_network: Callable[..., Any]
) -> None:
    clock = virtual_time()
    gate = _StartGate(RATE, _paced(clock))
    net = fake_network()
    results = list(iter_scan(_target(2), (80, 81), timeout=1.0, socket_factory=net, gate=gate))
    assert [(r.address, r.port) for r in results] == [
        ("10.0.0.1", 80),
        ("10.0.0.1", 81),
        ("10.0.0.2", 80),
        ("10.0.0.2", 81),
    ]
    assert gate.issue() == 4
    assert clock.sleeps == [0.25, 0.25, 0.25]


def test_iter_scan_stops_creating_sockets_once_the_gate_is_cancelled(
    virtual_time: Any, fake_network: Callable[..., Any]
) -> None:
    gate = _StartGate(RATE, _paced(virtual_time()))
    net = fake_network()

    def factory(family: int, type_: int) -> Any:
        sock = net(family, type_)
        if len(net.sockets) == 2:
            real_connect = sock.connect

            def connect_then_cancel(address: Any) -> None:
                gate.cancel()  # outside the gate, as Ctrl+C handling is
                real_connect(address)

            sock.connect = connect_then_cancel
        return sock

    results = list(
        iter_scan(_target(), range(80, 85), timeout=1.0, socket_factory=factory, gate=gate)
    )
    assert [r.port for r in results] == [80, 81]
    assert len(net.sockets) == 2


def test_socket_creation_errors_keep_their_result_semantics(
    virtual_time: Any, fake_network: Callable[..., Any]
) -> None:
    net = fake_network(create_error=OSError(24, "Too many open files"))
    summary, recorder = _scan(virtual_time(), net, ports=(80, 81), config=ScanConfig(rate=RATE))
    assert [(r.port, str(r.status)) for r in summary.results] == [(80, "error"), (81, "error")]
    assert summary.results[0].error is not None
    assert summary.results[0].error.errno == 24
    assert recorder.times == [0.0, 0.25]


def test_ctrl_c_while_waiting_keeps_results_and_creates_nothing_more(
    virtual_time: Any, fake_network: Callable[..., Any], fake_clock: Callable[..., Any]
) -> None:
    clock = virtual_time()
    clock.interrupt_on_sleep = 2  # Ctrl+C while waiting to start the third probe
    net = fake_network()
    with pytest.raises(ScanInterrupted) as waiting:
        _scan(
            clock, net, ports=(80, 81, 82, 83), config=ScanConfig(rate=RATE), elapsed=fake_clock()
        )
    assert len(net.sockets) == 2

    # The same partial result as Ctrl+C inside the third probe's connect().
    net2 = fake_network({(ADDRESS, 82): KeyboardInterrupt})
    with pytest.raises(ScanInterrupted) as connecting:
        _scan(
            virtual_time(),
            net2,
            ports=(80, 81, 82, 83),
            config=ScanConfig(rate=RATE),
            elapsed=fake_clock(),
        )
    assert waiting.value.summary.interrupted is True
    assert waiting.value.summary.results == connecting.value.summary.results
    assert [r.port for r in waiting.value.summary.results] == [80, 81]


def test_ctrl_c_during_creation_cancels_the_gate(
    virtual_time: Any,
    fake_network: Callable[..., Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gates: list[_StartGate] = []

    def capturing(rate: float, pacer: Any, workers: int = 1) -> _StartGate:
        gates.append(new_gate(rate, pacer, workers))
        return gates[-1]

    monkeypatch.setattr(service, "new_gate", capturing)
    net = fake_network()

    def factory(family: int, type_: int) -> Any:
        if len(net.sockets) == 1:
            raise KeyboardInterrupt
        return net(family, type_)

    with pytest.raises(ScanInterrupted) as info:
        run_scan(
            ScanRequest((ADDRESS,), (80, 81, 82), ScanConfig(rate=RATE)),
            ScanDeps(socket_factory=factory, pacer=_paced(virtual_time())),
        )
    assert [r.port for r in info.value.summary.results] == [80]
    assert len(gates) == 1
    assert gates[0].cancelled
    assert gates[0].open(gates[0].issue(), lambda: pytest.fail("created"), lambda: None) is None


def test_unresolved_placeholders_do_not_use_the_gate(
    virtual_time: Any, fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    clock = virtual_time()
    recorder = Recorder(clock.monotonic, fake_network())
    summary = run_scan(
        ScanRequest(("missing.test", ADDRESS, "gone.test"), (80, 81), ScanConfig(rate=RATE)),
        ScanDeps(getaddrinfo=fake_dns(), socket_factory=recorder, pacer=_paced(clock)),
    )
    assert [(r.target, r.port) for r in summary.results] == [
        ("missing.test", None),
        (ADDRESS, 80),
        (ADDRESS, 81),
        ("gone.test", None),
    ]
    assert recorder.times == [0.0, 0.25]


# --- threads: scripted, deterministic ------------------------------------------


class Script:
    """Scripted socket creation: ticket k records its entry, blocks until
    ``proceed[k]`` is set, then records its exit."""

    def __init__(self, clock: Any, n: int, *, lock: Any = None) -> None:
        self.clock = clock
        self.lock = lock
        self.entered = [threading.Event() for _ in range(n)]
        self.proceed = [threading.Event() for _ in range(n)]
        self.enter: list[float | None] = [None] * n
        self.exit: list[float | None] = [None] * n
        self.order: list[int] = []

    def create(self, k: int) -> Callable[[], Any]:
        def create() -> Any:
            if self.lock is not None:
                assert self.lock.held_by_me(), "socket created without holding the gate"
            self.enter[k] = self.clock.monotonic()
            self.order.append(k)
            self.entered[k].set()
            assert self.proceed[k].wait(REAL_LIMIT)
            self.exit[k] = self.clock.monotonic()
            return ("socket", k)

        return create


class Workers:
    """One thread per ticket. Threads meet at a barrier, then optionally wait
    for their own start event, then open the gate."""

    def __init__(
        self,
        gate: Any,
        script: Script,
        tickets: Iterable[int],
        *,
        held: Iterable[int] = (),
        after_open: Callable[[int], None] | None = None,
    ) -> None:
        self.gate = gate
        self.script = script
        self.tickets = list(tickets)
        self.start_events = {k: threading.Event() for k in held}
        self.after_open = after_open
        self.outcomes: dict[int, Any] = {}
        self.errors: dict[int, BaseException] = {}
        self.barrier = threading.Barrier(len(self.tickets) + 1)
        self.threads = [
            threading.Thread(target=self._run, args=(k,), name=f"W{k}", daemon=True)
            for k in self.tickets
        ]

    def _run(self, k: int) -> None:
        try:
            self.barrier.wait(REAL_LIMIT)
            if k in self.start_events:
                assert self.start_events[k].wait(REAL_LIMIT)
            self.outcomes[k] = self.gate.open(k, self.script.create(k), lambda: None)
            if self.after_open is not None:
                self.after_open(k)
        except BaseException as exc:
            self.errors[k] = exc

    def start(self) -> Self:
        for thread in self.threads:
            thread.start()
        self.barrier.wait(REAL_LIMIT)
        return self

    def release(self, k: int) -> None:
        self.start_events[k].set()

    def join(self) -> None:
        for thread in self.threads:
            thread.join(REAL_LIMIT)
        assert not [t.name for t in self.threads if t.is_alive()]
        assert self.errors == {}


def _waiting(clock: Any, tickets: Iterable[int], *, deadline: bool = False) -> None:
    wanted = list(tickets)
    clock.wait_for(lambda c: all(c.waiting(k, deadline=deadline) for k in wanted))


def _checks_after(clock: Any, who: int) -> None:
    """Wait until the gate has re-checked ``who`` against the clock since now.

    A poll counted after this call ended after the latest ``advance``; the
    gate then re-checked the time before the next poll could be counted.
    """
    with clock._lock:
        seen = clock.waiters[who].checks

    def looked_again(c: Any) -> bool:
        record = c.waiters.get(who)
        return record is not None and record.checks > seen + 1

    clock.wait_for(looked_again)


def _drive(clock: Any, script: Script, durations: list[float], last: int) -> None:
    """Let tickets 0..last-1 finish creating, one at a time, checking each
    boundary: ticket k+1 is refused at ``deadline - 1/8`` and admitted at
    exactly ``deadline = exit[k] + interval``. Ticket ``last`` is left
    inside ``create()``."""
    assert script.entered[0].wait(REAL_LIMIT)
    for k in range(last):
        clock.advance(durations[k])  # time passes while k is inside create()
        script.proceed[k].set()
        _waiting(clock, [k + 1], deadline=True)
        with clock._lock:
            deadline = clock.waiters[k + 1].deadline
        assert deadline == script.exit[k] + INTERVAL
        clock.advance_to(deadline - STEP)
        _checks_after(clock, k + 1)
        assert not script.entered[k + 1].is_set()
        clock.advance_to(deadline)
        assert script.entered[k + 1].wait(REAL_LIMIT)


def check_spacing(script: Script, n: int) -> None:
    """The invariant: every creation starts at least one interval after the
    previous creation ended, and creations follow ticket order."""
    for k in range(n - 1):
        entry, previous_exit, previous_entry = script.enter[k + 1], script.exit[k], script.enter[k]
        assert entry is not None
        assert previous_exit is not None
        assert previous_entry is not None
        assert entry >= previous_exit + INTERVAL, (k, entry, previous_exit)
        assert entry - previous_entry >= INTERVAL
    assert script.order == list(range(n))


DURATIONS = [(k % 4) * STEP for k in range(N)]


def _expected_entries(durations: list[float], n: int) -> list[float]:
    entries = [0.0]
    for k in range(n - 1):
        entries.append(entries[k] + durations[k] + INTERVAL)
    return entries


@pytest.mark.parametrize("run", RUNS)
def test_s1_32_contending_threads_keep_ticket_order_and_spacing(
    run: int, virtual_time: Any
) -> None:
    del run
    clock = virtual_time()
    gate = _StartGate(RATE, clock)
    script = Script(clock, N)
    # Ticket 0 is held until 1-31 are queued: once it is inside create() it
    # holds the gate, so no other thread could even register as waiting.
    workers = Workers(gate, script, range(N), held=[0]).start()
    _waiting(clock, range(1, N))
    workers.release(0)
    _drive(clock, script, DURATIONS, N - 1)
    script.proceed[N - 1].set()
    workers.join()
    check_spacing(script, N)
    assert script.enter == _expected_entries(DURATIONS, N)
    assert workers.outcomes == {k: ("socket", k) for k in range(N)}


@pytest.mark.parametrize("run", RUNS)
def test_s2_reverse_arrival_still_starts_in_ticket_order(run: int, virtual_time: Any) -> None:
    del run
    clock = virtual_time()
    gate = _StartGate(RATE, clock)
    script = Script(clock, N)
    workers = Workers(gate, script, range(N), held=range(N)).start()
    for k in range(N - 1, 0, -1):
        workers.release(k)
        _waiting(clock, [k])
    workers.release(0)
    _drive(clock, script, DURATIONS, N - 1)
    script.proceed[N - 1].set()
    workers.join()
    check_spacing(script, N)
    assert script.enter == _expected_entries(DURATIONS, N)


@pytest.mark.parametrize("run", RUNS)
def test_s3_a_pause_after_the_gate_cannot_compress_spacing(run: int, virtual_time: Any) -> None:
    del run
    n = 3
    clock = virtual_time()
    gate = _StartGate(RATE, clock)
    script = Script(clock, n)
    in_connect = [threading.Event() for _ in range(n)]
    finish_connect = [threading.Event() for _ in range(n)]

    def connect(k: int) -> None:  # the thread is paused right after the gate
        in_connect[k].set()
        assert finish_connect[k].wait(REAL_LIMIT)

    workers = Workers(gate, script, range(n), held=[0], after_open=connect).start()
    _waiting(clock, range(1, n))
    workers.release(0)
    _drive(clock, script, [STEP] * n, n - 1)
    # Tickets 0 and 1 are both still stuck in connect(); spacing held anyway.
    assert in_connect[0].is_set()
    assert in_connect[1].wait(REAL_LIMIT)
    script.proceed[n - 1].set()
    for event in finish_connect:
        event.set()
    workers.join()
    check_spacing(script, n)
    assert script.enter == [0.0, 0.375, 0.75]


@pytest.mark.parametrize("run", RUNS)
def test_s4_the_exact_boundary_is_admitted_and_earlier_is_not(run: int, virtual_time: Any) -> None:
    del run
    clock = virtual_time()
    gate = _StartGate(RATE, clock)
    script = Script(clock, 2)
    workers = Workers(gate, script, [0, 1], held=[0]).start()
    _waiting(clock, [1])
    workers.release(0)
    assert script.entered[0].wait(REAL_LIMIT)
    script.proceed[0].set()
    _waiting(clock, [1], deadline=True)
    clock.advance_to(INTERVAL - STEP)
    _checks_after(clock, 1)
    assert not script.entered[1].is_set()
    clock.advance_to(INTERVAL)
    assert script.entered[1].wait(REAL_LIMIT)
    script.proceed[1].set()
    workers.join()
    assert script.enter == [0.0, INTERVAL]


class NaiveGate:
    """The design S5 must catch: the slot is timestamped under the lock, but
    the socket is created after the lock is released."""

    def __init__(self, rate: float, pacer: Any, pause: Callable[[int], None]) -> None:
        self._interval = 1.0 / rate
        self._pacer = pacer
        self._pause = pause
        self._cond = threading.Condition(threading.Lock())
        self._next = 0
        self._last: float | None = None

    def open(self, ticket: int, create: Callable[[], Any], on_start: Callable[[], None]) -> Any:
        with self._cond:
            while True:
                if ticket != self._next:
                    self._pacer.wait(self._cond, None, ticket)
                    continue
                deadline = None if self._last is None else self._last + self._interval
                if deadline is None or self._pacer.monotonic() >= deadline:
                    break
                self._pacer.wait(self._cond, deadline, ticket)
            self._last = self._pacer.monotonic()
            self._next += 1
            self._cond.notify_all()
        self._pause(ticket)  # the scheduler may pause the thread here
        on_start()
        return create()


@pytest.mark.parametrize("run", RUNS)
def test_s5_the_spacing_check_detects_the_naive_design(run: int, virtual_time: Any) -> None:
    del run
    clock = virtual_time()
    admitted, resume = threading.Event(), threading.Event()

    def pause(ticket: int) -> None:
        if ticket == 0:
            admitted.set()
            assert resume.wait(REAL_LIMIT)

    gate = NaiveGate(RATE, clock, pause)
    script = Script(clock, 2)
    workers = Workers(gate, script, [0, 1], held=[1]).start()
    assert admitted.wait(REAL_LIMIT)  # ticket 0 admitted at 0 but paused before creating
    workers.release(1)
    _waiting(clock, [1], deadline=True)
    clock.advance_to(INTERVAL)
    assert script.entered[1].wait(REAL_LIMIT)  # ticket 1 creates first
    script.proceed[1].set()
    resume.set()
    assert script.entered[0].wait(REAL_LIMIT)
    script.proceed[0].set()
    workers.join()
    assert script.enter == [INTERVAL, INTERVAL]
    with pytest.raises(AssertionError):
        check_spacing(script, 2)


@pytest.mark.parametrize("run", RUNS)
def test_s6_cancel_during_contention(run: int, virtual_time: Any, probe_lock: Any) -> None:
    del run
    clock = virtual_time()
    lock = probe_lock()
    gate = _StartGate(RATE, clock, lock=lock)
    script = Script(clock, N, lock=lock)
    workers = Workers(gate, script, range(N), held=[0]).start()
    _waiting(clock, range(1, N))
    workers.release(0)
    _drive(clock, script, DURATIONS, 9)  # ticket 9 is now inside create()
    cancel_done = threading.Event()
    canceller = threading.Thread(
        target=lambda: (gate.cancel(), cancel_done.set()), name="C", daemon=True
    )
    canceller.start()
    assert lock.attempting("C").wait(REAL_LIMIT)
    assert not cancel_done.is_set()  # Outcome A: creation holds the lock
    script.proceed[9].set()
    canceller.join(REAL_LIMIT)
    assert cancel_done.is_set()
    workers.join()
    assert script.order == list(range(10))
    assert workers.outcomes == {
        **{k: ("socket", k) for k in range(10)},
        **dict.fromkeys(range(10, N)),
    }
    check_spacing(script, 10)
    assert not any(t.is_alive() for t in workers.threads)


# --- the cancellation race: exactly two outcomes ----------------------------------


def _created(script: Script) -> list[int]:
    return list(script.order)


def _cancel_in_thread(gate: Any) -> tuple[threading.Thread, threading.Event]:
    done = threading.Event()
    thread = threading.Thread(target=lambda: (gate.cancel(), done.set()), name="C", daemon=True)
    thread.start()
    return thread, done


def test_outcome_a_creation_wins_and_counts_as_started(virtual_time: Any, probe_lock: Any) -> None:
    clock = virtual_time()
    lock = probe_lock()
    gate = _StartGate(RATE, clock, lock=lock)
    script = Script(clock, 2, lock=lock)
    workers = Workers(gate, script, [0]).start()
    assert script.entered[0].wait(REAL_LIMIT)
    canceller, cancel_done = _cancel_in_thread(gate)
    assert lock.attempting("C").wait(REAL_LIMIT)
    assert not cancel_done.is_set()
    script.proceed[0].set()
    workers.join()
    canceller.join(REAL_LIMIT)
    assert cancel_done.is_set()
    assert workers.outcomes == {0: ("socket", 0)}
    assert gate.open(1, script.create(1), lambda: None) is None
    assert _created(script) == [0]


def test_outcome_b1_cancel_before_arrival(virtual_time: Any) -> None:
    clock = virtual_time()
    gate = _StartGate(RATE, clock)
    script = Script(clock, 1)
    gate.cancel()
    assert gate.open(0, script.create(0), lambda: None) is None
    assert _created(script) == []


def test_outcome_b2_cancel_while_waiting_for_its_turn(virtual_time: Any) -> None:
    clock = virtual_time()
    gate = _StartGate(RATE, clock)
    script = Script(clock, 2)
    workers = Workers(gate, script, [1]).start()
    _waiting(clock, [1])
    gate.cancel()
    workers.join()
    assert workers.outcomes == {1: None}
    assert _created(script) == []
    assert clock.monotonic() == 0.0


def test_outcome_b3_cancel_during_the_rate_wait(virtual_time: Any) -> None:
    clock = virtual_time()
    gate = _StartGate(RATE, clock)
    script = Script(clock, 2)
    script.proceed[0].set()
    gate.open(0, script.create(0), lambda: None)
    workers = Workers(gate, script, [1]).start()
    _waiting(clock, [1], deadline=True)
    gate.cancel()
    workers.join()
    assert workers.outcomes == {1: None}
    assert _created(script) == [0]
    assert clock.monotonic() == 0.0


def _tightest_race_setup(clock: Any, lock: Any) -> tuple[_StartGate, Script, Workers]:
    """Ticket 1 is in its rate wait; its re-acquisition of the gate lock is
    held back; virtual time has reached its deadline."""
    gate = _StartGate(RATE, clock, lock=lock)
    script = Script(clock, 3, lock=lock)
    script.proceed[0].set()
    script.proceed[1].set()
    gate.open(0, script.create(0), lambda: None)
    workers = Workers(gate, script, [1]).start()
    _waiting(clock, [1], deadline=True)
    lock.hold("W1")
    assert lock.blocked("W1").wait(REAL_LIMIT)
    clock.advance_to(INTERVAL)
    return gate, script, workers


@pytest.mark.parametrize("run", RUNS)
def test_outcome_b4_cancel_wins_the_tightest_race(
    run: int, virtual_time: Any, probe_lock: Any
) -> None:
    del run
    clock = virtual_time()
    lock = probe_lock()
    gate, script, workers = _tightest_race_setup(clock, lock)
    canceller, cancel_done = _cancel_in_thread(gate)
    canceller.join(REAL_LIMIT)
    assert cancel_done.is_set()
    lock.permit("W1")
    workers.join()
    assert workers.outcomes == {1: None}
    assert _created(script) == [0]


@pytest.mark.parametrize("run", RUNS)
def test_outcome_a_mirror_creation_wins_the_tightest_race(
    run: int, virtual_time: Any, probe_lock: Any
) -> None:
    del run
    clock = virtual_time()
    lock = probe_lock()
    gate, script, workers = _tightest_race_setup(clock, lock)
    lock.hold("C")
    canceller, cancel_done = _cancel_in_thread(gate)
    assert lock.blocked("C").wait(REAL_LIMIT)
    lock.permit("W1")
    workers.join()
    assert workers.outcomes == {1: ("socket", 1)}
    assert not cancel_done.is_set()
    lock.permit("C")
    canceller.join(REAL_LIMIT)
    assert cancel_done.is_set()
    assert gate.open(2, script.create(2), lambda: None) is None
    assert _created(script) == [0, 1]
    assert script.enter == [0.0, INTERVAL, None]


@pytest.mark.parametrize("run", RUNS)
def test_exception_in_creation_notifies_the_next_waiter(run: int, virtual_time: Any) -> None:
    del run
    clock = virtual_time()
    gate = _StartGate(RATE, clock)
    script = Script(clock, 2)
    script.proceed[1].set()
    workers = Workers(gate, script, [1]).start()
    _waiting(clock, [1])

    def fail() -> Any:
        raise OSError(24, "Too many open files")

    with pytest.raises(OSError, match="Too many open files"):
        gate.open(0, fail, lambda: None)
    _waiting(clock, [1], deadline=True)
    clock.advance_to(INTERVAL)
    workers.join()
    assert workers.outcomes == {1: ("socket", 1)}
    assert script.enter == [None, INTERVAL]


class _SignallingPacer(_ConditionPacer):
    """The real multi-worker pacer; signals when a thread starts waiting.

    The signal is set while the gate's lock is still held, so anything the
    test does with the gate afterwards happens once the waiter has released
    the lock inside ``Condition.wait``.
    """

    def __init__(self) -> None:
        super().__init__(monotonic=lambda: 0.0)
        self.waiting = threading.Event()

    def wait(self, condition: threading.Condition, deadline: float | None, who: int) -> None:
        self.waiting.set()
        super().wait(condition, deadline, who)


def _open_in_thread(gate: _StartGate, ticket: int) -> tuple[threading.Thread, dict[str, Any]]:
    outcome: dict[str, Any] = {}
    thread = threading.Thread(
        target=lambda: outcome.setdefault(
            "value", gate.open(ticket, lambda: "socket", lambda: None)
        ),
        daemon=True,
    )
    thread.start()
    return thread, outcome


@pytest.mark.parametrize("wait", ["turn", "rate"])
def test_cancel_wakes_real_condition_waiters(wait: str) -> None:
    # With the real pacer a waiter blocks in Condition.wait (no timeout while
    # waiting for its turn; a 10 s timeout during the rate wait at 0.1/s and a
    # frozen clock), so only cancel()'s notify_all can wake it.
    pacer = _SignallingPacer()
    gate = _StartGate(MIN_RATE, pacer)
    if wait == "rate":
        gate.open(0, lambda: "socket", lambda: None)  # else ticket 0 never arrives
    thread, outcome = _open_in_thread(gate, 1)
    assert pacer.waiting.wait(REAL_LIMIT)
    gate.cancel()
    thread.join(REAL_LIMIT)
    assert not thread.is_alive(), "cancel() did not wake the waiter"
    assert outcome == {"value": None}


def test_a_finished_creation_wakes_the_next_real_condition_waiter() -> None:
    pacer = _SignallingPacer()
    gate = _StartGate(MIN_RATE, pacer)
    thread, outcome = _open_in_thread(gate, 1)
    assert pacer.waiting.wait(REAL_LIMIT)
    pacer.waiting.clear()
    with pytest.raises(OSError, match="boom"):
        gate.open(0, lambda: (_ for _ in ()).throw(OSError("boom")), lambda: None)
    # Ticket 1 woke up and is now in its rate wait (frozen clock, 10 s interval).
    assert pacer.waiting.wait(REAL_LIMIT)
    gate.cancel()
    thread.join(REAL_LIMIT)
    assert not thread.is_alive()
    assert outcome == {"value": None}
