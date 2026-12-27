"""Phase 3 P1.3: bounded concurrent probing.

Fake sockets and fake DNS only. Rate-limiter time is virtual; "Ctrl+C" is
delivered deterministically through the dispatcher's wait seam; threads hand
off through events. Real time appears only as failure bounds (``REAL_LIMIT``)
and the dispatcher's own short polls, never as the thing that decides an
outcome. Set ``NETSENTINEL_RACE_REPEAT=N`` to repeat the threaded scripts.
"""

import concurrent.futures
import io
import ipaddress
import json
import os
import socket
import threading
from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

import pytest

from netsentinel import _dispatch, _ratelimit, cli, service
from netsentinel._dispatch import THREAD_NAME_PREFIX, JobState, _Job, assemble, run_concurrent
from netsentinel._ratelimit import (
    _ConditionPacer,
    _SleepPacer,
    _StartGate,
    default_threaded_pacer,
    new_gate,
)
from netsentinel.config import DEFAULT_WORKERS, MAX_RATE, MAX_WORKERS, MIN_WORKERS, ScanConfig
from netsentinel.errors import ConfigError, SafetyViolation
from netsentinel.models import ResolvedAddress, ScanResult, ScanStatus
from netsentinel.service import ScanDeps, ScanInterrupted, ScanRequest, run_scan
from netsentinel.validator import parse_workers

REAL_LIMIT = 10.0
REPEAT = int(os.environ.get("NETSENTINEL_RACE_REPEAT", "1"))
RUNS = range(REPEAT)
A = "10.0.0.1"
B = "10.0.0.2"


def _probe_threads() -> list[str]:
    return [
        t.name
        for t in threading.enumerate()
        if t.name.startswith(THREAD_NAME_PREFIX) and t.is_alive()
    ]


def _request(
    targets: Sequence[str],
    ports: Iterable[int],
    workers: int,
    *,
    rate: float = MAX_RATE,
    timeout: float = 3.0,
) -> ScanRequest:
    return ScanRequest(
        tuple(targets), tuple(ports), ScanConfig(workers=workers, rate=rate, timeout=timeout)
    )


def _limiter_now(limiter_time: Any) -> Callable[[], float]:
    """Reads the newest limiter clock; the scan creates it, so look it up late."""

    def now() -> float:
        value: float = limiter_time.last.monotonic()
        return value

    return now


# --- test doubles ----------------------------------------------------------------


class GatedSocket:
    """A fake socket whose connect() can be held until the test releases it."""

    def __init__(self, net: "GatedNetwork", index: int, family: int) -> None:
        self.net = net
        self.index = index
        self.family = family
        self.endpoint: tuple[str, int] | None = None
        self.closed = False
        self.timeout: float | None = None

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def connect(self, address: tuple[Any, ...]) -> None:
        endpoint = (str(address[0]), int(address[1]))
        self.endpoint = endpoint
        self.net.connected(self, endpoint)
        hold = self.net.holds.get(endpoint)
        if hold is not None:
            assert hold.wait(REAL_LIMIT), f"{endpoint} was never released"
        outcome = self.net.outcomes.get(endpoint, ConnectionRefusedError)
        if outcome is None:
            return
        raise outcome() if isinstance(outcome, type) else outcome

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.net.closed(self)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class GatedNetwork:
    """Thread-safe fake socket factory with per-endpoint holds and outcomes.

    ``create`` maps a creation-call index to an exception to raise or an event
    to block on (inside the gate). It records the peak number of open sockets
    and, through ``now``, the limiter time of each creation.
    """

    def __init__(
        self,
        outcomes: dict[tuple[str, int], Any] | None = None,
        *,
        hold: Iterable[tuple[str, int]] = (),
        create: dict[int, Any] | None = None,
        now: Callable[[], float] | None = None,
        forbidden: threading.Event | None = None,
    ) -> None:
        self.outcomes = dict(outcomes or {})
        self.holds = {endpoint: threading.Event() for endpoint in hold}
        self.create = dict(create or {})
        self.now = now
        self.forbidden = forbidden
        self._lock = threading.Lock()
        self._events: dict[tuple[str, Any], threading.Event] = {}
        self.calls = 0
        self.sockets: list[GatedSocket] = []
        self.created_at: list[float] = []
        self.open_now = 0
        self.peak = 0
        self.connect_order: list[tuple[int, tuple[str, int]]] = []
        self.close_order: list[tuple[str, int] | None] = []
        self.threads: set[str] = set()

    def event(self, kind: str, key: Any) -> threading.Event:
        with self._lock:
            return self._events.setdefault((kind, key), threading.Event())

    def __call__(self, family: int, type_: int) -> GatedSocket:
        if self.forbidden is not None:
            assert not self.forbidden.is_set(), "socket created after cancel() returned"
        with self._lock:
            index = self.calls
            self.calls += 1
        self.event("creating", index).set()
        action = self.create.get(index)
        if isinstance(action, threading.Event):
            assert action.wait(REAL_LIMIT), f"creation {index} was never released"
        elif action is not None:
            raise action
        sock = GatedSocket(self, index, family)
        with self._lock:
            self.sockets.append(sock)
            self.open_now += 1
            self.peak = max(self.peak, self.open_now)
            self.threads.add(threading.current_thread().name)
            if self.now is not None:
                self.created_at.append(self.now())
        return sock

    def connected(self, sock: GatedSocket, endpoint: tuple[str, int]) -> None:
        with self._lock:
            self.connect_order.append((sock.index, endpoint))
        self.event("connect", endpoint).set()

    def closed(self, sock: GatedSocket) -> None:
        with self._lock:
            self.open_now -= 1
            self.close_order.append(sock.endpoint)
        self.event("closed", sock.endpoint).set()

    def release(self, *endpoints: tuple[str, int]) -> None:
        for endpoint in endpoints:
            self.holds[endpoint].set()

    def all_closed(self) -> bool:
        return all(sock.closed for sock in self.sockets)


class ScriptedWait:
    """Replaces the dispatcher's wait; ``arm()`` makes a later call raise
    (``KeyboardInterrupt`` by default: a deterministic Ctrl+C)."""

    def __init__(self) -> None:
        self._real = concurrent.futures.wait
        self._changed = threading.Condition()
        self._armed: list[BaseException] = []
        self.calls = 0

    def arm(self, exc: BaseException | None = None) -> None:
        with self._changed:
            self._armed.append(exc if exc is not None else KeyboardInterrupt())

    def wait_for_calls(self, count: int) -> None:
        with self._changed:
            assert self._changed.wait_for(lambda: self.calls >= count, timeout=REAL_LIMIT)

    def __call__(self, fs: Any, timeout: float | None = None, return_when: str = "ALL") -> Any:
        with self._changed:
            self.calls += 1
            self._changed.notify_all()
            exc = self._armed.pop(0) if self._armed else None
        if exc is not None:
            raise exc
        if return_when == "ALL":
            return self._real(fs, timeout=timeout)
        return self._real(fs, timeout=timeout, return_when=return_when)


class Notices:
    def __init__(self) -> None:
        self.messages: list[str] = []
        self._changed = threading.Condition()

    def __call__(self, message: str) -> None:
        with self._changed:
            self.messages.append(message)
            self._changed.notify_all()

    def wait_for(self, count: int) -> None:
        with self._changed:
            assert self._changed.wait_for(lambda: len(self.messages) >= count, REAL_LIMIT)


class ThreadLocalClock:
    """Elapsed-time clock: +0.25 s per read, counted per thread (so each
    probe's two reads differ by exactly 0.25 s whatever the interleaving)."""

    def __init__(self) -> None:
        self._local = threading.local()
        self._lock = threading.Lock()
        self.reads = 0

    def __call__(self) -> float:
        with self._lock:
            self.reads += 1
        value: float = getattr(self._local, "value", 100.0)
        self._local.value = value + 0.25
        return value


class ScanThread(threading.Thread):
    """Runs run_scan in its own thread (the dispatcher's calling thread)."""

    def __init__(self, request: ScanRequest, deps: ScanDeps) -> None:
        super().__init__(name="scan", daemon=True)
        self.request = request
        self.deps = deps
        self.summary: Any = None
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            self.summary = run_scan(self.request, self.deps)
        except BaseException as exc:
            self.error = exc

    def begin(self) -> Self:
        self.start()
        return self

    def finish(self) -> Self:
        self.join(REAL_LIMIT)
        assert not self.is_alive(), "the scan did not finish"
        return self


class WatchedGate(_StartGate):
    """The real gate; ``cancel_returned`` is set once cancel() has returned."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.cancel_returned = threading.Event()

    def cancel(self) -> None:
        super().cancel()
        self.cancel_returned.set()

    def issued(self) -> int:
        with self._cond:
            return self._issued


class Gates:
    """Installs WatchedGate as the service's gate factory."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.made: list[WatchedGate] = []
        self.lock: Any = None
        monkeypatch.setattr(service, "new_gate", self._new_gate)

    def _new_gate(self, rate: float, pacer: Any, workers: int = 1) -> WatchedGate:
        if pacer is None:
            pacer = (
                _ratelimit.default_pacer() if workers == 1 else _ratelimit.default_threaded_pacer()
            )
        gate = WatchedGate(rate, pacer, lock=self.lock)
        self.made.append(gate)
        return gate

    @property
    def only(self) -> WatchedGate:
        assert len(self.made) == 1
        return self.made[0]


@pytest.fixture
def scripted_wait(monkeypatch: pytest.MonkeyPatch) -> ScriptedWait:
    waiter = ScriptedWait()
    monkeypatch.setattr(_dispatch, "_wait", waiter)
    return waiter


@pytest.fixture
def gates(monkeypatch: pytest.MonkeyPatch) -> Gates:
    return Gates(monkeypatch)


@pytest.fixture
def entries(monkeypatch: pytest.MonkeyPatch) -> list[list[Any]]:
    """Captures the dispatcher's plan entries, to inspect job states."""
    captured: list[list[Any]] = []
    real = _dispatch.plan_entries

    def capture(items: Any, ports: Any) -> list[Any]:
        result = real(items, ports)
        captured.append(result)
        return result

    monkeypatch.setattr(_dispatch, "plan_entries", capture)
    return captured


def _jobs(entries: list[list[Any]]) -> list[_Job]:
    assert len(entries) == 1
    return [entry for entry in entries[0] if isinstance(entry, _Job)]


# --- validation ------------------------------------------------------------------


def test_worker_limits_and_default() -> None:
    assert (DEFAULT_WORKERS, MIN_WORKERS, MAX_WORKERS) == (1, 1, 32)
    assert ScanConfig().workers == 1
    assert ScanConfig(workers=32).workers == 32


@pytest.mark.parametrize(
    ("text", "workers"), [("1", 1), ("2", 2), ("32", 32), (" 8 ", 8), ("16 ", 16)]
)
def test_parse_workers_accepts_whole_numbers_in_range(text: str, workers: int) -> None:
    assert parse_workers(text) == workers


@pytest.mark.parametrize(
    "text",
    [
        *["", " ", "+1", "-1", "1.0", "1.", ".5", "1e1", "1E1", "0x1", "1_0", "four"],
        *["\t4", "4\n", "\u00a04", "\uff14", "\u0664", "4 4", "inf", "nan"],
    ],
)
def test_parse_workers_refuses_anything_but_ascii_digits(text: str) -> None:
    with pytest.raises(ConfigError, match="workers must be a whole number, got"):
        parse_workers(text)


@pytest.mark.parametrize("text", ["00", "01", "007", " 08 "])
def test_parse_workers_refuses_leading_zeros(text: str) -> None:
    with pytest.raises(ConfigError, match="leading zeros are not allowed"):
        parse_workers(text)


@pytest.mark.parametrize("text", ["0", "33", "100", "9999", "99999", "9" * 5000])
def test_parse_workers_refuses_zero_and_too_many(text: str) -> None:
    with pytest.raises(ConfigError, match="workers must be between 1 and 32"):
        parse_workers(text)


@pytest.mark.parametrize("value", [True, False, 1.0, 4.0, "4", None, 0, 33, -1])
def test_config_refuses_non_integers_and_out_of_range_workers(value: Any) -> None:
    with pytest.raises(ConfigError, match="workers must be"):
        ScanConfig(workers=value)


def test_parse_workers_checks_numbers_too() -> None:
    assert parse_workers(4) == 4
    with pytest.raises(ConfigError):
        parse_workers(True)


class _NoSockets:
    def __call__(self, *_args: Any) -> Any:
        raise AssertionError("a socket was created")


@pytest.mark.parametrize(
    "argv",
    [
        ["--workers", "0"],
        ["--workers", "33"],
        ["--workers", "01"],
        ["--workers", "1.5"],
        ["--workers", "1e1"],
        ["--workers", ""],
        ["--workers=-1"],
        ["--workers", "-1"],
    ],
)
def test_cli_invalid_workers_exits_2_without_dns_or_sockets(
    argv: list[str], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    dns = fake_dns()
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets(), now=fixed_now)
    code = cli.main(["-p", "80", *argv, "localhost"], stdout=out, stderr=err, deps=deps)
    assert code == 2
    assert out.getvalue() == ""
    assert "workers" in err.getvalue() or "expected one argument" in err.getvalue()
    assert dns.calls == []


def test_cli_help_documents_workers() -> None:
    out = io.StringIO()
    assert cli.main(["--help"], stdout=out, stderr=io.StringIO()) == 0
    text = " ".join(out.getvalue().split())
    assert (
        "--workers N probes in flight at once, 1-32 (default 1); "
        "probe starts are still limited by --rate"
    ) in text


# --- one worker: the sequential path, no threads ------------------------------------


def test_one_worker_creates_no_threads(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("one worker must not start a thread or use the dispatcher")

    monkeypatch.setattr(threading.Thread, "start", forbidden)
    monkeypatch.setattr(service, "run_concurrent", forbidden)
    monkeypatch.setattr(concurrent.futures, "ThreadPoolExecutor", forbidden)
    net = fake_network({(A, 2): None})
    summary = run_scan(_request([A, B], (1, 2), 1), ScanDeps(socket_factory=net, now=fixed_now))
    assert [(r.address, r.port) for r in summary.results] == [(A, 1), (A, 2), (B, 1), (B, 2)]
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(socket_factory=fake_network(), now=fixed_now)
    assert cli.main(["-p", "1,2", A], stdout=out, stderr=err, deps=deps) == 0, err.getvalue()


def test_new_gate_picks_the_pacer_for_the_worker_count(limiter_time: Any) -> None:
    new_gate(4.0, None, 1)
    new_gate(4.0, None, 2)
    kinds = [type(t).__name__ for t in limiter_time.instances]
    assert kinds == ["VirtualTime", "AutoThreadedTime"]
    assert isinstance(default_threaded_pacer(), _ConditionPacer)  # the real default
    given = _SleepPacer()
    assert new_gate(4.0, given, 8)._pacer is given


# --- concurrency limits and ordering ---------------------------------------------


@pytest.mark.parametrize("workers", [2, 4, 32])
def test_never_more_than_n_sockets_open_and_submission_is_lazy(
    workers: int, scripted_wait: ScriptedWait, gates: Gates
) -> None:
    ports = tuple(range(1, 41))
    net = GatedNetwork(hold=[(A, p) for p in ports])
    scan = ScanThread(_request([A], ports, workers), ScanDeps(socket_factory=net)).begin()
    for port in ports[:workers]:
        assert net.event("connect", (A, port)).wait(REAL_LIMIT)
    seen = scripted_wait.calls
    scripted_wait.wait_for_calls(seen + 2)  # the scan thread went round its loop again
    assert gates.only.issued() == workers  # no ticket beyond the jobs in flight
    assert net.calls == workers
    assert net.peak == workers
    net.release(*[(A, p) for p in ports])
    scan.finish()
    assert scan.error is None
    assert [r.port for r in scan.summary.results] == list(ports)
    assert net.peak == workers
    assert net.all_closed()
    assert _probe_threads() == []


def test_executor_threads_are_capped_by_the_number_of_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sizes: list[int | None] = []
    real = concurrent.futures.ThreadPoolExecutor

    class Recording(real):  # type: ignore[valid-type,misc]
        def __init__(self, max_workers: int | None = None, **kwargs: Any) -> None:
            sizes.append(max_workers)
            super().__init__(max_workers=max_workers, **kwargs)

    monkeypatch.setattr(concurrent.futures, "ThreadPoolExecutor", Recording)
    net = GatedNetwork()
    run_scan(_request([A], (1, 2, 3), 32), ScanDeps(socket_factory=net))
    assert sizes == [3]
    assert len(net.threads) <= 3
    assert all(name.startswith(THREAD_NAME_PREFIX) for name in net.threads)


@pytest.mark.parametrize("run", RUNS)
@pytest.mark.parametrize("workers", [4, 32])
def test_reverse_completion_keeps_plan_order(run: int, workers: int) -> None:
    del run
    ports = tuple(range(1, workers + 1))
    net = GatedNetwork({(A, ports[0]): None}, hold=[(A, p) for p in ports])
    scan = ScanThread(_request([A], ports, workers), ScanDeps(socket_factory=net)).begin()
    for port in ports:
        assert net.event("connect", (A, port)).wait(REAL_LIMIT)
    for port in reversed(ports):
        net.release((A, port))
        assert net.event("closed", (A, port)).wait(REAL_LIMIT)
    scan.finish()
    assert net.close_order == [(A, p) for p in reversed(ports)]
    assert [r.port for r in scan.summary.results] == list(ports)
    assert scan.summary.results[0].status is ScanStatus.OPEN
    assert _probe_threads() == []


@pytest.mark.parametrize("workers", [2, 8, 32])
def test_sockets_are_created_in_plan_order_at_the_rate(workers: int, limiter_time: Any) -> None:
    ports = tuple(range(1, 25))
    net = GatedNetwork(now=_limiter_now(limiter_time))
    summary = run_scan(_request([A, B], ports, workers, rate=4.0), ScanDeps(socket_factory=net))
    plan = [(address, port) for address in (A, B) for port in ports]
    by_creation = dict(net.connect_order)
    assert [by_creation[i] for i in range(len(plan))] == plan
    assert net.created_at == [i * 0.25 for i in range(len(plan))]
    assert [(r.address, r.port) for r in summary.results] == plan
    assert type(limiter_time.last).__name__ == "AutoThreadedTime"


def test_limiter_waits_are_excluded_from_elapsed_ms_with_workers(limiter_time: Any) -> None:
    clock = ThreadLocalClock()
    net = GatedNetwork(now=_limiter_now(limiter_time))
    summary = run_scan(
        _request([A], range(1, 9), 4, rate=0.1), ScanDeps(socket_factory=net, clock=clock)
    )
    assert net.created_at == [i * 10.0 for i in range(8)]  # 70 virtual seconds of waiting
    assert [r.elapsed_ms for r in summary.results] == [250.0] * 8
    assert clock.reads == 2 * 8


def test_two_clock_reads_per_probe_when_creation_fails_with_workers() -> None:
    clock = ThreadLocalClock()
    net = GatedNetwork(create={1: OSError(24, "Too many open files")})
    summary = run_scan(_request([A], (1, 2, 3), 3), ScanDeps(socket_factory=net, clock=clock))
    assert [str(r.status) for r in summary.results] == ["closed", "error", "closed"]
    assert summary.results[1].error is not None
    assert summary.results[1].error.errno == 24
    assert clock.reads == 6


@pytest.mark.parametrize("workers", [2, 5, 32])
def test_results_equal_the_one_worker_results(workers: int, fake_dns: Callable[..., Any]) -> None:
    targets = ["missing.test", A, "dual.test", "10.0.0.4/30", "gone.test", "fd00::/127"]
    dns_table = {"dual.test": ["10.0.0.6", "fd00::6"]}
    outcomes = {
        (A, 22): None,
        ("10.0.0.6", 80): TimeoutError,
        ("fd00::6", 22): PermissionError,
        ("10.0.0.5", 80): None,
    }

    def scan(count: int) -> Any:
        return run_scan(
            _request(targets, (22, 80), count),
            ScanDeps(
                getaddrinfo=fake_dns(dns_table),
                socket_factory=GatedNetwork(outcomes),
                clock=ThreadLocalClock(),
            ),
        )

    one, many = scan(1), scan(workers)
    assert many.results == one.results
    assert many.skipped == one.skipped
    assert [r.target for r in many.results][:2] == ["missing.test", A]
    assert many.results[-1].target == "fd00::/127"


def test_dns_stays_sequential_and_finishes_before_any_socket(
    fake_dns: Callable[..., Any],
) -> None:
    net = GatedNetwork()
    inner = fake_dns({f"h{i}.test": [f"10.0.1.{i}"] for i in range(6)})
    lock = threading.Lock()
    calls: list[tuple[str, int, int]] = []
    active = [0]

    def dns(*args: Any, **kwargs: Any) -> Any:
        with lock:
            active[0] += 1
            calls.append((threading.current_thread().name, active[0], net.calls))
        try:
            return inner(*args, **kwargs)
        finally:
            with lock:
                active[0] -= 1

    summary = run_scan(
        _request([f"h{i}.test" for i in range(6)], (1, 2), 8),
        ScanDeps(getaddrinfo=dns, socket_factory=net),
    )
    assert len(summary.results) == 12
    assert len(calls) == 6
    assert all(concurrent_lookups == 1 for _name, concurrent_lookups, _ in calls)
    assert all(sockets_before == 0 for _name, _, sockets_before in calls)
    assert not any(name.startswith(THREAD_NAME_PREFIX) for name, _, _ in calls)


def test_safety_refusal_with_workers_creates_no_socket_or_thread() -> None:
    net = GatedNetwork()
    with pytest.raises(SafetyViolation):
        run_scan(_request([A, "100.64.0.1"], (1,), 8), ScanDeps(socket_factory=net))
    assert net.calls == 0
    assert _probe_threads() == []


def test_only_placeholders_need_no_executor(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("no executor is needed")

    monkeypatch.setattr(concurrent.futures, "ThreadPoolExecutor", forbidden)
    placeholder = ScanResult(
        target="gone.test", address=None, port=None, status=ScanStatus.UNRESOLVED
    )
    outcome = run_concurrent(
        [placeholder],
        (80,),
        workers=4,
        timeout=1.0,
        gate=_StartGate(4.0, _ConditionPacer()),
        socket_factory=None,
        clock=None,
        notice=None,
    )
    assert outcome.results == (placeholder,)
    assert outcome.interrupt is None


# --- job states --------------------------------------------------------------------


def _address(ip: str = A) -> ResolvedAddress:
    return ResolvedAddress(socket.AF_INET, ipaddress.IPv4Address(ip), (ip, 0))


def _result(port: int) -> ScanResult:
    return ScanResult(target="t", address=A, port=port, status=ScanStatus.CLOSED, elapsed_ms=1.0)


def test_job_state_is_derived_from_three_facts() -> None:
    job = _Job(0, "t", _address(), 80)
    assert (job.start_attempted, job.socket_created, job.result_recorded) == (False,) * 3
    assert job.state is JobState.NOT_STARTED
    job.mark_attempted()
    assert job.state is JobState.NOT_STARTED  # attempted, but the factory never returned
    job.mark_created()
    assert job.state is JobState.ABANDONED
    job.result = _result(80)
    assert job.result_recorded
    assert job.state is JobState.COMPLETED


def _placeholder(name: str) -> ScanResult:
    return ScanResult(target=name, address=None, port=None, status=ScanStatus.UNRESOLVED)


def _job(position: int, state: str) -> _Job:
    job = _Job(position, "t", _address(), 1000 + position)
    if state in {"C", "A"}:
        job.mark_attempted()
        job.mark_created()
    if state == "C":
        job.result = _result(1000 + position)
    return job


@pytest.mark.parametrize(
    ("layout", "kept"),
    [
        ("P C C P", "P C C P"),  # nothing interrupted: every row
        ("P C N C P", "P C C"),  # R1 gap; R2 drops the later placeholder
        ("C A P C", "C C"),  # an abandoned job hides later placeholders
        ("N P", ""),
        ("P P", "P P"),
        ("C P N P C", "C P C"),
        ("A C", "C"),
    ],
)
def test_assembly_rules_r1_r2_r3(layout: str, kept: str) -> None:
    entries: list[Any] = []
    for i, code in enumerate(layout.split()):
        entry: Any = _placeholder(f"p{i}") if code == "P" else _job(i, code)
        entries.append(entry)
    rows = assemble(entries)
    expected = [entry if isinstance(entry, ScanResult) else entry.result for entry in entries]
    kept_rows = ["P" if row.status is ScanStatus.UNRESOLVED else "C" for row in rows]
    assert " ".join(kept_rows) == kept
    assert all(row in expected for row in rows)


def test_factory_oserror_is_a_completed_error_row_not_abandoned(entries: list[Any]) -> None:
    net = GatedNetwork(create={1: OSError(24, "Too many open files")})
    summary = run_scan(_request([A], (1, 2, 3), 3), ScanDeps(socket_factory=net))
    assert [str(r.status) for r in summary.results] == ["closed", "error", "closed"]
    job = _jobs(entries)[1]
    assert (job.start_attempted, job.socket_created, job.result_recorded) == (True, False, True)
    assert job.state is JobState.COMPLETED
    assert net.all_closed()


def _stalled_gate_scan(
    virtual_time: Any, net: GatedNetwork, targets: Sequence[str] = (A,)
) -> tuple[ScanThread, Any]:
    """Three jobs at rate 4 on a clock that only the test advances: job 0
    starts at once, job 1 waits for 0.25 s, job 2 for 0.5 s."""
    clock = virtual_time()
    scan = ScanThread(
        _request(targets, (1, 2, 3), 3, rate=4.0),
        ScanDeps(getaddrinfo=_no_dns, socket_factory=net, pacer=clock),
    ).begin()
    clock.wait_for(lambda c: c.waiting(1, deadline=True))
    return scan, clock


@pytest.mark.parametrize("run", RUNS)
def test_unexpected_factory_exception_is_not_started_and_reraised(
    run: int, virtual_time: Any, entries: list[Any]
) -> None:
    del run
    net = GatedNetwork(create={1: RuntimeError("factory bug")})
    scan, clock = _stalled_gate_scan(virtual_time, net)
    clock.advance_to(0.25)  # admit job 1; job 2 keeps waiting for 0.5
    scan.finish()
    assert isinstance(scan.error, RuntimeError)
    assert str(scan.error) == "factory bug"
    states = [job.state for job in _jobs(entries)]
    assert states == [JobState.COMPLETED, JobState.NOT_STARTED, JobState.NOT_STARTED]
    job = _jobs(entries)[1]
    assert (job.start_attempted, job.socket_created) == (True, False)
    assert net.calls == 2
    assert net.all_closed()
    assert _probe_threads() == []


@pytest.mark.parametrize("run", RUNS)
def test_keyboard_interrupt_from_the_factory_is_ctrl_c_and_not_started(
    run: int, virtual_time: Any, entries: list[Any]
) -> None:
    del run
    net = GatedNetwork(create={1: KeyboardInterrupt()})
    scan, clock = _stalled_gate_scan(virtual_time, net, targets=(A, "gone.test"))
    clock.advance_to(0.25)
    scan.finish()
    assert isinstance(scan.error, ScanInterrupted)
    summary = scan.error.summary
    assert summary.interrupted is True
    assert [(r.target, r.port) for r in summary.results] == [(A, 1)]  # placeholder dropped
    assert [job.state for job in _jobs(entries)] == [
        JobState.COMPLETED,
        JobState.NOT_STARTED,
        JobState.NOT_STARTED,
    ]
    assert net.all_closed()


def test_keyboard_interrupt_after_creation_is_abandoned(entries: list[Any]) -> None:
    net = GatedNetwork({(A, 2): KeyboardInterrupt}, hold=[(A, 2)])
    scan = ScanThread(_request([A], (1, 2), 2), ScanDeps(socket_factory=net)).begin()
    assert net.event("connect", (A, 1)).wait(REAL_LIMIT)
    assert net.event("closed", (A, 1)).wait(REAL_LIMIT)
    net.release((A, 2))
    scan.finish()
    assert isinstance(scan.error, ScanInterrupted)
    assert [r.port for r in scan.error.summary.results] == [1]
    job = _jobs(entries)[1]
    assert (job.start_attempted, job.socket_created, job.result_recorded) == (True, True, False)
    assert job.state is JobState.ABANDONED
    assert net.all_closed()
    assert _probe_threads() == []


# --- cancellation racing socket creation (the two outcomes) ---------------------------


@pytest.mark.parametrize("run", RUNS)
def test_ctrl_c_racing_creation_creation_wins(
    run: int,
    scripted_wait: ScriptedWait,
    gates: Gates,
    probe_lock: Any,
    entries: list[Any],
) -> None:
    del run
    lock = probe_lock()
    gates.lock = lock
    release_creation = threading.Event()
    net = GatedNetwork(create={1: release_creation})
    scan = ScanThread(_request([A], (1, 2), 2), ScanDeps(socket_factory=net)).begin()
    assert net.event("creating", 1).wait(REAL_LIMIT)  # job 1 holds the gate, mid-creation
    scripted_wait.wait_for_calls(1)  # both jobs submitted; the scan thread is polling
    lock.attempting("scan").clear()
    scripted_wait.arm()
    assert lock.attempting("scan").wait(REAL_LIMIT)  # cancel() is waiting for the gate
    assert not gates.only.cancel_returned.is_set()
    release_creation.set()
    scan.finish()
    assert gates.only.cancel_returned.is_set()
    assert isinstance(scan.error, ScanInterrupted)
    assert [r.port for r in scan.error.summary.results] == [1, 2]  # the started probe completed
    assert [job.state for job in _jobs(entries)] == [JobState.COMPLETED, JobState.COMPLETED]
    assert net.calls == 2
    assert net.all_closed()
    assert _probe_threads() == []


@pytest.mark.parametrize("run", RUNS)
def test_ctrl_c_before_admission_cancel_wins(
    run: int,
    virtual_time: Any,
    scripted_wait: ScriptedWait,
    gates: Gates,
    entries: list[Any],
) -> None:
    del run
    cancelled = threading.Event()
    net = GatedNetwork(forbidden=cancelled)
    scan, _clock = _stalled_gate_scan(virtual_time, net)  # jobs 1 and 2 wait for the rate
    gate = gates.only
    scripted_wait.arm()
    assert gate.cancel_returned.wait(REAL_LIMIT)
    cancelled.set()  # from now on any socket creation fails the test
    scan.finish()
    assert isinstance(scan.error, ScanInterrupted)
    assert [r.port for r in scan.error.summary.results] == [1]
    assert [job.state for job in _jobs(entries)] == [
        JobState.COMPLETED,
        JobState.NOT_STARTED,
        JobState.NOT_STARTED,
    ]
    assert [job.start_attempted for job in _jobs(entries)] == [True, False, False]
    assert net.calls == 1
    assert _probe_threads() == []


# --- interruption: R1-R4, R6 ---------------------------------------------------------


def _ordered_now(log: list[list[str]]) -> Callable[[], datetime]:
    moments = [datetime(2026, 1, 1, tzinfo=UTC)]

    def now() -> datetime:
        log.append(_probe_threads())
        moments.append(moments[-1] + timedelta(seconds=1))
        return moments[-2]

    return now


@pytest.mark.parametrize("run", RUNS)
def test_completed_results_keep_gaps_and_placeholders_follow_r2(
    run: int, entries: list[Any]
) -> None:
    del run
    notices = Notices()
    threads_at_now: list[list[str]] = []
    net = GatedNetwork({(A, 1): KeyboardInterrupt}, hold=[(A, 1), (A, 3)])
    deps = ScanDeps(socket_factory=net, notice=notices, now=_ordered_now(threads_at_now))
    request = _request(["missing.test", A, "gone.test"], (1, 2, 3), 3)
    scan = ScanThread(request, ScanDeps(**{**_fields(deps), "getaddrinfo": _no_dns})).begin()
    assert net.event("closed", (A, 2)).wait(REAL_LIMIT)  # job 1 completed
    assert net.event("connect", (A, 3)).wait(REAL_LIMIT)  # job 2 is running
    net.release((A, 1))  # job 0 now raises KeyboardInterrupt in connect(): abandoned
    notices.wait_for(1)
    assert notices.messages == [
        "interrupted; waiting for 1 running probe(s) to finish (each stops within 3 s)"
    ]
    net.release((A, 3))  # job 2 drains and completes
    scan.finish()
    assert isinstance(scan.error, ScanInterrupted)
    summary = scan.error.summary
    assert summary.interrupted is True
    assert [(r.target, r.port) for r in summary.results] == [
        ("missing.test", None),  # every job before it completed (there were none)
        (A, 2),  # R1: kept despite the gap at port 1
        (A, 3),  # completed while draining
    ]  # "gone.test" dropped: job 0 never completed (R2)
    assert [job.state for job in _jobs(entries)] == [
        JobState.ABANDONED,
        JobState.COMPLETED,
        JobState.COMPLETED,
    ]
    assert threads_at_now[-1] == []  # R4: finished_at read after every worker finished
    assert summary.finished_at > summary.started_at
    assert net.all_closed()


def _no_dns(host: str, *_args: Any, **_kwargs: Any) -> Any:
    raise socket.gaierror(getattr(socket, "EAI_NONAME", -2), "Name or service not known")


def _fields(deps: ScanDeps) -> dict[str, Any]:
    return {name: getattr(deps, name) for name in ScanDeps.__dataclass_fields__}


@pytest.mark.parametrize("run", RUNS)
def test_second_ctrl_c_while_draining_keeps_draining(run: int, scripted_wait: ScriptedWait) -> None:
    del run
    notices = Notices()
    net = GatedNetwork(hold=[(A, 1), (A, 2)])
    scan = ScanThread(
        _request([A], (1, 2), 2), ScanDeps(socket_factory=net, notice=notices)
    ).begin()
    assert net.event("connect", (A, 1)).wait(REAL_LIMIT)
    assert net.event("connect", (A, 2)).wait(REAL_LIMIT)
    scripted_wait.arm()  # first Ctrl+C
    notices.wait_for(1)
    scripted_wait.arm()  # second Ctrl+C, while draining
    notices.wait_for(2)
    assert scan.is_alive()  # still draining
    net.release((A, 1), (A, 2))
    scan.finish()
    assert notices.messages == [
        "interrupted; waiting for 2 running probe(s) to finish (each stops within 3 s)",
        "still waiting for running probes to finish (each stops within 3 s)",
    ]
    assert isinstance(scan.error, ScanInterrupted)
    assert [r.port for r in scan.error.summary.results] == [1, 2]
    assert net.all_closed()
    assert _probe_threads() == []


@pytest.mark.parametrize("presses", [1, 2])
def test_ctrl_c_during_the_final_shutdown_is_absorbed(
    presses: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = concurrent.futures.ThreadPoolExecutor
    remaining = [presses]

    class Interrupting(real):  # type: ignore[valid-type,misc]
        def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
            if wait and remaining[0]:
                remaining[0] -= 1
                raise KeyboardInterrupt
            super().shutdown(wait=wait, cancel_futures=cancel_futures)

    monkeypatch.setattr(concurrent.futures, "ThreadPoolExecutor", Interrupting)
    notices = Notices()
    net = GatedNetwork()
    with pytest.raises(ScanInterrupted) as info:
        run_scan(_request([A], (1, 2, 3), 2), ScanDeps(socket_factory=net, notice=notices))
    assert [r.port for r in info.value.summary.results] == [1, 2, 3]
    assert info.value.summary.interrupted is True
    expected = [] if presses == 1 else ["still waiting for running probes to finish"]
    assert [m.split(" (")[0] for m in notices.messages] == expected
    assert _probe_threads() == []


def test_without_a_notice_callback_nothing_is_printed(
    scripted_wait: ScriptedWait, capsys: pytest.CaptureFixture[str]
) -> None:
    net = GatedNetwork(hold=[(A, 1)])
    scan = ScanThread(_request([A], (1, 2), 2), ScanDeps(socket_factory=net)).begin()
    assert net.event("connect", (A, 1)).wait(REAL_LIMIT)
    scripted_wait.arm()
    scripted_wait.wait_for_calls(scripted_wait.calls + 2)  # draining
    net.release((A, 1))
    scan.finish()
    assert isinstance(scan.error, ScanInterrupted)
    assert capsys.readouterr() == ("", "")


# --- unexpected exceptions (R5) -------------------------------------------------------


@pytest.mark.parametrize("run", RUNS)
def test_lowest_plan_position_exception_is_reraised_after_draining(run: int) -> None:
    del run
    net = GatedNetwork({(A, 2): RuntimeError("early"), (A, 3): ValueError("late")}, hold=[(A, 2)])
    scan = ScanThread(_request([A], (1, 2, 3), 3), ScanDeps(socket_factory=net)).begin()
    assert net.event("closed", (A, 3)).wait(REAL_LIMIT)  # the later job failed first
    net.release((A, 2))
    scan.finish()
    assert isinstance(scan.error, RuntimeError)
    assert str(scan.error) == "early"
    assert net.all_closed()
    assert _probe_threads() == []


def test_an_exception_in_the_calling_thread_wins(scripted_wait: ScriptedWait) -> None:
    net = GatedNetwork({(A, 2): ValueError("job")}, hold=[(A, 1), (A, 2)])
    scan = ScanThread(_request([A], (1, 2), 2), ScanDeps(socket_factory=net)).begin()
    assert net.event("connect", (A, 1)).wait(REAL_LIMIT)
    assert net.event("connect", (A, 2)).wait(REAL_LIMIT)  # both running, neither finished
    scripted_wait.arm(RuntimeError("main"))
    scripted_wait.wait_for_calls(scripted_wait.calls + 2)  # raised while collecting, then draining
    net.release((A, 1), (A, 2))
    scan.finish()
    assert isinstance(scan.error, RuntimeError)
    assert str(scan.error) == "main"
    assert _probe_threads() == []


def test_cli_internal_error_with_workers_exits_1_without_a_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fixed_now: Any
) -> None:
    monkeypatch.chdir(tmp_path)
    net = GatedNetwork({(A, 2): RuntimeError("bug")})
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        ["-p", "1-3", "--workers", "3", "-o", "r.json", "--format", "json", A],
        stdout=out,
        stderr=err,
        deps=ScanDeps(socket_factory=net, now=fixed_now),
    )
    assert code == 1
    assert "internal error: RuntimeError: bug" in err.getvalue()
    assert not (tmp_path / "reports" / "r.json").exists()
    assert out.getvalue() == ""
    assert _probe_threads() == []


# --- CLI ------------------------------------------------------------------------------


def test_cli_workers_report_matches_one_worker(fixed_now: Any) -> None:
    def report(workers: str) -> list[dict[str, Any]]:
        out, err = io.StringIO(), io.StringIO()
        net = GatedNetwork({(A, 2): None, (B, 1): TimeoutError})
        code = cli.main(
            ["-p", "1-3", "--workers", workers, "--format", "json", A, B],
            stdout=out,
            stderr=err,
            deps=ScanDeps(socket_factory=net, now=fixed_now, clock=ThreadLocalClock()),
        )
        assert code == 0, err.getvalue()
        assert err.getvalue() == ""
        data: dict[str, Any] = json.loads(out.getvalue())
        assert data["schema_version"] == 1
        return list(data["results"])

    assert report("6") == report("1")


def test_cli_prints_drain_notices_and_reports_partial_results(
    scripted_wait: ScriptedWait, fixed_now: Any
) -> None:
    net = GatedNetwork(hold=[(A, 2)])
    out, err = io.StringIO(), io.StringIO()
    codes: list[int] = []
    runner = threading.Thread(
        target=lambda: codes.append(
            cli.main(
                ["-p", "1,2", "--workers", "2", "--show-closed", A],
                stdout=out,
                stderr=err,
                deps=ScanDeps(socket_factory=net, now=fixed_now),
            )
        ),
        name="cli",
        daemon=True,
    )
    runner.start()
    assert net.event("connect", (A, 2)).wait(REAL_LIMIT)
    assert net.event("closed", (A, 1)).wait(REAL_LIMIT)
    scripted_wait.arm()
    scripted_wait.wait_for_calls(scripted_wait.calls + 2)
    net.release((A, 2))
    runner.join(REAL_LIMIT)
    assert codes == [130]
    assert err.getvalue().splitlines() == [
        "netsentinel: interrupted; waiting for 1 running probe(s) to finish "
        "(each stops within 3 s)",
        "netsentinel: interrupted; reporting partial results",
    ]
    assert "INTERRUPTED" in out.getvalue()
    assert f"{A}  1" in out.getvalue()
    assert f"{A}  2" in out.getvalue()
    assert _probe_threads() == []


def test_cli_keeps_a_callers_notice_callback(scripted_wait: ScriptedWait, fixed_now: Any) -> None:
    notices = Notices()
    net = GatedNetwork(hold=[(A, 2)])
    out, err = io.StringIO(), io.StringIO()
    codes: list[int] = []
    deps = ScanDeps(socket_factory=net, now=fixed_now, notice=notices)
    runner = threading.Thread(
        target=lambda: codes.append(
            cli.main(["-p", "1,2", "--workers", "2", A], stdout=out, stderr=err, deps=deps)
        ),
        name="cli",
        daemon=True,
    )
    runner.start()
    assert net.event("connect", (A, 2)).wait(REAL_LIMIT)
    scripted_wait.arm()
    notices.wait_for(1)
    net.release((A, 2))
    runner.join(REAL_LIMIT)
    assert codes == [130]
    assert notices.messages[0].startswith("interrupted; waiting for")
    assert err.getvalue() == "netsentinel: interrupted; reporting partial results\n"
