"""Global probe-start rate limiting. Private to NetSentinel.

``_StartGate`` admits probes one at a time, in ticket order, and creates each
probe's socket while holding its lock. Socket ``k + 1`` is therefore created
no earlier than ``interval`` seconds after socket ``k`` *finished* being
created: a thread paused anywhere outside the gate can only make the gap
longer, never shorter. The guarantee is about the socket-creation boundary;
the SYN is sent later by ``connect()``, outside the gate, so the operating
system can still shift the exact emission time.

Cancellation shares the same lock, so a race between ``cancel()`` and
socket creation has exactly two outcomes: creation took the lock first and
the probe counts as started, or cancellation took it first and no socket is
created. No socket is ever created after ``cancel()`` has returned.

Waiting goes through a ``_Pacer``, so tests can drive the gate with virtual
time while every line of the gate itself still runs.
"""

import threading
import time
from collections.abc import Callable
from typing import Final, Protocol

# Longest single wait of ``_ConditionPacer``. On Windows a Ctrl+C is not
# delivered while a thread is blocked in ``Condition.wait``, so a thread that
# waits there (the calling thread does, during banner collection with several
# workers) would otherwise notice it only when the whole wait ends.
WAIT_SLICE_SECONDS: Final = 0.1


class _Pacer(Protocol):
    """The gate's only source of time.

    ``wait`` is always called with ``condition`` held. ``deadline`` is a
    ``monotonic()`` value, or ``None`` to wait until notified. ``wait`` may
    return early; the gate re-checks everything after each return. ``who`` is
    the waiting ticket, used only to label waiters in tests.
    """

    def monotonic(self) -> float: ...

    def sleep(self, seconds: float) -> None: ...

    def wait(self, condition: threading.Condition, deadline: float | None, who: int) -> None: ...


class _SleepPacer:
    """Pacer for one worker in the main thread.

    It waits with ``time.sleep``, which Ctrl+C interrupts on every operating
    system. Keeping the gate's lock while sleeping is harmless because no
    other thread uses the gate.
    """

    def __init__(
        self,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._monotonic = monotonic
        self._sleep = sleep

    def monotonic(self) -> float:
        return self._monotonic()

    def sleep(self, seconds: float) -> None:
        self._sleep(seconds)

    def wait(self, condition: threading.Condition, deadline: float | None, who: int) -> None:
        del condition  # one thread: nobody else can notify it
        if deadline is None:
            raise RuntimeError(
                f"probe {who} would wait for another worker, but this pacer has only one"
            )
        delay = deadline - self.monotonic()
        if delay > 0:
            self.sleep(delay)


class _ConditionPacer:
    """Pacer for several worker threads (used from P1.3 on).

    It waits on the gate's condition, which releases the gate's lock, so a
    ticket advance or ``cancel()`` wakes waiters at once. Each wait lasts at
    most ``WAIT_SLICE_SECONDS``, so it may return before the deadline or a
    notification; the gate re-checks cancellation, its ticket and the
    deadline after every return, so pacing and ordering are unchanged and a
    Ctrl+C in the waiting thread is noticed within one slice.
    """

    def __init__(
        self,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._monotonic = monotonic
        self._sleep = sleep

    def monotonic(self) -> float:
        return self._monotonic()

    def sleep(self, seconds: float) -> None:
        self._sleep(seconds)

    def wait(self, condition: threading.Condition, deadline: float | None, who: int) -> None:
        del who
        if deadline is None:
            condition.wait(timeout=WAIT_SLICE_SECONDS)
            return
        delay = deadline - self.monotonic()
        if delay > 0:
            condition.wait(timeout=min(delay, WAIT_SLICE_SECONDS))


class _StartGate:
    """One ticket-ordered gate per scan; see the module docstring.

    ``lock`` is a private test hook for an instrumented lock; it must behave
    like a plain, non-reentrant ``threading.Lock``.
    """

    def __init__(self, rate: float, pacer: _Pacer, *, lock: threading.Lock | None = None) -> None:
        if not rate > 0:
            raise ValueError("rate must be positive")
        self._interval = 1.0 / rate
        self._pacer = pacer
        self._cond = threading.Condition(lock if lock is not None else threading.Lock())
        # All guarded by _cond.
        self._cancelled = False
        self._issued = 0
        self._next_ticket = 0
        self._last_end: float | None = None

    @property
    def interval(self) -> float:
        """Minimum seconds from the end of one socket creation to the next."""
        return self._interval

    @property
    def cancelled(self) -> bool:
        with self._cond:
            return self._cancelled

    def issue(self) -> int:
        """Hand out the next ticket. Tickets follow plan order."""
        with self._cond:
            ticket = self._issued
            self._issued += 1
            return ticket

    def cancel(self) -> None:
        """Stop all further socket creation and wake every waiter.

        Takes the same lock as ``open``: if a socket is being created right
        now, this waits until that creation has finished.
        """
        with self._cond:
            self._cancelled = True
            self._cond.notify_all()

    def open[T](
        self, ticket: int, create: Callable[[], T], on_start: Callable[[], None]
    ) -> T | None:
        """Wait for ``ticket``'s turn and the rate limit, then create its socket.

        ``on_start`` runs immediately before ``create``; both run with the
        gate's lock held. Returns what ``create`` returned, or ``None`` if the
        gate was cancelled first (the probe never started and has no result).
        Exceptions from ``on_start`` or ``create`` propagate after the ticket
        has been released, so later tickets are never stuck behind them.
        """
        with self._cond:
            if ticket < self._next_ticket:
                raise ValueError(f"ticket {ticket} has already been used")
            while True:
                if self._cancelled:
                    return None
                if ticket != self._next_ticket:
                    self._pacer.wait(self._cond, None, ticket)
                    continue
                # One expression for the deadline, used by both the check
                # and the wait, so rounding cannot put them out of step.
                deadline = None if self._last_end is None else self._last_end + self._interval
                if deadline is None or self._pacer.monotonic() >= deadline:
                    break
                self._pacer.wait(self._cond, deadline, ticket)
            # The lock is held, without a break, from the last cancellation
            # check until create() has returned.
            try:
                on_start()
                return create()
            finally:
                self._last_end = self._pacer.monotonic()
                self._next_ticket += 1
                self._cond.notify_all()


def default_pacer() -> _Pacer:
    """Return the real pacer for a one-worker scan."""
    return _SleepPacer()


def default_threaded_pacer() -> _Pacer:
    """Return the real pacer for a scan with several worker threads."""
    return _ConditionPacer()


def new_gate(rate: float, pacer: _Pacer | None, workers: int = 1) -> _StartGate:
    """Build the start gate for one scan.

    ``None`` means the default pacer for ``workers``: the sleeping pacer for
    one worker, the condition-waiting pacer for more. A given pacer is used
    as is and must suit the worker count. Both defaults are looked up when
    called, so tests can replace them.
    """
    if pacer is None:
        pacer = default_pacer() if workers == 1 else default_threaded_pacer()
    return _StartGate(rate, pacer)
