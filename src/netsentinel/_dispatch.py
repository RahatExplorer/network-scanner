"""Bounded concurrent probing. Private to NetSentinel.

``run_concurrent`` runs the probes of a scan plan in a pool of at most
``workers`` threads. It is only used for more than one worker; one worker
keeps the sequential path in the calling thread.

Ordering and limits:

* Jobs are submitted lazily, in plan order, and never more than ``workers``
  are outstanding at once. Each job closes its socket before it finishes, so
  at most ``workers`` probe sockets are ever open.
* The calling thread takes each job's ticket from the scan's single start
  gate immediately before submitting it, so tickets follow plan order. Every
  socket is created inside the gate, so creation follows ticket order and
  the rate limit whichever thread runs which job.
* Results are assembled in plan order from per-job state, never in the order
  in which jobs finish.

Job states, derived after the job's thread has finished with it:

* COMPLETED: the probe returned a result.
* ABANDONED: the socket factory returned a socket, but no result was
  recorded (the job raised after creating its socket).
* NOT_STARTED: no socket was created: the gate was cancelled first, the
  factory raised, or the job never ran.

Interruption (Ctrl+C in the calling thread, or ``KeyboardInterrupt`` raised
by a job) and unexpected job exceptions abort the run:

1. no further job is submitted;
2. the gate is cancelled first: a socket being created right now finishes
   and its probe runs to the end; no other socket is created;
3. jobs that have not started are cancelled;
4. running jobs are drained (they finish or time out) and every thread is
   joined. Another Ctrl+C while draining only produces a notice; draining
   always completes.

After an interruption the result keeps every COMPLETED probe in plan order
(gaps allowed) and an unresolved placeholder only if every job before it
completed; NOT_STARTED and ABANDONED probes have no row. After an unexpected
exception, the exception raised in the calling thread, or else the one from
the job with the lowest plan position, is re-raised once draining is done.
The calling thread only ever waits in short polls (``POLL_SECONDS``), so
Ctrl+C is noticed promptly on every operating system.
"""

import concurrent.futures
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Final

from netsentinel._ratelimit import _StartGate
from netsentinel.models import ResolvedAddress, ScanResult, Target
from netsentinel.scanner import Clock, SocketFactory, _probe

POLL_SECONDS: Final = 0.1
THREAD_NAME_PREFIX: Final = "netsentinel-probe"

# Every wait of the calling thread goes through this name, so tests can
# deliver a deterministic "Ctrl+C" at a chosen wait.
_wait = concurrent.futures.wait

type Notice = Callable[[str], None]


class JobState(Enum):
    NOT_STARTED = "not started"
    COMPLETED = "completed"
    ABANDONED = "abandoned"


class _Job:
    """One planned probe. Written by at most one worker thread at a time;
    read by the calling thread only after that thread is done with it."""

    __slots__ = (
        "address",
        "error",
        "label",
        "port",
        "position",
        "result",
        "socket_created",
        "start_attempted",
        "ticket",
    )

    def __init__(self, position: int, label: str, address: ResolvedAddress, port: int) -> None:
        self.position = position
        self.label = label
        self.address = address
        self.port = port
        self.ticket: int | None = None
        self.start_attempted = False
        self.socket_created = False
        self.result: ScanResult | None = None
        self.error: BaseException | None = None

    def mark_attempted(self) -> None:
        """Called inside the gate immediately before the socket factory."""
        self.start_attempted = True

    def mark_created(self) -> None:
        """Called inside the gate after the socket factory returned a socket."""
        self.socket_created = True

    @property
    def result_recorded(self) -> bool:
        return self.result is not None

    @property
    def state(self) -> JobState:
        if self.result is not None:
            return JobState.COMPLETED
        if self.socket_created:
            return JobState.ABANDONED
        return JobState.NOT_STARTED


type _Entry = ScanResult | _Job


@dataclass(frozen=True, slots=True)
class DispatchOutcome:
    """Results in plan order; ``interrupt`` is set if the run was interrupted."""

    results: tuple[ScanResult, ...]
    interrupt: KeyboardInterrupt | None = None


def plan_entries(items: Sequence[Target | ScanResult], ports: Sequence[int]) -> list[_Entry]:
    """Flatten a plan into placeholders and one job per (address, port)."""
    entries: list[_Entry] = []
    for item in items:
        if isinstance(item, ScanResult):
            entries.append(item)
            continue
        for address in item.addresses:
            for port in ports:
                entries.append(_Job(len(entries), item.label, address, port))
    return entries


def assemble(entries: Sequence[_Entry]) -> tuple[ScanResult, ...]:
    """Build the result rows in plan order.

    Every COMPLETED job keeps its row, with gaps where other jobs did not
    complete (R1). A placeholder keeps its row only if every job before it
    completed (R2). NOT_STARTED and ABANDONED jobs have no row (R3). After a
    run that was not interrupted every job completed, so every row is kept.
    """
    results: list[ScanResult] = []
    all_completed = True
    for entry in entries:
        if isinstance(entry, ScanResult):
            if all_completed:
                results.append(entry)
        elif entry.result is not None:
            results.append(entry.result)
        else:
            all_completed = False
    return tuple(results)


class _Run:
    """One concurrent execution; see the module docstring."""

    def __init__(
        self,
        jobs: list[_Job],
        *,
        workers: int,
        timeout: float,
        gate: _StartGate,
        socket_factory: SocketFactory | None,
        clock: Clock | None,
        notice: Notice | None,
    ) -> None:
        self.jobs = jobs
        self.workers = workers
        self.timeout = timeout
        self.gate = gate
        self.socket_factory = socket_factory
        self.clock = clock
        self.notice = notice
        self.outstanding: dict[concurrent.futures.Future[None], _Job] = {}
        self.interrupt: KeyboardInterrupt | None = None
        self.failure: BaseException | None = None
        self.aborted = False

    def execute(self) -> None:
        executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=min(self.workers, len(self.jobs)),
            thread_name_prefix=THREAD_NAME_PREFIX,
        )
        try:
            self._submit_and_collect(executor)
        except KeyboardInterrupt as exc:
            self.interrupt = exc
        except BaseException as exc:  # noqa: BLE001 - re-raised after draining
            self.failure = exc
        self._finish(executor)
        if self.failure is not None:
            raise self.failure
        error = self._first_job_error()
        if error is not None:
            raise error

    def _run_job(self, job: _Job) -> None:
        """Runs in a worker thread; never raises."""
        try:
            job.result = _probe(
                job.label,
                job.address,
                job.port,
                timeout=self.timeout,
                socket_factory=self.socket_factory,
                clock=self.clock,
                gate=self.gate,
                ticket=job.ticket,
                on_attempt=job.mark_attempted,
                on_created=job.mark_created,
            )
        except BaseException as exc:  # noqa: BLE001 - handed to the calling thread
            job.error = exc

    def _submit_and_collect(self, executor: concurrent.futures.ThreadPoolExecutor) -> None:
        submitted = 0
        while True:
            while submitted < len(self.jobs) and len(self.outstanding) < self.workers:
                job = self.jobs[submitted]
                submitted += 1
                job.ticket = self.gate.issue()
                self.outstanding[executor.submit(self._run_job, job)] = job
            if not self.outstanding:
                return
            done, _ = _wait(
                self.outstanding,
                timeout=POLL_SECONDS,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            failed = False
            for future in done:
                job = self.outstanding.pop(future)
                if isinstance(job.error, KeyboardInterrupt) and self.interrupt is None:
                    self.interrupt = job.error  # treated exactly like Ctrl+C
                failed = failed or job.error is not None
            if failed:
                return

    def _aborting(self) -> bool:
        return (
            self.interrupt is not None
            or self.failure is not None
            or any(job.error is not None for job in self.jobs)
        )

    def _finish(self, executor: concurrent.futures.ThreadPoolExecutor) -> None:
        """Abort if needed, then drain. Ctrl+C never cuts this short."""
        while True:
            try:
                if self._aborting() and not self.aborted:
                    self._abort(executor)
                self._drain(executor)
            except KeyboardInterrupt as exc:
                if self.interrupt is None:
                    self.interrupt = exc  # the abort runs on the next pass
                else:
                    self._say(
                        "still waiting for running probes to finish "
                        f"(each stops within {self.timeout:g} s)"
                    )
            else:
                return

    def _abort(self, executor: concurrent.futures.ThreadPoolExecutor) -> None:
        # The gate first: from here on no socket can be created, and a
        # creation already under way completes before cancel() returns.
        self.gate.cancel()
        for future in self.outstanding:
            future.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
        running = sum(1 for future in self.outstanding if not future.done())
        self.aborted = True
        if self.interrupt is not None and running:
            self._say(
                f"interrupted; waiting for {running} running probe(s) to finish "
                f"(each stops within {self.timeout:g} s)"
            )

    def _drain(self, executor: concurrent.futures.ThreadPoolExecutor) -> None:
        while running := [future for future in self.outstanding if not future.done()]:
            _wait(running, timeout=POLL_SECONDS)
        executor.shutdown(wait=True, cancel_futures=self.aborted)
        if self.interrupt is None:
            self.interrupt = next(
                (job.error for job in self.jobs if isinstance(job.error, KeyboardInterrupt)),
                None,
            )

    def _first_job_error(self) -> BaseException | None:
        """The unexpected exception of the job with the lowest plan position."""
        for job in self.jobs:  # jobs are in plan order
            if job.error is not None and not isinstance(job.error, KeyboardInterrupt):
                return job.error
        return None

    def _say(self, message: str) -> None:
        if self.notice is not None:
            self.notice(message)


def run_concurrent(
    items: Sequence[Target | ScanResult],
    ports: Sequence[int],
    *,
    workers: int,
    timeout: float,
    gate: _StartGate,
    socket_factory: SocketFactory | None,
    clock: Clock | None,
    notice: Notice | None,
) -> DispatchOutcome:
    """Probe every planned (address, port) with up to ``workers`` threads.

    Returns the results in plan order. If the run was interrupted, the
    outcome carries the interrupt and the partial results (R1-R3); every
    worker thread has finished by the time this returns or raises.

    Raises:
        BaseException: an unexpected exception from the calling thread or
            from a job (lowest plan position first), after draining.
    """
    entries = plan_entries(items, ports)
    jobs = [entry for entry in entries if isinstance(entry, _Job)]
    run = _Run(
        jobs,
        workers=workers,
        timeout=timeout,
        gate=gate,
        socket_factory=socket_factory,
        clock=clock,
        notice=notice,
    )
    if jobs:
        run.execute()
    return DispatchOutcome(assemble(entries), run.interrupt)
