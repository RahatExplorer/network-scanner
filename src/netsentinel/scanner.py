"""Sequential TCP connect probing.

The scanner receives already-resolved, already-approved addresses. It never
resolves names, never applies policy and never prints. Only ``OSError`` is
caught; ``KeyboardInterrupt``, ``SystemExit`` and programming errors propagate.

When ``iter_scan`` is given a start gate, every socket is created through it,
so probe starts follow plan order and the scan's rate limit.
"""

import errno
import socket
import time
from collections.abc import Callable, Iterator, Sequence
from typing import Any

from netsentinel._ratelimit import _StartGate
from netsentinel.models import ErrorInfo, ResolvedAddress, ScanResult, ScanStatus, Target

type SocketFactory = Callable[[int, int], Any]
type Clock = Callable[[], float]

_WSAETIMEDOUT = 10060


def classify_exception(exc: OSError) -> tuple[ScanStatus, ErrorInfo | None]:
    """Map a connect error to a status.

    ``ConnectionRefusedError`` means CLOSED; a timeout means FILTERED; any
    other ``OSError`` is ERROR, with its error codes kept.
    """
    if isinstance(exc, ConnectionRefusedError):
        return ScanStatus.CLOSED, None
    if (
        isinstance(exc, TimeoutError)
        or getattr(exc, "winerror", None) == _WSAETIMEDOUT
        or exc.errno in (errno.ETIMEDOUT, _WSAETIMEDOUT)
    ):
        return ScanStatus.FILTERED, None
    return ScanStatus.ERROR, ErrorInfo.from_exception(exc)


def probe_port(
    label: str,
    address: ResolvedAddress,
    port: int,
    *,
    timeout: float,
    socket_factory: SocketFactory | None = None,
    clock: Clock | None = None,
) -> ScanResult:
    """Attempt one TCP connection and classify the outcome."""
    result = _probe(
        label, address, port, timeout=timeout, socket_factory=socket_factory, clock=clock, gate=None
    )
    assert result is not None  # noqa: S101 - without a gate a probe always starts
    return result


def _probe(
    label: str,
    address: ResolvedAddress,
    port: int,
    *,
    timeout: float,
    socket_factory: SocketFactory | None,
    clock: Clock | None,
    gate: _StartGate | None,
    ticket: int | None = None,
    on_attempt: Callable[[], None] | None = None,
    on_created: Callable[[], None] | None = None,
) -> ScanResult | None:
    """Probe one port, creating its socket through ``gate`` if there is one.

    Returns ``None`` only when the gate was cancelled before this probe's
    socket was created: the probe never started. The elapsed-time clock is
    read exactly twice per started probe, and the first read happens inside
    the gate, so time spent waiting for the rate limit is not counted.

    Private hooks for the concurrent dispatcher: ``ticket`` is the probe's
    pre-assigned gate ticket (otherwise the next one is taken here);
    ``on_attempt`` runs immediately before the socket factory is called and
    ``on_created`` only after it has returned a socket.
    """
    factory = socket_factory if socket_factory is not None else socket.socket
    now = clock if clock is not None else time.monotonic
    started = 0.0

    def on_start() -> None:
        nonlocal started
        started = now()
        if on_attempt is not None:
            on_attempt()

    def create() -> Any:
        sock = factory(address.family, socket.SOCK_STREAM)
        if on_created is not None:
            on_created()
        return sock

    error: ErrorInfo | None = None
    try:
        if gate is None:
            on_start()
            sock = create()
        else:
            sock = gate.open(gate.issue() if ticket is None else ticket, create, on_start)
            if sock is None:
                return None
    except OSError as exc:
        status, error = ScanStatus.ERROR, ErrorInfo.from_exception(exc)
    else:
        with sock:
            try:
                sock.settimeout(timeout)
                sock.connect(address.sockaddr_for_port(port))
            except OSError as exc:
                status, error = classify_exception(exc)
            else:
                status = ScanStatus.OPEN
    elapsed_ms = (now() - started) * 1000.0
    return ScanResult(
        target=label,
        address=address.ip_text,
        port=port,
        status=status,
        elapsed_ms=elapsed_ms,
        error=error,
    )


def iter_scan(
    targets: Sequence[Target],
    ports: Sequence[int],
    *,
    timeout: float,
    socket_factory: SocketFactory | None = None,
    clock: Clock | None = None,
    gate: _StartGate | None = None,
) -> Iterator[ScanResult]:
    """Yield the result of each probe as soon as it completes, one at a time.

    Because results are yielded, a caller keeps every completed result even if
    ``KeyboardInterrupt`` interrupts a later probe. With a ``gate`` (private to
    NetSentinel), each probe takes the next ticket and creates its socket
    through the gate; once the gate is cancelled, iteration stops without
    creating another socket.
    """
    for target in targets:
        for address in target.addresses:
            for port in ports:
                result = _probe(
                    target.label,
                    address,
                    port,
                    timeout=timeout,
                    socket_factory=socket_factory,
                    clock=clock,
                    gate=gate,
                )
                if result is None:
                    return
                yield result


def scan(
    targets: Sequence[Target],
    ports: Sequence[int],
    *,
    timeout: float,
    socket_factory: SocketFactory | None = None,
    clock: Clock | None = None,
) -> tuple[ScanResult, ...]:
    """Probe every port on every address of every target, one at a time."""
    return tuple(
        iter_scan(targets, ports, timeout=timeout, socket_factory=socket_factory, clock=clock)
    )
