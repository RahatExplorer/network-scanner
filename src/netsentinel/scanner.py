"""Sequential TCP connect probing.

The scanner receives already-resolved, already-approved addresses. It never
resolves names, never applies policy and never prints. Only ``OSError`` is
caught; ``KeyboardInterrupt``, ``SystemExit`` and programming errors propagate.
"""

import errno
import socket
import time
from collections.abc import Callable, Iterator, Sequence
from typing import Any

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
    factory = socket_factory if socket_factory is not None else socket.socket
    now = clock if clock is not None else time.monotonic
    started = now()
    error: ErrorInfo | None = None
    try:
        sock = factory(address.family, socket.SOCK_STREAM)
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
) -> Iterator[ScanResult]:
    """Yield the result of each probe as soon as it completes, one at a time.

    Because results are yielded, a caller keeps every completed result even if
    ``KeyboardInterrupt`` interrupts a later probe.
    """
    for target in targets:
        for address in target.addresses:
            for port in ports:
                yield probe_port(
                    target.label,
                    address,
                    port,
                    timeout=timeout,
                    socket_factory=socket_factory,
                    clock=clock,
                )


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
