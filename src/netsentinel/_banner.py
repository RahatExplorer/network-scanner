"""Bounded banner collection for one open TCP port. Private to NetSentinel.

``grab_banner`` opens one new TCP connection to an address the scan plan
already approved and reads whatever the service sends on its own. It never
sends anything: the only socket methods it uses are ``settimeout``,
``connect`` and ``recv`` (and closing the socket). Connecting is still an
active network interaction that the remote service may log.

Reading stops at the first of:

* an LF byte (kept, together with every byte before it; bytes after it in
  the same chunk are discarded);
* ``BANNER_MAX_BYTES`` bytes (``truncated``);
* the peer closing the connection;
* ``BANNER_READ_SECONDS`` after the connection was made. This is one
  deadline for the whole read, so a peer that sends a byte now and then
  cannot keep the read going.

The socket is created through the scan's start gate, like a probe's, so
banner connections follow the scan's rate limit and are never created
after the gate has been cancelled. It is closed on every path, including
``KeyboardInterrupt``. Nothing read is ever logged.
"""

import socket
import time
from typing import Any

from netsentinel._ratelimit import _StartGate
from netsentinel.config import BANNER_MAX_BYTES, BANNER_READ_SECONDS
from netsentinel.models import BannerInfo, BannerStatus, ErrorInfo, ResolvedAddress
from netsentinel.scanner import Clock, SocketFactory


def _nothing() -> None:
    """The gate's start hook; a banner read keeps no start time."""


def grab_banner(
    address: ResolvedAddress,
    port: int,
    *,
    timeout: float,
    gate: _StartGate,
    socket_factory: SocketFactory | None = None,
    clock: Clock | None = None,
) -> BannerInfo | None:
    """Connect to ``address`` on ``port`` and read its banner.

    ``timeout`` bounds the connect; the read has its own deadline. ``clock``
    is a monotonic clock for that deadline. Returns ``None`` only when the
    gate was cancelled before the socket was created: no connection was
    attempted. ``KeyboardInterrupt`` propagates after the socket is closed;
    anything read until then is discarded.
    """
    factory = socket_factory if socket_factory is not None else socket.socket
    now = clock if clock is not None else time.monotonic

    def create() -> Any:
        return factory(address.family, socket.SOCK_STREAM)

    try:
        sock = gate.open(gate.issue(), create, _nothing)
    except OSError as exc:
        return BannerInfo(BannerStatus.ERROR, error=ErrorInfo.from_exception(exc))
    if sock is None:
        return None
    with sock:
        try:
            sock.settimeout(timeout)
            sock.connect(address.sockaddr_for_port(port))
        except OSError as exc:
            return BannerInfo(BannerStatus.ERROR, error=ErrorInfo.from_exception(exc))
        return _read(sock, now)


def _read(sock: Any, now: Clock) -> BannerInfo:
    received = bytearray()
    deadline = now() + BANNER_READ_SECONDS
    empty_status = BannerStatus.TIMEOUT  # what the read was if nothing arrives
    error: ErrorInfo | None = None
    while len(received) < BANNER_MAX_BYTES:
        remaining = deadline - now()
        if remaining <= 0:
            break
        wanted = BANNER_MAX_BYTES - len(received)
        try:
            sock.settimeout(remaining)
            chunk = sock.recv(wanted)
        except TimeoutError:
            break
        except OSError as exc:
            empty_status, error = BannerStatus.ERROR, ErrorInfo.from_exception(exc)
            break
        if not chunk:
            empty_status = BannerStatus.NO_DATA
            break
        chunk = chunk[:wanted]  # never keep more than was asked for
        newline = chunk.find(b"\n")
        if newline >= 0:
            received += chunk[: newline + 1]
            return BannerInfo(BannerStatus.RECEIVED, bytes(received))
        received += chunk
    if received:
        # Every exit with fewer bytes happens before a chunk is added, so a
        # full buffer means the byte limit ended the read.
        truncated = len(received) >= BANNER_MAX_BYTES
        return BannerInfo(BannerStatus.RECEIVED, bytes(received), truncated=truncated)
    return BannerInfo(empty_status, error=error)
