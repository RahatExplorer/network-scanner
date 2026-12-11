"""Hostname resolution with a deadline.

``socket.getaddrinfo`` ignores socket timeouts and cannot be cancelled, so a
lookup runs in a daemon thread and the caller waits at most ``timeout``
seconds. A semaphore caps how many lookups can be in flight, so abandoned
lookups cannot pile up without bound. When every slot is still held by an
earlier lookup, a new lookup fails at once with ``ResolutionCapacityError``
instead of waiting out its whole deadline for a slot.

Each target is resolved once. The scanner connects to the stored socket
addresses and never resolves a hostname again.
"""

import ipaddress
import logging
import socket
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any, cast

from netsentinel.config import (
    DEFAULT_DNS_TIMEOUT,
    MAX_CONCURRENT_DNS_LOOKUPS,
    MAX_DNS_TIMEOUT,
    MIN_DNS_TIMEOUT,
    check_seconds,
)
from netsentinel.errors import ResolutionCapacityError, ResolutionError, ResolutionTimeout
from netsentinel.models import IPAddress, ResolvedAddress

type GetAddrInfo = Callable[..., Sequence[tuple[Any, ...]]]

_log = logging.getLogger(__name__)
_lookup_slots = threading.BoundedSemaphore(MAX_CONCURRENT_DNS_LOOKUPS)
_POLL_INTERVAL = 0.1
_clock = time.monotonic  # replaceable in tests


def resolve_literal(ip: IPAddress) -> ResolvedAddress:
    """Wrap an IP address literal without any DNS lookup.

    IPv4-mapped IPv6 addresses (``::ffff:a.b.c.d``) become plain IPv4, so the
    address that is checked is the address that is connected to, over the
    family that reaches it (Windows sockets are IPv6-only by default).
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        return ResolvedAddress(socket.AF_INET, ip, (str(ip), 0))
    scope = ip.scope_id
    if scope is not None:
        raise ResolutionError(str(ip), "IPv6 zone identifiers are not supported")
    return ResolvedAddress(socket.AF_INET6, ip, (str(ip), 0, 0, 0))


def resolve(
    host: str,
    *,
    timeout: float = DEFAULT_DNS_TIMEOUT,
    getaddrinfo: GetAddrInfo | None = None,
) -> tuple[ResolvedAddress, ...]:
    """Resolve ``host`` to all of its unique TCP addresses, in resolver order.

    Both IPv4 and IPv6 answers are always requested and returned. Any -4/-6
    restriction is applied by the caller *after* the safety policy has seen
    every answer, so an unsafe answer in the other family cannot be hidden.

    Args:
        host: A validated hostname.
        timeout: Deadline for the whole lookup, in seconds.
        getaddrinfo: Lookup function; defaults to ``socket.getaddrinfo``
            looked up at call time, so tests can substitute it.

    Raises:
        ResolutionTimeout: if the lookup does not finish in time.
        ResolutionCapacityError: if every lookup slot is held by an earlier
            lookup that is still running.
        ResolutionError: if the lookup fails or returns no usable address.
        ConfigError: if ``timeout`` is not a finite number of seconds within
            the DNS timeout bounds (the same bounds the CLI enforces).
    """
    timeout = check_seconds(
        timeout, name="DNS timeout", minimum=MIN_DNS_TIMEOUT, maximum=MAX_DNS_TIMEOUT
    )
    lookup = getaddrinfo if getaddrinfo is not None else socket.getaddrinfo

    def call() -> Sequence[tuple[Any, ...]]:
        return lookup(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP)

    try:
        entries = _run_with_deadline(call, timeout=timeout, host=host)
    except ResolutionError:
        raise
    except socket.gaierror as exc:
        reason = exc.strerror or str(exc)
        raise ResolutionError(host, f"could not resolve {host}: {reason}", cause=exc) from exc
    except (UnicodeError, OSError, ValueError) as exc:
        raise ResolutionError(host, f"could not resolve {host}: {exc}", cause=exc) from exc

    addresses = _collect(entries)
    if not addresses:
        raise ResolutionError(host, f"could not resolve {host}: no usable addresses")
    _log.debug("resolved %s to %s", host, ", ".join(a.ip_text for a in addresses))
    return addresses


def _collect(entries: Sequence[tuple[Any, ...]]) -> tuple[ResolvedAddress, ...]:
    seen: set[tuple[int, IPAddress]] = set()
    collected: list[ResolvedAddress] = []
    for entry in entries:
        try:
            entry_family, _type, _proto, _canonname, sockaddr = entry
            host_text = sockaddr[0]
        except (TypeError, ValueError, IndexError):
            continue
        if entry_family not in (socket.AF_INET, socket.AF_INET6):
            continue
        try:
            ip = ipaddress.ip_address(host_text)
        except (TypeError, ValueError):
            continue
        if (
            entry_family == socket.AF_INET6
            and isinstance(ip, ipaddress.IPv6Address)
            and ip.ipv4_mapped is not None
        ):
            ip, entry_family = ip.ipv4_mapped, socket.AF_INET
        if entry_family == socket.AF_INET:
            if not isinstance(ip, ipaddress.IPv4Address):
                continue
            stored: tuple[str | int, ...] = (str(ip), 0)
        else:
            if not isinstance(ip, ipaddress.IPv6Address):
                continue
            flowinfo = sockaddr[2] if len(sockaddr) > 2 and isinstance(sockaddr[2], int) else 0
            scope = sockaddr[3] if len(sockaddr) > 3 and isinstance(sockaddr[3], int) else 0
            if scope and ip.scope_id is None:
                # Keep the zone visible to the safety policy, which refuses it.
                ip = ipaddress.IPv6Address(f"{ip}%{scope}")
            bare = str(ip).split("%", 1)[0]
            stored = (bare, 0, flowinfo, scope)
        key = (entry_family, ip)
        if key in seen:
            continue
        seen.add(key)
        collected.append(ResolvedAddress(entry_family, ip, stored))
    return tuple(collected)


def _run_with_deadline[T](func: Callable[[], T], *, timeout: float, host: str) -> T:
    deadline = _clock() + timeout
    slots = _lookup_slots  # release exactly the semaphore that was acquired

    # Everything the lookup needs is built before a slot is taken, so a
    # failure here (or a Ctrl+C) cannot strand a slot.
    #
    # Exactly one party releases the slot: this function, if it fails before
    # the worker starts running, or the worker, once it does. ``claim`` is
    # taken without blocking by whichever gets there first, so the slot can be
    # neither leaked nor released twice. (A Ctrl+C landing between the acquire
    # below and the ``try`` after it can still leak one slot; Python offers no
    # way to close that window.)
    claim = threading.Lock()
    outcome: dict[str, object] = {}
    finished = threading.Event()

    def worker() -> None:
        if not claim.acquire(blocking=False):
            return  # the caller gave up before we ran and released the slot
        try:
            outcome["value"] = func()
        except BaseException as exc:  # noqa: BLE001 - re-raised in the caller below
            outcome["error"] = exc
        finally:
            # Released only when getaddrinfo has really returned. The caller
            # may have stopped waiting long ago, but this thread is still a
            # live lookup; freeing its slot earlier would let abandoned
            # lookups, and their threads, grow without bound.
            slots.release()
            finished.set()

    thread = threading.Thread(target=worker, name="netsentinel-dns", daemon=True)

    # Fail fast. A slot is only unavailable while an earlier, abandoned lookup
    # is still blocked inside getaddrinfo; waiting for one would cost every
    # remaining target its whole deadline. Lookups are made one at a time by
    # the scan pipeline, so a busy slot here means capacity is exhausted.
    if not slots.acquire(blocking=False):
        raise ResolutionCapacityError(
            host,
            f"could not resolve {host}: all {MAX_CONCURRENT_DNS_LOOKUPS} DNS lookup slots "
            "are held by earlier lookups that have not finished",
        )
    try:
        if _clock() >= deadline:
            raise ResolutionTimeout(
                host, f"could not resolve {host}: DNS deadline expired before the lookup started"
            )
        thread.start()
    except BaseException:
        if claim.acquire(blocking=False):
            slots.release()
        raise

    # From here on the worker owns the slot. Wait in short slices so Ctrl+C
    # stays responsive on Windows; on timeout or interrupt the worker keeps
    # its slot until getaddrinfo returns.
    while not finished.wait(max(0.0, min(_POLL_INTERVAL, deadline - _clock()))):
        if _clock() >= deadline:
            raise ResolutionTimeout(
                host, f"could not resolve {host}: DNS lookup timed out after {timeout:g}s"
            )

    if "error" in outcome:
        raise cast(BaseException, outcome["error"])
    return cast(T, outcome["value"])
