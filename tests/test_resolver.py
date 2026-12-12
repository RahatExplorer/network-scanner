import ipaddress
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from netsentinel import resolver
from netsentinel.errors import (
    ConfigError,
    ResolutionCapacityError,
    ResolutionError,
    ResolutionTimeout,
    TargetSpecError,
)
from netsentinel.resolver import resolve, resolve_literal


def test_resolves_ipv4_and_ipv6_in_order(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"dual.test": ["10.0.0.5", "fd00::5"]})
    addresses = resolve("dual.test", getaddrinfo=dns)
    assert [a.ip_text for a in addresses] == ["10.0.0.5", "fd00::5"]
    assert [a.family for a in addresses] == [socket.AF_INET, socket.AF_INET6]
    assert addresses[0].sockaddr == ("10.0.0.5", 0)
    assert addresses[1].sockaddr == ("fd00::5", 0, 0, 0)


def test_lookup_requests_tcp_without_port(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"host.test": ["10.0.0.5"]})
    resolve("host.test", getaddrinfo=dns)
    assert dns.calls == [
        ("host.test", None, socket.AF_UNSPEC, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    ]


def test_duplicates_removed(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"dup.test": ["10.0.0.5", "10.0.0.5", "fd00::5", "10.0.0.6", "fd00::5"]})
    assert [a.ip_text for a in resolve("dup.test", getaddrinfo=dns)] == [
        "10.0.0.5",
        "fd00::5",
        "10.0.0.6",
    ]


def test_always_asks_for_every_family_and_returns_all_answers(
    fake_dns: Callable[..., Any],
) -> None:
    """-4/-6 filtering happens after the safety check, never in the resolver."""
    dns = fake_dns({"dual.test": ["10.0.0.5", "fd00::5", "2606:4700::1"]})
    addresses = resolve("dual.test", getaddrinfo=dns)
    assert [a.ip_text for a in addresses] == ["10.0.0.5", "fd00::5", "2606:4700::1"]
    assert dns.calls[0][2] == socket.AF_UNSPEC


def test_resolve_has_no_family_parameter() -> None:
    import inspect

    assert "family" not in inspect.signature(resolve).parameters


def test_gaierror_wrapped(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({})
    with pytest.raises(ResolutionError) as info:
        resolve("missing.test", getaddrinfo=dns)
    assert info.value.host == "missing.test"
    assert isinstance(info.value.cause, socket.gaierror)
    assert "missing.test" in str(info.value)


@pytest.mark.parametrize("error", [UnicodeError("label too long"), OSError(5, "I/O error")])
def test_other_lookup_errors_wrapped(fake_dns: Callable[..., Any], error: Exception) -> None:
    dns = fake_dns({"bad.test": error})
    with pytest.raises(ResolutionError) as info:
        resolve("bad.test", getaddrinfo=dns)
    assert info.value.cause is error


def test_programming_errors_not_wrapped(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"bug.test": RuntimeError("bug")})
    with pytest.raises(RuntimeError):
        resolve("bug.test", getaddrinfo=dns)


def test_empty_answer_is_an_error(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"empty.test": []})
    with pytest.raises(ResolutionError, match="no usable addresses"):
        resolve("empty.test", getaddrinfo=dns)


def test_unsupported_and_malformed_entries_skipped(fake_dns: Callable[..., Any]) -> None:
    raw = [
        (99999, socket.SOCK_STREAM, 0, "", ("/tmp/socket",)),  # noqa: S108 - fake answer
        ("garbage",),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("fd00::1", 0)),  # family mismatch
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.9", 0)),
    ]
    dns = fake_dns({"mixed.test": raw}, raw=True)
    assert [a.ip_text for a in resolve("mixed.test", getaddrinfo=dns)] == ["10.0.0.9"]


def test_ipv6_scope_kept_visible_for_safety(fake_dns: Callable[..., Any]) -> None:
    raw = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", 0, 0, 7))]
    dns = fake_dns({"ll.test": raw}, raw=True)
    (address,) = resolve("ll.test", getaddrinfo=dns)
    assert isinstance(address.ip, ipaddress.IPv6Address)
    assert address.ip.scope_id == "7"
    assert address.sockaddr == ("fe80::1", 0, 0, 7)


def test_default_lookup_uses_socket_getaddrinfo_at_call_time(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any]
) -> None:
    dns = fake_dns({"patched.test": ["10.0.0.7"]})
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    assert [a.ip_text for a in resolve("patched.test")] == ["10.0.0.7"]
    assert dns.hosts == ["patched.test"]


def test_slow_lookup_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    slots = threading.BoundedSemaphore(1)  # isolated from the global slots
    monkeypatch.setattr(resolver, "_lookup_slots", slots)
    release = threading.Event()
    started = threading.Event()

    def hanging(*_args: Any, **_kwargs: Any) -> list[Any]:
        started.set()
        release.wait(10)
        return []

    begin = time.monotonic()
    try:
        with pytest.raises(ResolutionTimeout) as info:
            resolve("slow.test", timeout=0.2, getaddrinfo=hanging)
    finally:
        release.set()
    _wait_for_slots(slots, 1)  # the abandoned worker has finished and released
    assert started.is_set()
    assert time.monotonic() - begin < 3
    assert info.value.host == "slow.test"
    assert isinstance(info.value, ResolutionError)


def test_lookup_slots_are_released(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"host.test": ["10.0.0.5"], "bad.test": socket.gaierror(1, "x")})
    for _ in range(resolver.MAX_CONCURRENT_DNS_LOOKUPS * 3):
        resolve("host.test", getaddrinfo=dns)
        with pytest.raises(ResolutionError):
            resolve("bad.test", getaddrinfo=dns)


def _wait_for_slots(slots: threading.BoundedSemaphore, count: int) -> None:
    """Wait until ``count`` slots are free again, then give them back."""
    for _ in range(count):
        assert slots.acquire(timeout=5), "a DNS slot was leaked"
    for _ in range(count):
        slots.release()


def test_exhausted_slots_fail_fast_with_capacity_error(monkeypatch: pytest.MonkeyPatch) -> None:
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(resolver, "_lookup_slots", slots)
    release = threading.Event()
    calls: list[str] = []

    def hanging(host: str, *_args: Any, **_kwargs: Any) -> list[Any]:
        calls.append(host)
        release.wait(10)
        return []

    try:
        with pytest.raises(ResolutionTimeout):
            resolve("first.test", timeout=0.1, getaddrinfo=hanging)
        # The abandoned lookup still holds the only slot. Later lookups must
        # not each wait out their (long) deadline for it.
        begin = time.monotonic()
        for index in range(20):
            with pytest.raises(ResolutionCapacityError, match="slots") as info:
                resolve(f"t{index}.test", timeout=30, getaddrinfo=hanging)
            assert isinstance(info.value, ResolutionError)
            assert not isinstance(info.value, ResolutionTimeout)
        assert time.monotonic() - begin < 1.0
        assert calls == ["first.test"]
    finally:
        release.set()
    _wait_for_slots(slots, 1)


def test_slot_stays_held_until_abandoned_worker_finishes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(resolver, "_lookup_slots", slots)
    release = threading.Event()

    def hanging(*_args: Any, **_kwargs: Any) -> list[Any]:
        release.wait(10)
        return []

    with pytest.raises(ResolutionTimeout):
        resolve("slow.test", timeout=0.1, getaddrinfo=hanging)
    assert not slots.acquire(blocking=False)  # still in use by the live lookup
    release.set()
    _wait_for_slots(slots, 1)


def test_deadline_rechecked_after_acquiring_a_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(resolver, "_lookup_slots", slots)
    readings = iter([100.0, 100.0 + 31])  # deadline computed, then already past
    monkeypatch.setattr(resolver, "_clock", lambda: next(readings))
    called: list[str] = []

    def lookup(host: str, *_args: Any, **_kwargs: Any) -> list[Any]:
        called.append(host)
        return []

    with pytest.raises(ResolutionTimeout, match="before the lookup started"):
        resolve("late.test", timeout=30, getaddrinfo=lookup)
    assert called == []
    assert slots.acquire(blocking=False)  # the slot was given back
    slots.release()


@pytest.mark.parametrize("error", [RuntimeError("can't start new thread"), KeyboardInterrupt()])
def test_slot_released_when_worker_cannot_start(
    monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(resolver, "_lookup_slots", slots)

    def failing_start(self: threading.Thread) -> None:
        raise error

    monkeypatch.setattr(threading.Thread, "start", failing_start)
    with pytest.raises(type(error)):
        resolve("host.test", getaddrinfo=lambda *a: [])
    assert slots.acquire(blocking=False)
    slots.release()


def test_slot_released_when_thread_construction_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(resolver, "_lookup_slots", slots)

    def no_threads(*_args: Any, **_kwargs: Any) -> threading.Thread:
        raise RuntimeError("no threads")

    monkeypatch.setattr(resolver.threading, "Thread", no_threads)
    with pytest.raises(RuntimeError):
        resolve("host.test", getaddrinfo=lambda *a: [])
    assert slots.acquire(blocking=False)
    slots.release()


@pytest.mark.parametrize("error", [RuntimeError("no threads"), KeyboardInterrupt()])
def test_thread_built_before_a_slot_is_taken(
    monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    """Building the worker happens before acquiring, so it cannot hold a slot."""

    class CountingSlots:
        def __init__(self) -> None:
            self.acquired = 0

        def acquire(self, blocking: bool = True) -> bool:
            self.acquired += 1
            return True

        def release(self) -> None:
            raise AssertionError("nothing was acquired, so nothing may be released")

    slots = CountingSlots()
    monkeypatch.setattr(resolver, "_lookup_slots", slots)

    def failing_thread(*_args: Any, **_kwargs: Any) -> threading.Thread:
        raise error

    monkeypatch.setattr(resolver.threading, "Thread", failing_thread)
    with pytest.raises(type(error)):
        resolve("host.test", getaddrinfo=lambda *a: [])
    assert slots.acquired == 0


@pytest.mark.parametrize(
    "timeout",
    [float("nan"), float("inf"), float("-inf"), 0, -1, 0.01, 30.5, 1e308, True, "5", None],
)
def test_resolve_rejects_invalid_timeouts(timeout: Any) -> None:
    called: list[str] = []

    def lookup(host: str, *_args: Any, **_kwargs: Any) -> list[Any]:
        called.append(host)
        return []

    with pytest.raises(ConfigError):
        resolve("host.test", timeout=timeout, getaddrinfo=lookup)
    assert called == []


@pytest.mark.parametrize("timeout", [0.05, 1, 5.0, 30])
def test_resolve_accepts_timeouts_within_bounds(
    timeout: float, fake_dns: Callable[..., Any]
) -> None:
    dns = fake_dns({"host.test": ["10.0.0.5"]})
    assert [a.ip_text for a in resolve("host.test", timeout=timeout, getaddrinfo=dns)] == [
        "10.0.0.5"
    ]


def test_interrupt_after_worker_started_releases_slot_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ctrl+C raised from start() after the thread is already running."""
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(resolver, "_lookup_slots", slots)
    thread_errors: list[BaseException | None] = []
    monkeypatch.setattr(threading, "excepthook", lambda args: thread_errors.append(args.exc_value))
    real_start = threading.Thread.start
    started: list[threading.Thread] = []

    def start_then_interrupt(self: threading.Thread) -> None:
        real_start(self)
        started.append(self)
        raise KeyboardInterrupt

    monkeypatch.setattr(threading.Thread, "start", start_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        resolve("host.test", getaddrinfo=lambda *a: [])
    for thread in started:
        thread.join(5)
    assert thread_errors == []  # no double release (BoundedSemaphore would raise)
    assert slots.acquire(blocking=False)
    assert not slots.acquire(blocking=False)
    slots.release()


@pytest.mark.parametrize(
    ("text", "family", "sockaddr"),
    [
        ("127.0.0.1", socket.AF_INET, ("127.0.0.1", 0)),
        ("::1", socket.AF_INET6, ("::1", 0, 0, 0)),
    ],
)
def test_resolve_literal_needs_no_dns(text: str, family: int, sockaddr: tuple[Any, ...]) -> None:
    address = resolve_literal(ipaddress.ip_address(text))
    assert address.family == family
    assert address.sockaddr == sockaddr


def test_resolve_literal_unwraps_ipv4_mapped() -> None:
    address = resolve_literal(ipaddress.ip_address("::ffff:10.0.0.5"))
    assert address.family == socket.AF_INET
    assert address.sockaddr == ("10.0.0.5", 0)


def test_mapped_dns_answer_becomes_ipv4_and_is_deduplicated(
    fake_dns: Callable[..., Any],
) -> None:
    dns = fake_dns({"mapped.test": ["::ffff:10.0.0.5", "10.0.0.5"]})
    (address,) = resolve("mapped.test", getaddrinfo=dns)
    assert address.family == socket.AF_INET
    assert address.sockaddr == ("10.0.0.5", 0)


def test_base_exception_from_lookup_is_reraised(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"exit.test": SystemExit(7)})
    with pytest.raises(SystemExit):
        resolve("exit.test", getaddrinfo=dns)


def test_resolve_literal_rejects_zone() -> None:
    with pytest.raises(ResolutionError):
        resolve_literal(ipaddress.IPv6Address("fe80::1%3"))


# --- IPv4-mapped IPv6 answers with a zone identifier -----------------------


@pytest.mark.parametrize(
    ("host_text", "scope", "zone"),
    [
        ("::ffff:10.0.0.1", 5, "5"),  # zone given as the sockaddr scope id
        ("::ffff:10.0.0.1%5", 0, "5"),  # zone given in the address text
        ("::ffff:10.0.0.1%eth0", 0, "eth0"),
        ("::ffff:127.0.0.1", 3, "3"),
    ],
)
def test_scoped_ipv4_mapped_answer_keeps_its_zone(
    fake_dns: Callable[..., Any], host_text: str, scope: int, zone: str
) -> None:
    raw = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (host_text, 0, 0, scope))]
    dns = fake_dns({"mapped.test": raw}, raw=True)
    (address,) = resolve("mapped.test", getaddrinfo=dns)
    assert address.family == socket.AF_INET6
    assert isinstance(address.ip, ipaddress.IPv6Address)
    assert address.ip.scope_id == zone
    assert address.ip.ipv4_mapped is not None


def test_unscoped_ipv4_mapped_answer_still_becomes_ipv4(fake_dns: Callable[..., Any]) -> None:
    raw = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.1", 0, 0, 0))]
    dns = fake_dns({"mapped.test": raw}, raw=True)
    (address,) = resolve("mapped.test", getaddrinfo=dns)
    assert address.family == socket.AF_INET
    assert address.ip == ipaddress.IPv4Address("10.0.0.1")
    assert address.sockaddr == ("10.0.0.1", 0)


def test_scoped_and_unscoped_mapped_answers_are_both_kept(
    fake_dns: Callable[..., Any],
) -> None:
    raw = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.1", 0, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.1", 0, 0, 4)),
    ]
    dns = fake_dns({"mapped.test": raw}, raw=True)
    addresses = resolve("mapped.test", getaddrinfo=dns)
    assert [a.family for a in addresses] == [socket.AF_INET, socket.AF_INET6]


@pytest.mark.parametrize("text", ["::ffff:10.0.0.1%3", "::ffff:127.0.0.1%eth0"])
def test_resolve_literal_rejects_zone_on_ipv4_mapped(text: str) -> None:
    with pytest.raises(ResolutionError, match="zone"):
        resolve_literal(ipaddress.IPv6Address(text))


@pytest.mark.parametrize("host", [b"host.test", bytearray(b"host.test"), None, 7])
def test_resolve_rejects_non_string_hosts_before_any_lookup(
    fake_dns: Callable[..., Any], host: Any
) -> None:
    dns = fake_dns({"host.test": ["10.0.0.5"]})
    with pytest.raises(TargetSpecError, match="must be a string"):
        resolve(host, getaddrinfo=dns)
    assert dns.calls == []


# --- ceiling on getaddrinfo entries ------------------------------------------


def _private_entries(count: int) -> list[tuple[Any, ...]]:
    addresses = (f"10.{n // 65536}.{n // 256 % 256}.{n % 256}" for n in range(count))
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in addresses]


def test_entry_ceiling_allows_exactly_the_limit(fake_dns: Callable[..., Any]) -> None:
    entries = _private_entries(resolver.MAX_DNS_ENTRIES)
    dns = fake_dns({"many.test": entries}, raw=True)
    assert len(resolve("many.test", getaddrinfo=dns)) == resolver.MAX_DNS_ENTRIES


def test_entry_ceiling_refuses_the_whole_lookup(fake_dns: Callable[..., Any]) -> None:
    entries = _private_entries(resolver.MAX_DNS_ENTRIES + 1)
    dns = fake_dns({"many.test": entries}, raw=True)
    with pytest.raises(ResolutionError, match=f"more than {resolver.MAX_DNS_ENTRIES}"):
        resolve("many.test", getaddrinfo=dns)


def test_unsafe_answer_past_the_ceiling_is_not_hidden(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any]
) -> None:
    """Truncating would return only the safe answers; refusing returns none."""
    monkeypatch.setattr(resolver, "MAX_DNS_ENTRIES", 3)
    dns = fake_dns({"tail.test": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "8.8.8.8"]})
    with pytest.raises(ResolutionError, match="more than 3"):
        resolve("tail.test", getaddrinfo=dns)


def test_malformed_entries_count_towards_the_ceiling(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any]
) -> None:
    monkeypatch.setattr(resolver, "MAX_DNS_ENTRIES", 3)
    raw = [("garbage",), ("garbage",), ("garbage",), *_private_entries(1)]
    dns = fake_dns({"junk.test": raw}, raw=True)
    with pytest.raises(ResolutionError, match="more than 3"):
        resolve("junk.test", getaddrinfo=dns)


def test_malformed_entries_below_the_ceiling_are_still_skipped(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any]
) -> None:
    monkeypatch.setattr(resolver, "MAX_DNS_ENTRIES", 3)
    raw = [("garbage",), (99999, socket.SOCK_STREAM, 0, "", ("x",)), *_private_entries(1)]
    dns = fake_dns({"junk.test": raw}, raw=True)
    assert [a.ip_text for a in resolve("junk.test", getaddrinfo=dns)] == ["10.0.0.0"]


# --- Phase 2 audit: malformed sockaddr values and duplicate-only answers ----

_V4 = socket.AF_INET
_V6 = socket.AF_INET6
_TCP = socket.SOCK_STREAM


@pytest.mark.parametrize(
    "entry",
    [
        (_V4, _TCP, 6, "", (167772161, 0)),  # ipaddress would accept the int
        (_V4, _TCP, 6, "", (b"\n\x00\x00\x01", 0)),  # ...and packed bytes
        (_V4, _TCP, 6, "", (bytearray(b"\n\x00\x00\x01"), 0)),
        (_V4, _TCP, 6, "", (ipaddress.IPv4Address("10.0.0.1"), 0)),
        (_V4, _TCP, 6, "", (None, 0)),
        (_V6, _TCP, 6, "", (ipaddress.IPv6Address("fd00::1"), 0, 0, 0)),
        (_V6, _TCP, 6, "", (b"\xfd" + bytes(15), 0, 0, 0)),
        (_V4, _TCP, 6, "", {0: "10.0.0.1", 1: 0}),  # a mapping, not a tuple
        (_V4, _TCP, 6, "", ["10.0.0.1", 0]),  # a list, not a tuple
        (_V4, _TCP, 6, "", ()),
        (_V4, _TCP, 6, "", "10.0.0.1"),
        (_V6, _TCP, 6, "", ("fd00::1", 0, True, 0)),  # bool flowinfo
        (_V6, _TCP, 6, "", ("fd00::1", 0, 0, True)),  # bool scope
        (_V6, _TCP, 6, "", ("fd00::1", 0, 0, 1.0)),
        (_V6, _TCP, 6, "", ("fd00::1", 0, "0", 0)),
        (_V6, _TCP, 6, "", ("fd00::1", 0, 0, None)),
        ({"family": _V4}, _TCP, 6, "", ("10.0.0.1", 0)),
        {"a": 1, "b": 2, "c": 3, "d": 4, "e": 5},
        None,
        42,
    ],
)
def test_malformed_sockaddr_values_are_skipped(fake_dns: Callable[..., Any], entry: Any) -> None:
    good = (_V4, _TCP, 6, "", ("10.0.0.9", 0))
    dns = fake_dns({"odd.test": [entry, good]}, raw=True)
    assert [a.ip_text for a in resolve("odd.test", getaddrinfo=dns)] == ["10.0.0.9"]
    only = fake_dns({"odd.test": [entry]}, raw=True)
    with pytest.raises(ResolutionError, match="no usable addresses"):
        resolve("odd.test", getaddrinfo=only)


def test_exact_int_flowinfo_and_scope_still_accepted(fake_dns: Callable[..., Any]) -> None:
    raw = [(_V6, _TCP, 6, "", ("fd00::1", 0, 5, 0)), (_V6, _TCP, 6, "", ("fd00::2", 0))]
    dns = fake_dns({"v6.test": raw}, raw=True)
    addresses = resolve("v6.test", getaddrinfo=dns)
    assert [a.sockaddr for a in addresses] == [("fd00::1", 0, 5, 0), ("fd00::2", 0, 0, 0)]


def test_address_family_enum_values_are_accepted(fake_dns: Callable[..., Any]) -> None:
    raw = [(socket.AddressFamily.AF_INET, socket.SocketKind.SOCK_STREAM, 6, "", ("10.0.0.1", 0))]
    dns = fake_dns({"enum.test": raw}, raw=True)
    (address,) = resolve("enum.test", getaddrinfo=dns)
    assert address.family == socket.AF_INET


@pytest.mark.parametrize(
    ("text", "zone"),
    [("fd00::1%eth0", "eth0"), ("::ffff:10.0.0.1%eth0", "eth0"), ("fe80::1%12", "12")],
)
def test_string_zone_in_address_text_is_kept(
    fake_dns: Callable[..., Any], text: str, zone: str
) -> None:
    dns = fake_dns({"zoned.test": [(_V6, _TCP, 6, "", (text, 0, 0, 0))]}, raw=True)
    (address,) = resolve("zoned.test", getaddrinfo=dns)
    assert address.family == socket.AF_INET6
    assert isinstance(address.ip, ipaddress.IPv6Address)
    assert address.ip.scope_id == zone


def test_duplicate_only_answers_over_the_ceiling_are_refused(
    fake_dns: Callable[..., Any],
) -> None:
    entry = (_V4, _TCP, 6, "", ("10.0.0.1", 0))
    dns = fake_dns({"dup.test": [entry] * (resolver.MAX_DNS_ENTRIES + 1)}, raw=True)
    with pytest.raises(ResolutionError, match=f"more than {resolver.MAX_DNS_ENTRIES}"):
        resolve("dup.test", getaddrinfo=dns)


def test_duplicate_only_answers_at_the_ceiling_give_one_address(
    fake_dns: Callable[..., Any],
) -> None:
    entry = (_V4, _TCP, 6, "", ("10.0.0.1", 0))
    dns = fake_dns({"dup.test": [entry] * resolver.MAX_DNS_ENTRIES}, raw=True)
    assert [a.ip_text for a in resolve("dup.test", getaddrinfo=dns)] == ["10.0.0.1"]
