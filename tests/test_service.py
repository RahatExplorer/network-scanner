import dataclasses
import ipaddress
import itertools
import logging
import socket
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from netsentinel import scanner, service
from netsentinel._ratelimit import new_gate
from netsentinel.config import MAX_TOTAL_PROBES, ScanConfig
from netsentinel.errors import (
    NoResolvableTargets,
    PortSpecError,
    SafetyViolation,
    TargetSpecError,
    ValidationError,
)
from netsentinel.models import (
    BannerInfo,
    BannerStatus,
    ScanResult,
    ScanStatus,
    ScanSummary,
    SkippedAddress,
    Target,
)
from netsentinel.profiles import profile_ports
from netsentinel.resolver import resolve_literal
from netsentinel.service import ScanDeps, ScanInterrupted, ScanRequest, run_scan


def _deps(dns: Any = None, net: Any = None, now: Any = None) -> ScanDeps:
    return ScanDeps(getaddrinfo=dns, socket_factory=net, now=now)


def test_scans_literal_without_dns(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    dns = fake_dns()
    net = fake_network({("127.0.0.1", 80): None})
    summary = run_scan(ScanRequest(("127.0.0.1",), (80, 81)), _deps(dns, net, fixed_now))
    assert dns.calls == []
    assert [(r.port, r.status) for r in summary.results] == [
        (80, ScanStatus.OPEN),
        (81, ScanStatus.CLOSED),
    ]
    assert summary.started_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert summary.finished_at > summary.started_at


def test_every_target_parsed_before_any_dns(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"good.test": ["10.0.0.5"]})
    net = fake_network()
    with pytest.raises(TargetSpecError):
        run_scan(ScanRequest(("good.test", "127.1"), (80,)), _deps(dns, net))
    assert dns.calls == []
    assert net.connects == []


def test_hostname_resolved_exactly_once_and_rebinding_has_no_effect(
    fake_dns: Callable[..., Any], answers: Any, fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"rebind.test": answers(["10.0.0.5"], ["8.8.8.8"])})
    net = fake_network()
    summary = run_scan(ScanRequest(("rebind.test",), (22, 80, 443)), _deps(dns, net))
    assert dns.hosts == ["rebind.test"]
    assert {endpoint[0] for endpoint in net.endpoints} == {"10.0.0.5"}
    for _family, address in net.connects:
        ipaddress.ip_address(address[0])  # raises if a hostname reached the socket
    assert {r.address for r in summary.results} == {"10.0.0.5"}


def test_connector_never_receives_a_hostname(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"host.test": ["10.0.0.5", "fd00::5"]})
    net = fake_network()
    run_scan(ScanRequest(("host.test",), (80,)), _deps(dns, net))
    assert net.endpoints == [("10.0.0.5", 80), ("fd00::5", 80)]


def test_safety_checked_for_all_targets_before_any_connect(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"public.test": ["8.8.8.8"]})
    net = fake_network()
    with pytest.raises(SafetyViolation) as info:
        run_scan(ScanRequest(("10.0.0.1", "public.test"), (80,)), _deps(dns, net))
    assert info.value.reason_code == "public"
    assert net.connects == []


@pytest.mark.parametrize("allow_public", [False, True])
def test_mixed_public_private_hostname_refused(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], allow_public: bool
) -> None:
    dns = fake_dns({"split.test": ["10.0.0.5", "8.8.8.8"]})
    net = fake_network()
    config = ScanConfig(allow_public=allow_public)
    with pytest.raises(SafetyViolation) as info:
        run_scan(ScanRequest(("split.test",), (80,), config), _deps(dns, net))
    assert info.value.reason_code == "mixed"
    assert net.connects == []


@pytest.mark.parametrize("target", ["169.254.169.254", "192.0.2.1", "100.64.0.1", "224.0.0.1"])
def test_never_scanned_categories_refused_even_with_flag(
    fake_network: Callable[..., Any], target: str
) -> None:
    net = fake_network()
    config = ScanConfig(allow_public=True)
    with pytest.raises(SafetyViolation):
        run_scan(ScanRequest((target,), (80,), config), _deps(net=net))
    assert net.connects == []


def test_public_allowed_with_flag_uses_fake_socket_only(
    fake_network: Callable[..., Any],
) -> None:
    net = fake_network({("8.8.8.8", 53): None})
    config = ScanConfig(allow_public=True)
    summary = run_scan(ScanRequest(("8.8.8.8",), (53,), config), _deps(net=net))
    assert net.endpoints == [("8.8.8.8", 53)]
    assert summary.results[0].status is ScanStatus.OPEN


def test_every_unique_address_scanned_with_its_own_family(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"localhost": ["127.0.0.1", "::1", "127.0.0.1"]})
    net = fake_network()
    summary = run_scan(ScanRequest(("localhost",), (8080,)), _deps(dns, net))
    assert net.connects == [
        (socket.AF_INET, ("127.0.0.1", 8080)),
        (socket.AF_INET6, ("::1", 8080, 0, 0)),
    ]
    assert [r.address for r in summary.results] == ["127.0.0.1", "::1"]
    assert all(r.target == "localhost" for r in summary.results)


@pytest.mark.parametrize(
    ("family", "expected"), [(socket.AF_INET, ["127.0.0.1"]), (socket.AF_INET6, ["::1"])]
)
def test_family_restriction_applied_after_resolving_every_family(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], family: int, expected: list[str]
) -> None:
    dns = fake_dns({"localhost": ["127.0.0.1", "::1"]})
    config = ScanConfig(family=family)
    summary = run_scan(ScanRequest(("localhost",), (80,), config), _deps(dns, fake_network()))
    assert dns.calls[0][2] == socket.AF_UNSPEC
    assert [r.address for r in summary.results] == expected


@pytest.mark.parametrize("allow_public", [False, True])
@pytest.mark.parametrize(
    ("family", "answers"),
    [
        (socket.AF_INET, ["10.0.0.5", "2606:4700::1"]),  # public AAAA hidden by -4
        (socket.AF_INET6, ["fd00::5", "8.8.8.8"]),  # public A hidden by -6
        (socket.AF_INET, ["8.8.8.8", "fd00::5"]),
    ],
)
def test_mixed_answers_refused_even_when_family_filter_would_hide_them(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    family: int,
    answers: list[str],
    allow_public: bool,
) -> None:
    dns = fake_dns({"split.test": answers})
    net = fake_network()
    config = ScanConfig(family=family, allow_public=allow_public)
    with pytest.raises(SafetyViolation) as info:
        run_scan(ScanRequest(("split.test",), (80,), config), _deps(dns, net))
    assert info.value.reason_code == "mixed"
    assert net.connects == []


@pytest.mark.parametrize(
    ("family", "answers", "reason"),
    [
        (socket.AF_INET, ["10.0.0.5", "fe80::1"], "link-local"),
        (socket.AF_INET, ["10.0.0.5", "2001:db8::1"], "documentation"),
        (socket.AF_INET6, ["fd00::5", "169.254.169.254"], "link-local"),
        (socket.AF_INET6, ["fd00::5", "0.0.0.0"], "unspecified"),  # noqa: S104 - test data
    ],
)
def test_unsafe_answer_in_filtered_family_refuses_whole_invocation(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    family: int,
    answers: list[str],
    reason: str,
) -> None:
    dns = fake_dns({"safe.test": ["10.0.0.9", "fd00::9"], "unsafe.test": answers})
    net = fake_network()
    config = ScanConfig(family=family, allow_public=True)
    with pytest.raises(SafetyViolation) as info:
        run_scan(ScanRequest(("safe.test", "unsafe.test"), (80,), config), _deps(dns, net))
    assert info.value.reason_code == reason
    assert net.connects == []


def test_target_without_addresses_in_selected_family_is_unresolved(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"v4only.test": ["10.0.0.5"], "dual.test": ["10.0.0.6", "fd00::6"]})
    net = fake_network()
    config = ScanConfig(family=socket.AF_INET6)
    summary = run_scan(ScanRequest(("v4only.test", "dual.test"), (80,), config), _deps(dns, net))
    first, second = summary.results
    assert first.status is ScanStatus.UNRESOLVED
    assert first.error is not None
    assert "no IPv6 addresses" in first.error.message
    assert second.address == "fd00::6"
    assert net.endpoints == [("fd00::6", 80)]


def test_no_target_left_after_family_filter(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"v4only.test": ["10.0.0.5"]})
    net = fake_network()
    with pytest.raises(NoResolvableTargets):
        run_scan(
            ScanRequest(("v4only.test",), (80,), ScanConfig(family=socket.AF_INET6)),
            _deps(dns, net),
        )
    assert net.connects == []


def test_mapped_dns_answer_counts_as_ipv4(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"mapped.test": ["::ffff:10.0.0.5", "fd00::5"]})
    net = fake_network()
    config = ScanConfig(family=socket.AF_INET6)
    run_scan(ScanRequest(("mapped.test",), (80,), config), _deps(dns, net))
    assert net.endpoints == [("fd00::5", 80)]


def test_normalised_duplicate_hostnames_resolved_and_scanned_once(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"host.example": ["10.0.0.5"]})
    net = fake_network()
    summary = run_scan(
        ScanRequest(("host.example", "HOST.Example", "host.example."), (80,)), _deps(dns, net)
    )
    assert dns.hosts == ["host.example"]
    assert net.endpoints == [("10.0.0.5", 80)]
    assert [r.target for r in summary.results] == ["host.example"]


def test_trailing_dot_kept_for_resolution(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"host.example.": ["10.0.0.5"]})
    run_scan(ScanRequest(("Host.Example.",), (80,)), _deps(dns, fake_network()))
    assert dns.hosts == ["host.example."]


@pytest.mark.parametrize(
    ("target", "family"), [("::1", socket.AF_INET), ("127.0.0.1", socket.AF_INET6)]
)
def test_literal_family_mismatch_is_validation_error(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], target: str, family: int
) -> None:
    dns = fake_dns({"localhost": ["127.0.0.1"]})
    net = fake_network()
    with pytest.raises(TargetSpecError):
        run_scan(
            ScanRequest(("localhost", target), (80,), ScanConfig(family=family)),
            _deps(dns, net),
        )
    assert dns.calls == []
    assert net.connects == []


def test_unresolved_target_reported_in_order(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"good.test": ["10.0.0.5"]})
    summary = run_scan(
        ScanRequest(("missing.test", "good.test"), (80,)), _deps(dns, fake_network())
    )
    first, second = summary.results
    assert first.target == "missing.test"
    assert first.status is ScanStatus.UNRESOLVED
    assert first.port is None
    assert first.address is None
    assert first.error is not None
    assert "missing.test" in first.error.message
    assert second.target == "good.test"


def test_all_targets_unresolved(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    with pytest.raises(NoResolvableTargets) as info:
        run_scan(ScanRequest(("a.test", "b.test"), (80,)), _deps(fake_dns(), net))
    assert [failure.host for failure in info.value.failures] == ["a.test", "b.test"]
    assert net.connects == []


def test_dns_timeout_passed_to_resolver(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any]
) -> None:
    seen: dict[str, Any] = {}

    def fake_resolve(host: str, **kwargs: Any) -> tuple[Any, ...]:
        seen.update(kwargs, host=host)
        return (resolve_literal(ipaddress.ip_address("10.0.0.5")),)

    monkeypatch.setattr(service, "resolve", fake_resolve)
    run_scan(
        ScanRequest(("host.test",), (80,), ScanConfig(dns_timeout=1.25)),
        _deps(net=fake_network()),
    )
    assert seen["host"] == "host.test"
    assert seen["timeout"] == 1.25


def test_connect_timeout_applied_to_each_socket(fake_network: Callable[..., Any]) -> None:
    net = fake_network()
    run_scan(ScanRequest(("10.0.0.5",), (1, 2), ScanConfig(timeout=0.75)), _deps(net=net))
    assert [sock.timeout for sock in net.sockets] == [0.75, 0.75]


def test_total_probe_cap_allows_exactly_the_limit(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any]
) -> None:
    monkeypatch.setattr(service, "MAX_TOTAL_PROBES", 4)
    net = fake_network()
    run_scan(ScanRequest(("10.0.0.5", "10.0.0.6"), (1, 2)), _deps(net=net))
    assert len(net.connects) == 4


def test_system_exit_propagates(fake_network: Callable[..., Any]) -> None:
    net = fake_network({("10.0.0.5", 1): SystemExit})
    with pytest.raises(SystemExit):
        run_scan(ScanRequest(("10.0.0.5",), (1, 2)), _deps(net=net))
    assert net.sockets[0].closed


def test_total_probe_cap_checked_before_connect(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any]
) -> None:
    monkeypatch.setattr(service, "MAX_TOTAL_PROBES", 3)
    net = fake_network()
    with pytest.raises(ValidationError, match="probes"):
        run_scan(ScanRequest(("10.0.0.5", "10.0.0.6"), (1, 2)), _deps(net=net))
    assert net.connects == []


def test_duplicate_targets_scanned_once(fake_network: Callable[..., Any]) -> None:
    net = fake_network()
    summary = run_scan(ScanRequest(("10.0.0.5", "10.0.0.5"), (80,)), _deps(net=net))
    assert len(summary.results) == 1


@pytest.mark.parametrize("ports", [(), (0,), (65536,), ("80",), (80.0,), (True,)])
def test_request_requires_valid_integer_ports(ports: tuple[Any, ...]) -> None:
    with pytest.raises(PortSpecError):
        ScanRequest(("127.0.0.1",), ports)


def test_request_ports_sorted_and_deduplicated() -> None:
    assert ScanRequest(("127.0.0.1",), (443, 22, 443, 80)).ports == (22, 80, 443)


def test_request_port_count_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service, "MAX_PORTS", 2)
    with pytest.raises(PortSpecError, match="too many"):
        ScanRequest(("127.0.0.1",), (1, 2, 3))


def test_ipv4_mapped_literal_scanned_over_ipv4(fake_network: Callable[..., Any]) -> None:
    net = fake_network()
    summary = run_scan(ScanRequest(("::ffff:10.0.0.5",), (80,)), _deps(net=net))
    assert net.connects == [(socket.AF_INET, ("10.0.0.5", 80))]
    assert summary.results[0].target == "::ffff:10.0.0.5"


@pytest.mark.parametrize(("family", "ok"), [(socket.AF_INET, True), (socket.AF_INET6, False)])
def test_ipv4_mapped_literal_counts_as_ipv4_for_family_flags(
    fake_network: Callable[..., Any], family: int, ok: bool
) -> None:
    request = ScanRequest(("::ffff:10.0.0.5",), (80,), ScanConfig(family=family))
    if ok:
        assert run_scan(request, _deps(net=fake_network())).results
    else:
        with pytest.raises(TargetSpecError):
            run_scan(request, _deps(net=fake_network()))


def test_exhausted_dns_slots_fail_fast_for_every_target(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    from netsentinel import resolver
    from netsentinel.errors import ResolutionCapacityError

    slots = threading.BoundedSemaphore(1)
    assert slots.acquire(blocking=False)  # held by an abandoned lookup
    monkeypatch.setattr(resolver, "_lookup_slots", slots)
    dns = fake_dns({"a.test": ["10.0.0.5"]})
    net = fake_network()
    hosts = tuple(f"h{index}.test" for index in range(10))
    begin = time.monotonic()
    with pytest.raises(NoResolvableTargets) as info:
        run_scan(ScanRequest(hosts, (80,), ScanConfig(dns_timeout=30)), _deps(dns, net))
    assert time.monotonic() - begin < 1.0
    assert len(info.value.failures) == 10
    assert all(isinstance(f, ResolutionCapacityError) for f in info.value.failures)
    assert dns.calls == []
    assert net.connects == []
    slots.release()


def test_keyboard_interrupt_keeps_completed_results(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    dns = fake_dns({"b.test": ["10.0.0.6"]})
    net = fake_network({("10.0.0.5", 1): None, ("10.0.0.6", 2): KeyboardInterrupt})
    request = ScanRequest(("10.0.0.5", "missing.test", "b.test"), (1, 2, 3))
    with pytest.raises(KeyboardInterrupt) as info:  # a bare interrupt must fail, not abort
        run_scan(request, _deps(dns, net, fixed_now))
    assert isinstance(info.value, ScanInterrupted)
    partial = info.value.summary
    assert partial.interrupted is True
    assert [(r.target, r.port, r.status) for r in partial.results] == [
        ("10.0.0.5", 1, ScanStatus.OPEN),
        ("10.0.0.5", 2, ScanStatus.CLOSED),
        ("10.0.0.5", 3, ScanStatus.CLOSED),
        ("missing.test", None, ScanStatus.UNRESOLVED),
        ("b.test", 1, ScanStatus.CLOSED),
    ]
    assert partial.finished_at > partial.started_at
    assert all(sock.closed for sock in net.sockets)
    assert net.endpoints[-1] == ("10.0.0.6", 2)


def test_interrupt_before_any_probe_gives_empty_partial_report(
    fake_network: Callable[..., Any],
) -> None:
    net = fake_network({("10.0.0.5", 1): KeyboardInterrupt})
    with pytest.raises(KeyboardInterrupt) as info:  # a bare interrupt must fail, not abort
        run_scan(ScanRequest(("10.0.0.5",), (1, 2)), _deps(net=net))
    assert isinstance(info.value, ScanInterrupted)
    assert info.value.summary.results == ()
    assert info.value.summary.interrupted


def test_completed_scan_is_not_marked_interrupted(fake_network: Callable[..., Any]) -> None:
    summary = run_scan(ScanRequest(("10.0.0.5",), (1,)), _deps(net=fake_network()))
    assert summary.interrupted is False


def test_real_caps_are_1024(fake_network: Callable[..., Any]) -> None:
    net = fake_network()
    summary = run_scan(ScanRequest(("10.0.0.5",), tuple(range(1, 1025))), _deps(net=net))
    assert len(summary.results) == 1024
    with pytest.raises(PortSpecError):
        ScanRequest(("10.0.0.5",), tuple(range(1, 1026)))
    net = fake_network()
    with pytest.raises(ValidationError, match="1024"):
        run_scan(ScanRequest(("10.0.0.5", "10.0.0.6"), tuple(range(1, 514))), _deps(net=net))
    assert net.connects == []


@pytest.mark.parametrize("family", [None, socket.AF_INET, socket.AF_INET6])
def test_scoped_ipv4_mapped_answer_refused_before_any_connect(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], family: int | None
) -> None:
    raw = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.9", 0, 0, 2)),
    ]
    dns, net = fake_dns({"mapped.test": raw}, raw=True), fake_network()
    config = ScanConfig(family=family)
    with pytest.raises(SafetyViolation) as info:
        run_scan(ScanRequest(("mapped.test",), (80,), config), _deps(dns, net))
    assert info.value.reason_code == "zone-id"
    assert net.connects == []


def test_target_over_dns_entry_ceiling_is_unresolved_and_others_still_scanned(
    monkeypatch: pytest.MonkeyPatch,
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
) -> None:
    from netsentinel import resolver

    monkeypatch.setattr(resolver, "MAX_DNS_ENTRIES", 2)
    dns = fake_dns({"many.test": ["10.0.0.1", "10.0.0.2", "8.8.8.8"], "ok.test": ["10.0.0.5"]})
    net = fake_network()
    summary = run_scan(ScanRequest(("many.test", "ok.test"), (80,)), _deps(dns, net))
    assert [r.status for r in summary.results] == [ScanStatus.UNRESOLVED, ScanStatus.CLOSED]
    assert net.endpoints == [("10.0.0.5", 80)]


@pytest.mark.parametrize("family", [None, socket.AF_INET, socket.AF_INET6])
@pytest.mark.parametrize("address", ["fd00::1%eth0", "::ffff:10.0.0.9%eth0", "fe80::1%7"])
def test_string_zone_in_dns_answer_refused_before_any_connect(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    family: int | None,
    address: str,
) -> None:
    raw = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00::5", 0, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, 0, 0, 0)),
    ]
    dns, net = fake_dns({"zoned.test": raw}, raw=True), fake_network()
    with pytest.raises(SafetyViolation) as info:
        run_scan(ScanRequest(("zoned.test",), (80,), ScanConfig(family=family)), _deps(dns, net))
    assert info.value.reason_code == "zone-id"
    assert net.connects == []


def test_duplicate_only_answers_over_the_dns_ceiling_leave_target_unresolved(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    from netsentinel import resolver

    entry = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0))
    dns = fake_dns({"dup.test": [entry] * (resolver.MAX_DNS_ENTRIES + 1)}, raw=True)
    net = fake_network()
    summary = run_scan(ScanRequest(("dup.test", "10.0.0.2"), (80,)), _deps(dns, net))
    assert summary.results[0].status is ScanStatus.UNRESOLVED
    assert net.endpoints == [("10.0.0.2", 80)]


# --- Phase 3 P0.3: private planning and execution stages --------------------


class _NoSockets:
    """A socket factory that fails the test if planning ever creates a socket."""

    def __call__(self, *_args: Any) -> Any:
        raise AssertionError("planning must never create a socket")


@pytest.mark.parametrize(
    ("targets", "config", "error"),
    [
        (("10.0.0.5", "dual.test"), ScanConfig(), None),
        (("10.0.0.5", "8.8.8.8"), ScanConfig(), SafetyViolation),
        (("missing.test",), ScanConfig(), NoResolvableTargets),
        (("v6only.test",), ScanConfig(family=socket.AF_INET), NoResolvableTargets),
        (("::1", "dual.test"), ScanConfig(family=socket.AF_INET), TargetSpecError),
    ],
)
def test_planning_never_creates_a_socket(
    fake_dns: Callable[..., Any],
    targets: tuple[str, ...],
    config: ScanConfig,
    error: type[Exception] | None,
) -> None:
    dns = fake_dns({"dual.test": ["10.0.0.6", "fd00::6"], "v6only.test": ["fd00::7"]})
    deps = ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets())
    request = ScanRequest(targets, (80, 443), config)
    if error is None:
        plan = service._plan_scan(request, deps)
        assert plan.total_probes == 6
    else:
        with pytest.raises(error):
            service._plan_scan(request, deps)


def test_planning_probe_limit_failure_creates_no_socket(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any]
) -> None:
    monkeypatch.setattr(service, "MAX_TOTAL_PROBES", 3)
    deps = ScanDeps(getaddrinfo=fake_dns(), socket_factory=_NoSockets())
    with pytest.raises(ValidationError, match="4 probes; the maximum is 3"):
        service._plan_scan(ScanRequest(("10.0.0.5", "10.0.0.6"), (1, 2)), deps)


def test_family_mismatch_is_raised_before_any_lookup(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"a.test": ["10.0.0.5"]})
    request = ScanRequest(("a.test", "::1"), (80,), ScanConfig(family=socket.AF_INET))
    with pytest.raises(TargetSpecError, match="-4"):
        service._plan_scan(request, ScanDeps(getaddrinfo=dns))
    assert dns.calls == []


def test_plan_resolves_each_hostname_once_for_every_family(
    fake_dns: Callable[..., Any],
) -> None:
    dns = fake_dns({"a.test": ["10.0.0.5", "fd00::5"], "b.test": ["10.0.0.6"]})
    request = ScanRequest(("a.test", "A.TEST", "b.test", "a.test"), (80,))
    plan = service._plan_scan(request, ScanDeps(getaddrinfo=dns))
    assert dns.hosts == ["a.test", "b.test"]
    assert {call[2] for call in dns.calls} == {socket.AF_UNSPEC}
    assert [item.label for item in plan.items] == ["a.test", "b.test"]


def test_plan_keeps_target_order_and_unresolved_placeholders_in_place(
    fake_dns: Callable[..., Any],
) -> None:
    dns = fake_dns({"b.test": ["10.0.0.6", "fd00::6"]})
    request = ScanRequest(("10.0.0.5", "missing.test", "b.test"), (443, 22), ScanConfig(timeout=2))
    plan = service._plan_scan(request, ScanDeps(getaddrinfo=dns))
    assert isinstance(plan.items, tuple)
    first, second, third = plan.items
    assert isinstance(first, Target)
    assert [str(a.ip) for a in first.addresses] == ["10.0.0.5"]
    assert isinstance(second, ScanResult)
    assert (second.target, second.status) == ("missing.test", ScanStatus.UNRESOLVED)
    assert isinstance(third, Target)
    assert [str(a.ip) for a in third.addresses] == ["10.0.0.6", "fd00::6"]
    assert plan.ports == (22, 443)
    assert plan.timeout == 2
    assert plan.total_probes == 6


def test_plan_is_immutable(fake_dns: Callable[..., Any]) -> None:
    plan = service._plan_scan(ScanRequest(("10.0.0.5",), (80,)), ScanDeps(getaddrinfo=fake_dns()))
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.items = ()  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.total_probes = 0  # type: ignore[misc]


def test_family_filter_keeps_placeholders_and_narrows_targets(
    fake_dns: Callable[..., Any],
) -> None:
    dns = fake_dns({"dual.test": ["10.0.0.6", "fd00::6"]})
    request = ScanRequest(("missing.test", "dual.test"), (80,), ScanConfig(family=socket.AF_INET6))
    plan = service._plan_scan(request, ScanDeps(getaddrinfo=dns))
    placeholder, target = plan.items
    assert isinstance(placeholder, ScanResult)
    assert placeholder.target == "missing.test"
    assert isinstance(target, Target)
    assert [str(a.ip) for a in target.addresses] == ["fd00::6"]
    assert plan.total_probes == 1


def test_no_resolvable_targets_keeps_failures_in_target_order(
    fake_dns: Callable[..., Any],
) -> None:
    dns = fake_dns({"v4only.test": ["10.0.0.5"], "v4too.test": ["10.0.0.6"]})
    request = ScanRequest(
        ("v4only.test", "missing.test", "v4too.test"), (80,), ScanConfig(family=socket.AF_INET6)
    )
    with pytest.raises(NoResolvableTargets) as info:
        service._plan_scan(request, ScanDeps(getaddrinfo=dns))
    # Resolution failures first, then family-filter failures in target order.
    assert [failure.host for failure in info.value.failures] == [
        "missing.test",
        "v4only.test",
        "v4too.test",
    ]
    assert "has no IPv6 addresses" in str(info.value.failures[1])


def test_unsafe_answer_hidden_by_the_family_filter_still_blocks_the_plan(
    fake_dns: Callable[..., Any],
) -> None:
    dns = fake_dns({"split.test": ["fd00::5", "8.8.8.8"]})
    request = ScanRequest(("split.test",), (80,), ScanConfig(family=socket.AF_INET6))
    with pytest.raises(SafetyViolation, match=r"split\.test"):
        service._plan_scan(request, ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets()))


def test_first_safety_refusal_is_the_one_reported(fake_dns: Callable[..., Any]) -> None:
    request = ScanRequest(("10.0.0.5", "8.8.8.8", "1.1.1.1"), (80,))
    with pytest.raises(SafetyViolation) as info:
        service._plan_scan(request, ScanDeps(getaddrinfo=fake_dns()))
    assert "8.8.8.8" in str(info.value)
    assert "1.1.1.1" not in str(info.value)


def test_probe_limit_counts_only_addresses_left_after_family_filter(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any]
) -> None:
    dns = fake_dns({"dual.test": ["10.0.0.5", "10.0.0.6", "fd00::5", "fd00::6"]})
    monkeypatch.setattr(service, "MAX_TOTAL_PROBES", 4)
    v4 = ScanRequest(("dual.test",), (1, 2), ScanConfig(family=socket.AF_INET))
    assert service._plan_scan(v4, ScanDeps(getaddrinfo=dns)).total_probes == 4
    with pytest.raises(ValidationError, match="8 probes"):
        service._plan_scan(ScanRequest(("dual.test",), (1, 2)), ScanDeps(getaddrinfo=dns))
    monkeypatch.setattr(service, "MAX_TOTAL_PROBES", 3)
    with pytest.raises(ValidationError, match="4 probes; the maximum is 3"):
        service._plan_scan(v4, ScanDeps(getaddrinfo=dns))


def test_started_at_is_taken_before_parsing_and_finished_at_after_scanning(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any]
) -> None:
    events: list[str] = []
    moments = iter([datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, 0, 0, 5, tzinfo=UTC)])
    real_parse = service.parse_targets

    def now() -> datetime:
        events.append("now")
        return next(moments)

    def parse(texts: Any) -> Any:
        events.append("parse")
        return real_parse(texts)

    net = fake_network()
    real_call = net.__class__.__call__

    def factory(family: int, type_: int) -> Any:
        events.append("socket")
        return real_call(net, family, type_)

    monkeypatch.setattr(service, "parse_targets", parse)
    summary = run_scan(ScanRequest(("10.0.0.5",), (80,)), ScanDeps(socket_factory=factory, now=now))
    assert events == ["now", "parse", "socket", "now"]
    assert summary.started_at == datetime(2026, 1, 1, tzinfo=UTC)
    assert summary.finished_at == datetime(2026, 1, 1, 0, 0, 5, tzinfo=UTC)


def test_interrupt_during_resolution_stays_a_plain_keyboard_interrupt(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any]
) -> None:
    calls: list[str] = []

    def interrupted_resolve(*_args: Any, **_kwargs: Any) -> Any:
        raise KeyboardInterrupt

    def now() -> datetime:
        calls.append("now")
        return datetime(2026, 1, 1, tzinfo=UTC)

    monkeypatch.setattr(service, "resolve", interrupted_resolve)
    net = fake_network()
    with pytest.raises(KeyboardInterrupt) as info:  # a bare interrupt must fail, not abort
        run_scan(ScanRequest(("10.0.0.5", "a.test"), (80,)), ScanDeps(socket_factory=net, now=now))
    assert not isinstance(info.value, ScanInterrupted)
    assert calls == ["now"]  # no finished_at: nothing was scanned
    assert net.connects == []


def test_execution_connects_only_to_the_planned_socket_addresses_in_order(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    dns = fake_dns({"b.test": ["10.0.0.6", "fd00::6"]})
    deps = ScanDeps(getaddrinfo=dns, socket_factory=fake_network(), now=fixed_now)
    plan = service._plan_scan(ScanRequest(("10.0.0.5", "missing.test", "b.test"), (2, 1)), deps)
    lookups = len(dns.calls)
    dns.table["b.test"] = ["10.9.9.9"]  # rebinding after planning has no effect
    net = fake_network()
    summary = service._execute_plan(plan, ScanDeps(getaddrinfo=dns, socket_factory=net), fixed_now)
    assert len(dns.calls) == lookups
    # Exactly the stored socket addresses (with the port filled in), in plan
    # order: target, then address, then port.
    assert net.connects == [
        (address.family, (address.sockaddr[0], port, *address.sockaddr[2:]))
        for item in plan.items
        if isinstance(item, Target)
        for address in item.addresses
        for port in plan.ports
    ]
    assert [(r.target, r.address, r.port) for r in summary.results] == [
        ("10.0.0.5", "10.0.0.5", 1),
        ("10.0.0.5", "10.0.0.5", 2),
        ("missing.test", None, None),
        ("b.test", "10.0.0.6", 1),
        ("b.test", "10.0.0.6", 2),
        ("b.test", "fd00::6", 1),
        ("b.test", "fd00::6", 2),
    ]
    assert summary.started_at == plan.started_at
    assert summary.finished_at > summary.started_at
    assert summary.interrupted is False


def test_execution_interrupt_keeps_exactly_the_completed_results(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    dns = fake_dns({"b.test": ["10.0.0.6"]})
    plan = service._plan_scan(
        ScanRequest(("10.0.0.5", "b.test"), (1, 2)), ScanDeps(getaddrinfo=dns, now=fixed_now)
    )
    net = fake_network({("10.0.0.6", 1): KeyboardInterrupt})
    with pytest.raises(ScanInterrupted) as info:
        service._execute_plan(plan, ScanDeps(socket_factory=net), fixed_now)
    partial = info.value.summary
    assert partial.interrupted is True
    assert [(r.target, r.port) for r in partial.results] == [("10.0.0.5", 1), ("10.0.0.5", 2)]
    assert partial.started_at == plan.started_at
    assert partial.finished_at > partial.started_at
    assert all(sock.closed for sock in net.sockets)
    assert net.endpoints == [("10.0.0.5", 1), ("10.0.0.5", 2), ("10.0.0.6", 1)]


def test_run_scan_is_planning_followed_by_execution(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fake_clock: Callable[..., Any]
) -> None:
    def deps() -> ScanDeps:
        moments = iter([datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC)])
        return ScanDeps(
            getaddrinfo=fake_dns({"b.test": ["10.0.0.6", "fd00::6"]}),
            socket_factory=fake_network({("10.0.0.6", 22): None}),
            clock=fake_clock(),
            now=lambda: next(moments),
        )

    request = ScanRequest(("10.0.0.5", "missing.test", "b.test"), (22, 80))
    staged_deps = deps()
    staged = service._execute_plan(
        service._plan_scan(request, staged_deps), staged_deps, service._now_function(staged_deps)
    )
    assert run_scan(request, deps()) == staged


def test_stages_are_not_public_api() -> None:
    for name in ("plan_scan", "execute_plan", "ScanPlan"):
        assert not hasattr(service, name)
    for name in ("_plan_scan", "_execute_plan", "_ScanPlan"):
        assert hasattr(service, name)


# --- port-based service names (P4.1.1) ----------------------------------------------

_SERVICE_PORTS = (22, 25, 80, 443, 47001)


def _service_network(fake_network: Callable[..., Any]) -> Any:
    """22 open (ssh), 25 closed, 80 filtered, 443 error, 47001 open without a name."""
    return fake_network(
        {
            ("10.0.0.5", 22): None,
            ("10.0.0.5", 80): TimeoutError,
            ("10.0.0.5", 443): OSError(113, "No route to host"),
            ("10.0.0.5", 47001): None,
        }
    )


_EXPECTED_SERVICES = [
    ("10.0.0.5", 22, ScanStatus.OPEN, "ssh"),
    ("10.0.0.5", 25, ScanStatus.CLOSED, None),
    ("10.0.0.5", 80, ScanStatus.FILTERED, None),
    ("10.0.0.5", 443, ScanStatus.ERROR, None),
    ("10.0.0.5", 47001, ScanStatus.OPEN, None),
    ("missing.test", None, ScanStatus.UNRESOLVED, None),
]


@pytest.mark.parametrize("workers", [1, 4])
def test_only_open_results_get_a_port_based_service_name(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], workers: int
) -> None:
    net = _service_network(fake_network)
    request = ScanRequest(
        ("10.0.0.5", "missing.test"), _SERVICE_PORTS, ScanConfig(rate=100, workers=workers)
    )
    summary = run_scan(request, _deps(fake_dns(), net))
    assert [(r.target, r.port, r.status, r.service) for r in summary.results] == (
        _EXPECTED_SERVICES
    )
    # The error row keeps its error details; naming changes nothing else.
    assert summary.results[3].error is not None
    assert summary.results[3].error.errno == 113


@pytest.mark.parametrize("workers", [1, 4])
def test_service_naming_creates_no_extra_socket(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], workers: int
) -> None:
    net = _service_network(fake_network)
    request = ScanRequest(("10.0.0.5",), _SERVICE_PORTS, ScanConfig(rate=100, workers=workers))
    run_scan(request, _deps(fake_dns(), net))
    assert len(net.sockets) == len(_SERVICE_PORTS)
    assert sorted(port for _ip, port in net.endpoints) == list(_SERVICE_PORTS)
    assert all(sock.closed for sock in net.sockets)


def test_service_names_do_not_change_any_other_field(
    fake_network: Callable[..., Any], fake_clock: Callable[..., Any]
) -> None:
    """Pipeline rows equal the probe layer's own rows, apart from ``service``."""
    request = ScanRequest(("10.0.0.5",), _SERVICE_PORTS)
    summary = run_scan(
        request, ScanDeps(socket_factory=_service_network(fake_network), clock=fake_clock())
    )
    plan = service._plan_scan(request, ScanDeps())
    probed = scanner.scan(
        [item for item in plan.items if isinstance(item, Target)],
        plan.ports,
        timeout=plan.timeout,
        socket_factory=_service_network(fake_network),
        clock=fake_clock(),
    )
    assert all(result.service is None for result in probed)  # the probe layer names nothing
    assert tuple(dataclasses.replace(r, service=None) for r in summary.results) == probed
    assert [r.service for r in summary.results] == ["ssh", None, None, None, None]


def test_name_services_only_touches_open_results_with_a_port() -> None:
    closed = ScanResult("t", "10.0.0.5", 22, ScanStatus.CLOSED, 1.0)
    unresolved = ScanResult("t", None, None, ScanStatus.UNRESOLVED)
    portless_open = ScanResult("t", "10.0.0.5", None, ScanStatus.OPEN)
    open_ssh = ScanResult("t", "10.0.0.5", 22, ScanStatus.OPEN, 1.0)
    named = service._name_services([closed, unresolved, portless_open, open_ssh])
    assert named[0] is closed
    assert named[1] is unresolved
    assert named[2] is portless_open
    assert named[3] == dataclasses.replace(open_ssh, service="ssh")
    assert service._name_services([]) == ()


def test_interrupted_sequential_scan_names_its_completed_open_results(
    fake_network: Callable[..., Any],
) -> None:
    net = fake_network({("10.0.0.5", 22): None, ("10.0.0.5", 80): KeyboardInterrupt})
    with pytest.raises(ScanInterrupted) as info:
        run_scan(ScanRequest(("10.0.0.5",), (22, 25, 80)), _deps(net=net))
    partial = info.value.summary
    assert partial.interrupted
    assert [(r.port, r.status, r.service) for r in partial.results] == [
        (22, ScanStatus.OPEN, "ssh"),
        (25, ScanStatus.CLOSED, None),
    ]


def test_interrupted_concurrent_scan_names_its_completed_open_results(
    fake_network: Callable[..., Any],
) -> None:
    net = fake_network({("10.0.0.5", 22): None, ("10.0.0.5", 80): KeyboardInterrupt})
    request = ScanRequest(("10.0.0.5",), (22, 25, 80), ScanConfig(rate=100, workers=2))
    with pytest.raises(ScanInterrupted) as info:
        run_scan(request, _deps(net=net))
    partial = info.value.summary
    assert partial.interrupted
    assert partial.results  # port 22 starts first and always completes
    for result in partial.results:
        expected = "ssh" if result.status is ScanStatus.OPEN else None
        assert result.service == expected
    assert partial.results[0].port == 22


def test_service_naming_never_uses_the_os_services_database(
    fake_network: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*_args: object) -> str:
        raise AssertionError("the OS services database was used")

    monkeypatch.setattr(socket, "getservbyport", forbidden)
    net = fake_network({("10.0.0.5", 22): None})
    summary = run_scan(ScanRequest(("10.0.0.5",), (22,)), _deps(net=net))
    assert summary.results[0].service == "ssh"


# --- banner collection (P4.1.2) -------------------------------------------------------

_OPEN = {("10.0.0.5", 22): None, ("10.0.0.5", 25): None, ("10.0.0.5", 80): TimeoutError}
_REPLIES = {
    ("10.0.0.5", 22): [b"SSH-2.0-Test\r\nextra"],
    ("10.0.0.5", 25): [b""],
}


def _banner_request(
    ports: tuple[int, ...] = (21, 22, 25, 80), *, workers: int = 1, banner: bool = True
) -> ScanRequest:
    config = ScanConfig(rate=10, workers=workers, banner=banner)
    return ScanRequest(("10.0.0.5", "missing.test"), ports, config)


def _banner_deps(net: Any, notices: list[str] | None = None, **kwargs: Any) -> ScanDeps:
    notice = notices.append if notices is not None else None
    return ScanDeps(
        getaddrinfo=kwargs.pop("dns", None), socket_factory=net, notice=notice, **kwargs
    )


def _banners(summary: Any) -> list[tuple[Any, ...]]:
    return [
        (r.target, r.port, r.status, None if r.banner is None else r.banner.status)
        for r in summary.results
    ]


class _Recorder:
    """Socket factory around a FakeNetwork that records, for each socket:
    the limiter's virtual time, the thread, and how many sockets were open."""

    def __init__(self, net: Any, limiter_time: Any, *, interrupt_at: int | None = None) -> None:
        self.net = net
        self.limiter_time = limiter_time
        self.interrupt_at = interrupt_at
        self.times: list[float] = []
        self.threads: list[str] = []
        self.open_before: list[int] = []

    def __call__(self, family: int, type_: int) -> Any:
        if self.interrupt_at == len(self.times) + 1:
            raise KeyboardInterrupt
        self.open_before.append(sum(not sock.closed for sock in self.net.sockets))
        sock = self.net(family, type_)
        self.times.append(self.limiter_time.last.monotonic())
        self.threads.append(threading.current_thread().name)
        return sock


@pytest.mark.parametrize("workers", [1, 4])
def test_banners_are_read_only_from_open_ports_in_plan_order(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], workers: int
) -> None:
    net = fake_network(_OPEN, replies=_REPLIES)
    notices: list[str] = []
    summary = run_scan(_banner_request(workers=workers), _banner_deps(net, notices, dns=fake_dns()))
    assert _banners(summary) == [
        ("10.0.0.5", 21, ScanStatus.CLOSED, None),
        ("10.0.0.5", 22, ScanStatus.OPEN, BannerStatus.RECEIVED),
        ("10.0.0.5", 25, ScanStatus.OPEN, BannerStatus.NO_DATA),
        ("10.0.0.5", 80, ScanStatus.FILTERED, None),
        ("missing.test", None, ScanStatus.UNRESOLVED, None),
    ]
    assert summary.results[1].banner == BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-Test\r\n")
    # Four probes, then one banner connection per open port, in plan order.
    assert net.endpoints[4:] == [("10.0.0.5", 22), ("10.0.0.5", 25)]
    assert len(net.sockets) == 6
    assert all(sock.closed for sock in net.sockets)
    assert {endpoint for endpoint, _size in net.recvs} == {("10.0.0.5", 22), ("10.0.0.5", 25)}
    assert notices == ["collecting banners from 2 open port(s), one at a time"]
    assert summary.interrupted is False
    assert summary.banner_interrupted is False


@pytest.mark.parametrize("workers", [1, 4])
def test_banner_collection_changes_no_other_field(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fake_clock: Callable[..., Any],
    fixed_now: Any,
    workers: int,
) -> None:
    def run(banner: bool) -> Any:
        net = fake_network(_OPEN, replies=_REPLIES)
        deps = _banner_deps(net, dns=fake_dns(), clock=fake_clock(), now=fixed_now)
        return run_scan(_banner_request(workers=workers, banner=banner), deps)

    with_banners, without = run(True), run(False)
    assert [dataclasses.replace(r, banner=None) for r in with_banners.results] == list(
        without.results
    )
    assert all(r.banner is None for r in without.results)
    assert with_banners.counts() == without.counts()


def test_without_banner_nothing_is_read_and_no_socket_is_added(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    net = fake_network(_OPEN, replies=_REPLIES)
    notices: list[str] = []
    summary = run_scan(_banner_request(banner=False), _banner_deps(net, notices, dns=fake_dns()))
    assert len(net.sockets) == 4
    assert net.recvs == []
    assert notices == []
    assert all(r.banner is None for r in summary.results)
    assert ScanConfig().banner is False


@pytest.mark.parametrize("workers", [1, 4])
def test_banner_sockets_follow_the_scan_rate_limit_one_at_a_time(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], limiter_time: Any, workers: int
) -> None:
    net = fake_network(_OPEN, replies=_REPLIES)
    recorder = _Recorder(net, limiter_time)
    run_scan(_banner_request(workers=workers), _banner_deps(recorder, dns=fake_dns()))
    interval = 1 / 10
    assert len(recorder.times) == 6
    assert recorder.times == pytest.approx([k * interval for k in range(6)])
    gaps = [b - a for a, b in itertools.pairwise(recorder.times)]
    assert all(gap >= interval - 1e-9 for gap in gaps)
    # Banner sockets are created in the calling thread with nothing else open.
    assert recorder.threads[4:] == [threading.current_thread().name] * 2
    assert recorder.open_before[4:] == [0, 0]


def test_banner_connections_go_only_to_the_planned_addresses(
    fake_dns: Callable[..., Any], answers: Any, fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"host.test": answers(["10.0.0.7", "fd00::7"], ["8.8.8.8"])})
    net = fake_network({("10.0.0.7", 22): None, ("fd00::7", 22): None})
    request = ScanRequest(("host.test",), (22,), ScanConfig(rate=100, banner=True))
    summary = run_scan(request, _banner_deps(net, dns=dns))
    assert dns.hosts == ["host.test"]
    assert net.endpoints == [("10.0.0.7", 22), ("fd00::7", 22)] * 2
    assert [r.banner for r in summary.results] == [BannerInfo(BannerStatus.TIMEOUT)] * 2


def test_port_closed_before_its_banner_read_keeps_its_open_status(
    fake_network: Callable[..., Any],
) -> None:
    net = fake_network(
        {("10.0.0.5", 22): None}, later={("10.0.0.5", 22): ConnectionRefusedError(111, "refused")}
    )
    request = ScanRequest(("10.0.0.5",), (22,), ScanConfig(banner=True))
    (result,) = run_scan(request, _banner_deps(net)).results
    assert result.status is ScanStatus.OPEN
    assert result.service == "ssh"
    assert result.banner is not None
    assert result.banner.status is BannerStatus.ERROR
    assert result.banner.error is not None
    assert result.banner.error.type_name == "ConnectionRefusedError"


@pytest.mark.parametrize(
    ("port_count", "read", "skipped"),
    [(1021, 3, 0), (1022, 2, 1), (1023, 1, 2), (1024, 0, 3)],
)
def test_banner_connections_share_the_connection_limit(
    fake_network: Callable[..., Any], port_count: int, read: int, skipped: int
) -> None:
    net = fake_network({("10.0.0.5", 1): None, ("10.0.0.5", 2): None, ("10.0.0.5", 3): None})
    notices: list[str] = []
    request = ScanRequest(
        ("10.0.0.5",), tuple(range(1, port_count + 1)), ScanConfig(rate=100, banner=True)
    )
    summary = run_scan(request, _banner_deps(net, notices))
    assert len(net.sockets) == port_count + read <= MAX_TOTAL_PROBES
    statuses = [r.banner.status for r in summary.results[:3] if r.banner is not None]
    assert statuses == [BannerStatus.TIMEOUT] * read + [BannerStatus.SKIPPED] * skipped
    assert all(r.banner is None for r in summary.results[3:])
    expected = []
    if skipped:
        expected.append(
            f"banner collection skipped for {skipped} open port(s): "
            "the limit of 1024 connections per run was reached"
        )
    if read:
        expected.append(f"collecting banners from {read} open port(s), one at a time")
    assert notices == expected


@pytest.mark.parametrize("workers", [1, 2])
def test_interrupted_scan_reads_no_banner_and_marks_open_rows_interrupted(
    fake_network: Callable[..., Any], workers: int
) -> None:
    net = fake_network(
        {("10.0.0.5", 22): None, ("10.0.0.5", 80): KeyboardInterrupt}, replies=_REPLIES
    )
    request = ScanRequest(
        ("10.0.0.5",), (22, 25, 80), ScanConfig(rate=100, workers=workers, banner=True)
    )
    with pytest.raises(ScanInterrupted) as info:
        run_scan(request, _banner_deps(net))
    partial = info.value.summary
    assert partial.interrupted is True
    assert partial.banner_interrupted is False
    assert net.recvs == []
    assert partial.results[0].port == 22
    for result in partial.results:
        expected = BannerStatus.INTERRUPTED if result.status is ScanStatus.OPEN else None
        assert (None if result.banner is None else result.banner.status) == expected


def test_interrupted_scan_without_banner_marks_nothing(fake_network: Callable[..., Any]) -> None:
    net = fake_network({("10.0.0.5", 22): None, ("10.0.0.5", 80): KeyboardInterrupt})
    with pytest.raises(ScanInterrupted) as info:
        run_scan(ScanRequest(("10.0.0.5",), (22, 25, 80)), _banner_deps(net))
    assert [r.banner for r in info.value.summary.results] == [None, None]


_THREE_OPEN = {("10.0.0.5", 21): None, ("10.0.0.5", 22): None, ("10.0.0.5", 23): None}


@pytest.mark.parametrize("workers", [1, 4])
@pytest.mark.parametrize("stop_at", [0, 1, 2])
def test_ctrl_c_during_banner_reads_keeps_every_port_result_and_earlier_banners(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], workers: int, stop_at: int
) -> None:
    ports = (21, 22, 23)
    replies = {("10.0.0.5", port): [f"banner {port}\n".encode()] for port in ports}
    replies[("10.0.0.5", ports[stop_at])] = [b"partial", KeyboardInterrupt]
    net = fake_network(_THREE_OPEN, replies=replies)
    request = ScanRequest(
        ("10.0.0.5", "missing.test"), ports, ScanConfig(rate=100, workers=workers, banner=True)
    )
    with pytest.raises(ScanInterrupted) as info:
        run_scan(request, _banner_deps(net, dns=fake_dns()))
    partial = info.value.summary
    assert partial.interrupted is True
    assert partial.banner_interrupted is True
    assert [(r.port, r.status) for r in partial.results] == [
        (21, ScanStatus.OPEN),
        (22, ScanStatus.OPEN),
        (23, ScanStatus.OPEN),
        (None, ScanStatus.UNRESOLVED),
    ]
    banners = [r.banner for r in partial.results[:3]]
    assert banners[:stop_at] == [
        BannerInfo(BannerStatus.RECEIVED, f"banner {port}\n".encode()) for port in ports[:stop_at]
    ]
    assert banners[stop_at:] == [BannerInfo(BannerStatus.INTERRUPTED)] * (3 - stop_at)
    assert partial.results[3].banner is None
    # No socket was created after the interrupted one, and every socket is closed.
    assert len(net.sockets) == 3 + stop_at + 1
    assert all(sock.closed for sock in net.sockets)


@pytest.mark.parametrize("workers", [1, 4])
def test_ctrl_c_while_creating_a_banner_socket_cancels_the_rest(
    fake_network: Callable[..., Any], limiter_time: Any, workers: int
) -> None:
    net = fake_network(_THREE_OPEN)
    recorder = _Recorder(net, limiter_time, interrupt_at=5)  # the second banner socket
    request = ScanRequest(
        ("10.0.0.5",), (21, 22, 23), ScanConfig(rate=100, workers=workers, banner=True)
    )
    with pytest.raises(ScanInterrupted) as info:
        run_scan(request, _banner_deps(recorder))
    banners = [r.banner for r in info.value.summary.results]
    assert banners == [
        BannerInfo(BannerStatus.TIMEOUT),
        BannerInfo(BannerStatus.INTERRUPTED),
        BannerInfo(BannerStatus.INTERRUPTED),
    ]
    assert len(net.sockets) == 4


def test_ctrl_c_keeps_skipped_rows_skipped(fake_network: Callable[..., Any]) -> None:
    net = fake_network(
        {("10.0.0.5", 1): None, ("10.0.0.5", 2): None, ("10.0.0.5", 3): None},
        replies={("10.0.0.5", 1): [KeyboardInterrupt]},
    )
    request = ScanRequest(("10.0.0.5",), tuple(range(1, 1023)), ScanConfig(rate=100, banner=True))
    with pytest.raises(ScanInterrupted) as info:
        run_scan(request, _banner_deps(net))
    assert [r.banner.status for r in info.value.summary.results[:3] if r.banner] == [
        BannerStatus.INTERRUPTED,
        BannerStatus.INTERRUPTED,
        BannerStatus.SKIPPED,
    ]


def test_finished_at_is_read_after_the_last_banner(fake_network: Callable[..., Any]) -> None:
    net = fake_network({("10.0.0.5", 22): None}, replies={("10.0.0.5", 22): [b"x\n"]})
    reads_seen: list[int] = []

    def now() -> datetime:
        reads_seen.append(len(net.recvs))
        return datetime(2026, 1, 1, tzinfo=UTC)

    run_scan(ScanRequest(("10.0.0.5",), (22,), ScanConfig(banner=True)), _banner_deps(net, now=now))
    assert reads_seen == [0, 1]  # started_at before any read, finished_at after


def test_banner_content_is_never_logged(
    fake_network: Callable[..., Any], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="netsentinel")
    net = fake_network({("10.0.0.5", 22): None}, replies={("10.0.0.5", 22): [b"SECRET-42\r\n"]})
    run_scan(ScanRequest(("10.0.0.5",), (22,), ScanConfig(banner=True)), _banner_deps(net))
    assert "SECRET" not in caplog.text
    assert "banner collection: 1 read, 0 skipped for the connection limit" in caplog.text


def test_results_that_do_not_match_the_plan_are_refused_before_any_connection(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    plan = service._plan_scan(_banner_request(), ScanDeps(getaddrinfo=fake_dns()))
    good = (
        *(ScanResult("10.0.0.5", "10.0.0.5", port, ScanStatus.OPEN) for port in plan.ports),
        plan.items[1],
    )
    assert isinstance(plan.items[1], ScanResult)
    wrong_address = (dataclasses.replace(good[0], address="10.0.0.9"), *good[1:])
    wrong_placeholder = (*good[:-1], dataclasses.replace(good[-1], target="other.test"))
    for results in (good[:-1], wrong_address, wrong_placeholder):
        net = fake_network()
        gate = new_gate(plan.rate, None)
        with pytest.raises(RuntimeError, match="do not match the scan plan"):
            service._collect_banners(plan, results, ScanDeps(socket_factory=net), gate, _utc)
        assert net.sockets == []


def test_a_cancelled_gate_during_banner_collection_is_a_bug(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    plan = service._plan_scan(_banner_request(), ScanDeps(getaddrinfo=fake_dns()))
    results = (
        *(ScanResult("10.0.0.5", "10.0.0.5", port, ScanStatus.OPEN) for port in plan.ports),
        plan.items[1],
    )
    gate = new_gate(plan.rate, None)
    gate.cancel()
    net = fake_network()
    with pytest.raises(RuntimeError, match="gate was cancelled"):
        service._collect_banners(plan, results, ScanDeps(socket_factory=net), gate, _utc)
    assert net.sockets == []


def _utc() -> datetime:
    return datetime(2026, 1, 1, tzinfo=UTC)


def test_plan_carries_the_banner_setting(fake_dns: Callable[..., Any]) -> None:
    assert service._plan_scan(_banner_request(), ScanDeps(getaddrinfo=fake_dns())).banner
    plain = service._plan_scan(_banner_request(banner=False), ScanDeps(getaddrinfo=fake_dns()))
    assert plain.banner is False


def test_ctrl_c_during_the_banner_notice_reads_nothing_and_keeps_the_ports(
    fake_network: Callable[..., Any],
) -> None:
    def notice(_message: str) -> None:
        raise KeyboardInterrupt

    net = fake_network(_THREE_OPEN)
    request = ScanRequest(("10.0.0.5",), (21, 22, 23), ScanConfig(rate=100, banner=True))
    with pytest.raises(ScanInterrupted) as info:
        run_scan(request, ScanDeps(socket_factory=net, notice=notice))
    partial = info.value.summary
    assert partial.banner_interrupted is True
    assert [r.banner for r in partial.results] == [BannerInfo(BannerStatus.INTERRUPTED)] * 3
    assert len(net.sockets) == 3


# --- every summary path keeps every summary field (P5.3 step 0) -----------------
#
# A scan builds its ScanSummary in one of four places: the scan finished, the
# scan was interrupted with one worker, the scan was interrupted with several
# workers, or banner collection was interrupted. Each scenario below scans a
# /30 range (so two addresses are skipped) with a profile, and checks every
# field of the summary, plus the exception chain of an interrupted scan.

_T0 = datetime(2026, 1, 1, tzinfo=UTC)
_RANGE = "10.0.0.0/30"
_QUICK = profile_ports("quick")
_RANGE_SKIPPED = (
    SkippedAddress(_RANGE, "10.0.0.0", "network"),
    SkippedAddress(_RANGE, "10.0.0.3", "broadcast"),
)
_PLANNED = [(address, port) for address in ("10.0.0.1", "10.0.0.2") for port in _QUICK]
_SUMMARY_FIELDS = [
    "started_at",
    "finished_at",
    "results",
    "interrupted",
    "skipped",
    "banner_interrupted",
    "profile",
    "hosts",
]


def _range_request(*, workers: int = 1, banner: bool = False) -> ScanRequest:
    return ScanRequest(
        (_RANGE,), _QUICK, ScanConfig(workers=workers, banner=banner), profile="quick"
    )


def _rows(summary: ScanSummary) -> list[tuple[Any, ...]]:
    """Every result field except the probe's duration, which threads can vary."""
    return [
        (r.target, r.address, r.port, r.status, r.error, r.service, r.banner)
        for r in summary.results
    ]


def _check_summary_fields(
    summary: ScanSummary, *, interrupted: bool, banner_interrupted: bool = False
) -> None:
    """The fields every path must set the same way (results are checked apart).

    The field list is pinned so a new ScanSummary field cannot be added
    without deciding here how every path sets it.
    """
    assert [f.name for f in dataclasses.fields(ScanSummary)] == _SUMMARY_FIELDS
    assert summary.started_at == _T0  # read once, when planning starts
    assert summary.finished_at == _T0 + timedelta(seconds=1)  # read once, at the end
    assert summary.interrupted is interrupted
    assert summary.banner_interrupted is banner_interrupted
    assert summary.skipped == _RANGE_SKIPPED
    assert summary.profile == "quick"
    assert summary.hosts is None  # only run_scan adds hosts, and only with --discover


def _check_chain(info: pytest.ExceptionInfo[ScanInterrupted]) -> None:
    cause = info.value.__cause__
    assert type(cause) is KeyboardInterrupt


def _expected_row(
    address: str, port: int, open_ports: dict[tuple[str, int], BannerInfo | None]
) -> tuple[Any, ...]:
    if (address, port) in open_ports:
        service_name = {21: "ftp", 22: "ssh"}[port]
        return (
            _RANGE,
            address,
            port,
            ScanStatus.OPEN,
            None,
            service_name,
            open_ports[address, port],
        )
    return (_RANGE, address, port, ScanStatus.CLOSED, None, None, None)


@pytest.mark.parametrize("workers", [1, 2])
@pytest.mark.parametrize("banner", [False, True])
def test_a_finished_scan_keeps_every_summary_field(
    fake_network: Callable[..., Any], fixed_now: Any, workers: int, banner: bool
) -> None:
    net = fake_network(
        {("10.0.0.1", 22): None, ("10.0.0.2", 21): None},
        replies={("10.0.0.1", 22): [b"SSH-2.0-x\r\n"], ("10.0.0.2", 21): [b""]},
    )
    summary = run_scan(
        _range_request(workers=workers, banner=banner), _deps(net=net, now=fixed_now)
    )
    _check_summary_fields(summary, interrupted=False)
    ssh = BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-x\r\n") if banner else None
    ftp = BannerInfo(BannerStatus.NO_DATA) if banner else None
    open_ports = {("10.0.0.1", 22): ssh, ("10.0.0.2", 21): ftp}
    assert _rows(summary) == [_expected_row(a, p, open_ports) for a, p in _PLANNED]


@pytest.mark.parametrize("banner", [False, True])
def test_an_interrupted_single_worker_scan_keeps_every_summary_field(
    fake_network: Callable[..., Any], fixed_now: Any, banner: bool
) -> None:
    net = fake_network({("10.0.0.1", 22): None, ("10.0.0.2", 21): KeyboardInterrupt})
    with pytest.raises(ScanInterrupted) as info:
        run_scan(_range_request(banner=banner), _deps(net=net, now=fixed_now))
    _check_chain(info)
    partial = info.value.summary
    _check_summary_fields(partial, interrupted=True)
    # Every probe before the interrupted one, in order; with --banner the open
    # port's banner was requested but never read.
    ssh = BannerInfo(BannerStatus.INTERRUPTED) if banner else None
    open_ports: dict[tuple[str, int], BannerInfo | None] = {("10.0.0.1", 22): ssh}
    assert _rows(partial) == [_expected_row("10.0.0.1", p, open_ports) for p in _QUICK]


@pytest.mark.parametrize("banner", [False, True])
def test_an_interrupted_multi_worker_scan_keeps_every_summary_field(
    fake_network: Callable[..., Any], fixed_now: Any, banner: bool
) -> None:
    net = fake_network({("10.0.0.1", 22): None, ("10.0.0.2", 21): KeyboardInterrupt})
    with pytest.raises(ScanInterrupted) as info:
        run_scan(_range_request(workers=2, banner=banner), _deps(net=net, now=fixed_now))
    _check_chain(info)
    partial = info.value.summary
    _check_summary_fields(partial, interrupted=True)
    # Which probes beside the interrupted one finish depends on the threads;
    # every row kept is a planned probe, in plan order, and correct.
    rows = _rows(partial)
    endpoints = [(row[1], row[2]) for row in rows]
    assert ("10.0.0.2", 21) not in endpoints
    assert endpoints == [pair for pair in _PLANNED if pair in set(endpoints)]
    ssh = BannerInfo(BannerStatus.INTERRUPTED) if banner else None
    open_ports: dict[tuple[str, int], BannerInfo | None] = {("10.0.0.1", 22): ssh}
    assert rows == [_expected_row(a, p, open_ports) for a, p in endpoints]
    # Sockets are created in plan order and running probes are drained, so a
    # probe planned before the interrupted one always completes (_dispatch).
    assert ("10.0.0.1", 22) in endpoints


@pytest.mark.parametrize("workers", [1, 2])
def test_an_interrupted_banner_collection_keeps_every_summary_field(
    fake_network: Callable[..., Any], fixed_now: Any, workers: int
) -> None:
    net = fake_network(
        {("10.0.0.1", 22): None, ("10.0.0.2", 21): None, ("10.0.0.2", 22): None},
        replies={
            ("10.0.0.1", 22): [b"SSH-2.0-x\r\n"],
            ("10.0.0.2", 21): [KeyboardInterrupt],
        },
    )
    with pytest.raises(ScanInterrupted) as info:
        run_scan(_range_request(workers=workers, banner=True), _deps(net=net, now=fixed_now))
    _check_chain(info)
    partial = info.value.summary
    _check_summary_fields(partial, interrupted=True, banner_interrupted=True)
    # Every port result is kept; the banner read before the interrupt is kept,
    # and the interrupted read and the one after it are marked INTERRUPTED.
    interrupted = BannerInfo(BannerStatus.INTERRUPTED)
    open_ports = {
        ("10.0.0.1", 22): BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-x\r\n"),
        ("10.0.0.2", 21): interrupted,
        ("10.0.0.2", 22): interrupted,
    }
    assert _rows(partial) == [_expected_row(a, p, open_ports) for a, p in _PLANNED]
