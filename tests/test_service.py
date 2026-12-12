import ipaddress
import socket
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from netsentinel import service
from netsentinel.config import ScanConfig
from netsentinel.errors import (
    NoResolvableTargets,
    PortSpecError,
    SafetyViolation,
    TargetSpecError,
    ValidationError,
)
from netsentinel.models import ScanStatus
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
