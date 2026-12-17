import dataclasses
import ipaddress
import socket
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from netsentinel import scanner, service
from netsentinel.config import ScanConfig
from netsentinel.errors import (
    NoResolvableTargets,
    PortSpecError,
    SafetyViolation,
    TargetSpecError,
    ValidationError,
)
from netsentinel.models import ScanResult, ScanStatus, Target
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
