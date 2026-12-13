"""Phase 2 boundary tests: probe limits after DNS expansion, -4/-6 filtering,
DNS lookup capacity, CIDR input, scoped addresses and the matching CLI exit
codes.

Everything here uses fake DNS and fake sockets; nothing touches a network.
"""

import io
import ipaddress
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from netsentinel import cli, resolver, service
from netsentinel.config import MAX_CONCURRENT_DNS_LOOKUPS, MAX_TOTAL_PROBES, ScanConfig
from netsentinel.errors import (
    ResolutionCapacityError,
    ResolutionTimeout,
    SafetyViolation,
    TargetSpecError,
    ValidationError,
)
from netsentinel.models import ScanStatus
from netsentinel.safety import PERMITTED_CATEGORIES, classify_address
from netsentinel.service import ScanDeps, ScanRequest, run_scan
from netsentinel.validator import parse_target

V4 = ["10.0.0.1", "10.0.0.2"]
V6 = ["fd00::1", "fd00::2"]


def _deps(dns: Any = None, net: Any = None) -> ScanDeps:
    return ScanDeps(getaddrinfo=dns, socket_factory=net)


def _ports(count: int) -> tuple[int, ...]:
    return tuple(range(1, count + 1))


def _cli(argv: list[str], dns: Any, net: Any, now: Any) -> tuple[int, str]:
    err = io.StringIO()
    deps = ScanDeps(getaddrinfo=dns, socket_factory=net, now=now)
    code = cli.main(argv, stdout=io.StringIO(), stderr=err, deps=deps)
    return code, err.getvalue()


@pytest.fixture(autouse=True)
def _in_empty_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Run every test in an empty directory, so no ./reports can interfere."""
    monkeypatch.chdir(tmp_path)


# --- probe limit after DNS expansion ---------------------------------------


def test_real_probe_cap_is_1024() -> None:
    assert MAX_TOTAL_PROBES == 1024
    assert service.MAX_TOTAL_PROBES == MAX_TOTAL_PROBES


def test_dns_expansion_up_to_the_cap_is_scanned(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"dual.test": V4 + V6})
    net = fake_network()
    summary = run_scan(ScanRequest(("dual.test",), _ports(256)), _deps(dns, net))
    assert len(net.connects) == 4 * 256 == MAX_TOTAL_PROBES
    assert len(summary.results) == MAX_TOTAL_PROBES


def test_dns_expansion_one_port_past_the_cap_is_refused_before_connecting(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"dual.test": V4 + V6})
    net = fake_network()
    with pytest.raises(ValidationError, match="1028 probes"):
        run_scan(ScanRequest(("dual.test",), _ports(257)), _deps(dns, net))
    assert net.connects == []


def test_probe_cap_sums_over_every_resolved_target(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"a.test": V4, "b.test": V6, "c.test": ["10.0.0.9"]})
    net = fake_network()
    # 2 + 2 + 1 addresses: 5 x 204 = 1020 fits, 5 x 205 = 1025 does not.
    run_scan(ScanRequest(("a.test", "b.test", "c.test"), _ports(204)), _deps(dns, net))
    assert len(net.connects) == 1020
    net = fake_network()
    with pytest.raises(ValidationError, match="1025 probes"):
        run_scan(ScanRequest(("a.test", "b.test", "c.test"), _ports(205)), _deps(dns, net))
    assert net.connects == []


def test_duplicate_and_mapped_answers_count_once(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    answers = ["10.0.0.1", "10.0.0.1", "::ffff:10.0.0.1", "fd00::1", "fd00:0::1"]
    dns = fake_dns({"dup.test": answers})
    net = fake_network()
    run_scan(ScanRequest(("dup.test",), _ports(512)), _deps(dns, net))
    assert len(net.connects) == 2 * 512


def test_unresolved_targets_do_not_count_towards_the_cap(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"ok.test": V4, "gone.test": socket.gaierror(11001, "not found")})
    net = fake_network()
    summary = run_scan(ScanRequest(("gone.test", "ok.test"), _ports(512)), _deps(dns, net))
    assert len(net.connects) == 1024
    assert summary.results[0].status is ScanStatus.UNRESOLVED


@pytest.mark.parametrize(("family", "expected"), [(socket.AF_INET, V4), (socket.AF_INET6, V6)])
def test_family_filter_applied_before_the_probe_cap(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    family: int,
    expected: list[str],
) -> None:
    dns = fake_dns({"dual.test": V4 + V6})
    net = fake_network()
    with pytest.raises(ValidationError, match="2048 probes"):
        run_scan(ScanRequest(("dual.test",), _ports(512)), _deps(dns, net))
    run_scan(ScanRequest(("dual.test",), _ports(512), ScanConfig(family=family)), _deps(dns, net))
    assert len(net.connects) == 1024
    assert sorted({host for host, _port in net.endpoints}) == expected


def test_cli_probe_cap_after_dns_expansion_exits_2(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    dns, net = fake_dns({"dual.test": V4 + V6}), fake_network()
    code, err = _cli(["-p", "1-257", "dual.test"], dns, net, fixed_now)
    assert code == 2
    assert "1028 probes" in err
    assert net.connects == []
    code, _ = _cli(["-4", "-p", "1-257", "dual.test"], dns, net, fixed_now)
    assert code == 0
    assert len(net.connects) == 2 * 257


# --- -4 / -6 filtering -----------------------------------------------------


@pytest.mark.parametrize(("flag", "answers"), [("-4", V6), ("-6", V4)])
def test_cli_no_address_in_selected_family_exits_4(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Any,
    flag: str,
    answers: list[str],
) -> None:
    dns, net = fake_dns({"one.test": answers}), fake_network()
    code, err = _cli([flag, "-p", "80", "one.test"], dns, net, fixed_now)
    assert code == 4
    assert "addresses" in err
    assert net.connects == []


@pytest.mark.parametrize(
    ("flag", "literal"), [("-4", "fd00::1"), ("-6", "10.0.0.1"), ("-6", "::ffff:10.0.0.1")]
)
def test_cli_literal_of_the_other_family_exits_2_without_dns(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Any,
    flag: str,
    literal: str,
) -> None:
    dns, net = fake_dns(), fake_network()
    code, _ = _cli([flag, "-p", "80", literal], dns, net, fixed_now)
    assert code == 2
    assert dns.calls == []
    assert net.connects == []


@pytest.mark.parametrize(
    "case",
    [
        # The only unsafe answer is in the family the flag filters out.
        ("-4", ["10.0.0.1", "10.0.0.2", "fd00::1", "fe80::1"], "fe80::1"),
        ("-4", ["10.0.0.1", "2001:db8::1"], "2001:db8::1"),
        ("-6", ["fd00::1", "fd00::2", "10.0.0.1", "169.254.0.1"], "169.254.0.1"),
        ("-6", ["fd00::1", "100.64.0.1"], "100.64.0.1"),
    ],
)
def test_cli_unsafe_answer_in_the_filtered_out_family_exits_3(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Any,
    case: tuple[str, list[str], str],
) -> None:
    flag, answers, unsafe = case
    # The case is well formed: the unsafe answer is in the filtered-out family,
    # and every answer of the kept family is safe on its own.
    kept_version = 4 if flag == "-4" else 6
    assert ipaddress.ip_address(unsafe).version != kept_version
    kept = [a for a in answers if ipaddress.ip_address(a).version == kept_version]
    assert kept
    assert all(classify_address(ipaddress.ip_address(a)) in PERMITTED_CATEGORIES for a in kept)
    dns, net = fake_dns({"split.test": answers}), fake_network()
    code, err = _cli([flag, "--allow-public", "-p", "80", "split.test"], dns, net, fixed_now)
    assert code == 3
    assert unsafe in err
    assert net.connects == []
    # The same answers without the unsafe one are scanned normally.
    safe_dns = fake_dns({"split.test": [a for a in answers if a != unsafe]})
    code, _ = _cli([flag, "-p", "80", "split.test"], safe_dns, net, fixed_now)
    assert code == 0
    assert net.connects


# --- DNS lookup capacity ---------------------------------------------------


class _HangingLookups:
    """A getaddrinfo stand-in whose calls block until released one by one.

    ``release_all`` also covers workers that have not registered yet: a
    worker thread may be scheduled only after the test has finished, and it
    must then return at once instead of holding its slot for 10 seconds.
    """

    def __init__(self) -> None:
        self.gates: dict[str, threading.Event] = {}
        self.lock = threading.Lock()
        self.all_released = False

    def _gate(self, host: str) -> threading.Event:
        with self.lock:
            gate = self.gates.setdefault(host, threading.Event())
            if self.all_released:
                gate.set()
            return gate

    def __call__(self, host: str, *_args: Any, **_kwargs: Any) -> list[tuple[Any, ...]]:
        self._gate(host).wait(10)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0))]

    def release(self, host: str) -> None:
        self._gate(host).set()

    def release_all(self) -> None:
        with self.lock:
            self.all_released = True
            for gate in self.gates.values():
                gate.set()


def test_release_all_covers_workers_that_register_late() -> None:
    hanging = _HangingLookups()
    hanging.release_all()  # before any worker has run
    finished = threading.Event()

    def late_worker() -> None:
        hanging("late.test")
        finished.set()

    thread = threading.Thread(target=late_worker, daemon=True)
    thread.start()
    assert finished.wait(2), "a late worker waited for a gate nobody would set"
    thread.join(2)


def test_release_all_unblocks_registered_workers() -> None:
    hanging = _HangingLookups()
    started, finished = threading.Event(), threading.Event()

    def worker() -> None:
        started.set()
        hanging("early.test")
        finished.set()

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    assert started.wait(2)
    # "started" is set before the worker reaches the gate; wait until it has
    # really registered, so this test covers the already-registered case.
    deadline = time.monotonic() + 2
    while not _is_registered(hanging, "early.test"):
        assert time.monotonic() < deadline, "the worker never registered its gate"
        time.sleep(0.001)
    hanging.release_all()
    assert finished.wait(2)
    thread.join(2)


def _is_registered(hanging: _HangingLookups, host: str) -> bool:
    with hanging.lock:
        return host in hanging.gates


def _wait_for_free_slots(slots: threading.BoundedSemaphore, count: int) -> None:
    for _ in range(count):
        assert slots.acquire(timeout=5), "a DNS slot was leaked"
    for _ in range(count):
        slots.release()


def test_capacity_boundary_with_the_real_slot_count(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any]
) -> None:
    assert MAX_CONCURRENT_DNS_LOOKUPS == 8
    slots = threading.BoundedSemaphore(MAX_CONCURRENT_DNS_LOOKUPS)  # isolated, real size
    monkeypatch.setattr(resolver, "_lookup_slots", slots)
    hanging = _HangingLookups()
    quick = fake_dns({"quick.test": ["10.0.0.5"]})
    try:
        for index in range(MAX_CONCURRENT_DNS_LOOKUPS - 1):
            with pytest.raises(ResolutionTimeout):
                resolver.resolve(f"h{index}.test", timeout=0.05, getaddrinfo=hanging)
        # One slot left: a lookup still runs and returns.
        assert resolver.resolve("quick.test", getaddrinfo=quick)
        with pytest.raises(ResolutionTimeout):
            resolver.resolve("last.test", timeout=0.05, getaddrinfo=hanging)
        # Every slot is now held by an abandoned lookup.
        with pytest.raises(ResolutionCapacityError):
            resolver.resolve("quick.test", getaddrinfo=quick)
        # Once one abandoned lookup returns, exactly one slot comes back.
        hanging.release("h0.test")
        _wait_for_free_slots(slots, 1)
        assert resolver.resolve("quick.test", getaddrinfo=quick)
        with pytest.raises(ResolutionTimeout):
            resolver.resolve("again.test", timeout=0.05, getaddrinfo=hanging)
        with pytest.raises(ResolutionCapacityError):
            resolver.resolve("quick.test", getaddrinfo=quick)
    finally:
        hanging.release_all()
    _wait_for_free_slots(slots, MAX_CONCURRENT_DNS_LOOKUPS)


def test_exhausted_capacity_leaves_literals_scannable_and_cli_exits_4(
    monkeypatch: pytest.MonkeyPatch,
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Any,
) -> None:
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(resolver, "_lookup_slots", slots)
    assert slots.acquire(blocking=False)  # stand in for an abandoned lookup
    try:
        dns, net = fake_dns({"host.test": ["10.0.0.5"]}), fake_network()
        summary = run_scan(ScanRequest(("host.test", "10.0.0.9"), (80,)), _deps(dns, net))
        assert [r.status for r in summary.results] == [ScanStatus.UNRESOLVED, ScanStatus.CLOSED]
        assert net.endpoints == [("10.0.0.9", 80)]
        assert dns.calls == []
        code, err = _cli(["-p", "80", "host.test"], dns, fake_network(), fixed_now)
        assert code == 4
        assert "slots" in err
    finally:
        slots.release()


# --- CIDR input ------------------------------------------------------------


# Phase 3 P1.1 accepts CIDR ranges of /22 or longer (IPv4) and /118 or longer
# (IPv6). Every input below is still invalid and still refused; the two
# single-host ranges this section used to refuse are now scanned (see the
# acceptance tests after it).
@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("10.0.0.0/8", "too large"),
        ("10.0.0.0/0", "host bits set"),  # host bits are checked before the size
        ("127.0.0.1/31", "host bits set"),
        ("fd00::/7", "host bits set"),
        ("fd00::1/64", "host bits set"),
        ("localhost/24", "is not an IP address"),
        ("/24", "expected ADDRESS/PREFIX"),
    ],
)
def test_invalid_cidr_input_is_rejected(text: str, reason: str) -> None:
    with pytest.raises(TargetSpecError, match="CIDR") as info:
        parse_target(text)
    assert reason in str(info.value)


@pytest.mark.parametrize("text", ["10.0.0.1/24", "fd00::/117", "localhost/24", "10.0.0.0/024"])
def test_cli_invalid_cidr_exits_2_without_dns_or_network(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Any,
    text: str,
) -> None:
    dns, net = fake_dns(), fake_network()
    code, err = _cli(["-p", "80", text], dns, net, fixed_now)
    assert code == 2
    assert "CIDR" in err
    assert dns.calls == []
    assert net.connects == []


@pytest.mark.parametrize(
    ("text", "address"), [("10.0.0.1/32", "10.0.0.1"), ("fd00::1/128", "fd00::1")]
)
def test_cli_single_host_cidr_scans_exactly_that_address_without_dns(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Any,
    text: str,
    address: str,
) -> None:
    dns, net = fake_dns(), fake_network()
    code, err = _cli(["-p", "80", text], dns, net, fixed_now)
    assert code == 0, err
    assert dns.calls == []
    assert net.endpoints == [(address, 80)]
    assert "skipped" not in err


# --- scoped addresses ------------------------------------------------------


@pytest.mark.parametrize(
    "text", ["fe80::1%1", "fe80::1%eth0", "fd00::1%2", "::1%1", "::ffff:10.0.0.1%1", "%1"]
)
def test_scoped_literals_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError, match="zone"):
        parse_target(text)


@pytest.mark.parametrize("allow_public", [False, True])
@pytest.mark.parametrize("ip", ["fd00::1", "::1", "2606:4700::1111", "fe80::1"])
def test_scoped_dns_answers_refused_for_every_category(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], ip: str, allow_public: bool
) -> None:
    raw = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, 0, 0, 9))]
    dns, net = fake_dns({"scoped.test": raw}, raw=True), fake_network()
    config = ScanConfig(allow_public=allow_public)
    with pytest.raises(SafetyViolation) as info:
        run_scan(ScanRequest(("scoped.test",), (80,), config), _deps(dns, net))
    assert info.value.reason_code == "zone-id"
    assert net.connects == []


def test_one_scoped_answer_refuses_the_whole_run(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    raw = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00::1", 0, 0, 3)),
    ]
    plain = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", 0))]
    dns = fake_dns({"scoped.test": raw, "plain.test": plain}, raw=True)
    net = fake_network()
    code, err = _cli(["-4", "-p", "80", "plain.test", "scoped.test"], dns, net, fixed_now)
    assert code == 3
    assert "zone" in err
    assert net.connects == []


# --- literal de-duplication and the probe limit ----------------------------


@pytest.mark.parametrize(
    "spellings",
    [
        ["10.0.0.1", "::ffff:10.0.0.1"],
        ["::ffff:10.0.0.1", "::FFFF:10.0.0.1", "::ffff:a00:1"],
        ["fd00::1", "FD00::1", "fd00:0:0:0:0:0:0:1", "fd00:0000::0001"],
    ],
)
def test_literal_spellings_count_once_towards_the_probe_limit(
    fake_network: Callable[..., Any], spellings: list[str]
) -> None:
    """Without de-duplication these would need 2048+ probes and be refused."""
    net = fake_network()
    summary = run_scan(ScanRequest(tuple(spellings), _ports(1024)), _deps(net=net))
    assert len(net.connects) == 1024
    assert len({r.address for r in summary.results}) == 1


def test_distinct_literals_up_to_the_probe_limit(fake_network: Callable[..., Any]) -> None:
    literals = ("10.0.0.1", "10.0.0.2", "fd00::1", "fd00::2")
    net = fake_network()
    run_scan(ScanRequest(literals, _ports(256)), _deps(net=net))
    assert len(net.connects) == 1024
    net = fake_network()
    with pytest.raises(ValidationError, match="1028 probes"):
        run_scan(ScanRequest(literals, _ports(257)), _deps(net=net))
    assert net.connects == []


def test_literal_and_hostname_answer_for_the_same_address_both_count(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    """Targets are de-duplicated by spelling, not by resolved address."""
    dns = fake_dns({"same.test": ["10.0.0.1"]})
    net = fake_network()
    run_scan(ScanRequest(("10.0.0.1", "same.test"), _ports(512)), _deps(dns, net))
    assert len(net.connects) == 1024
    with pytest.raises(ValidationError, match="1026 probes"):
        run_scan(ScanRequest(("10.0.0.1", "same.test"), _ports(513)), _deps(dns, net))


def test_cli_duplicate_literals_scanned_once(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network()
    code, _ = _cli(["-p", "1-1024", "10.0.0.1", "::ffff:10.0.0.1"], fake_dns(), net, fixed_now)
    assert code == 0
    assert len(net.connects) == 1024
