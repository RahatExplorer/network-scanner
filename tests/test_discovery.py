"""Evidence-based TCP host discovery (P4.3): evidence, classification, service, CLI, reports.

Every scan here runs on the fake DNS and fake sockets from conftest.py; the
autouse guard there fails any test that tries to contact a real address.
The real loopback checks live in test_loopback.py.
"""

import csv
import dataclasses
import errno
import io
import itertools
import json
import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from netsentinel import cli, discovery
from netsentinel.config import MAX_TARGETS, MAX_TOTAL_PROBES, ScanConfig
from netsentinel.discovery import build_host_evidence
from netsentinel.errors import ReportError
from netsentinel.models import (
    ErrorInfo,
    EvidenceGap,
    HostClassification,
    HostEvidence,
    ScanResult,
    ScanStatus,
    ScanSummary,
    Target,
)
from netsentinel.profiles import profile_ports
from netsentinel.reporter import (
    CSV_COLUMNS,
    DISCOVERY_CSV_COLUMNS,
    DISCOVERY_HEADING,
    format_csv,
    format_text,
    render,
    to_json_obj,
)
from netsentinel.resolver import resolve_literal
from netsentinel.service import ScanDeps, ScanInterrupted, ScanRequest, run_scan

RESPONSIVE = HostClassification.TCP_RESPONSIVE
OBSERVED = HostClassification.TCP_RESPONSE_OBSERVED
SILENT = HostClassification.NO_RESPONSE_OBSERVED
INCONCLUSIVE = HostClassification.INCONCLUSIVE

HOST_KEYS = [
    "target",
    "address",
    "classification",
    "ports_planned",
    "ports_tested",
    "open",
    "closed",
    "filtered",
    "error",
    "not_tested",
    "open_ports",
    "complete",
    "gaps",
]


def _evidence(**fields: Any) -> HostEvidence:
    base: dict[str, Any] = {"target": "t", "address": "10.0.0.1", "ports_planned": 3}
    base.update(fields)
    return HostEvidence(**base)


# --- the classification rules --------------------------------------------------------


@pytest.mark.parametrize(
    ("fields", "expected", "gaps"),
    [
        # Rule 1: any accepted connection, whatever else happened.
        ({"open_ports": (22, 80, 443)}, RESPONSIVE, ()),
        ({"open_ports": (22,), "closed": 2}, RESPONSIVE, ()),
        ({"open_ports": (22,), "filtered": 2}, RESPONSIVE, ()),
        ({"open_ports": (22,), "errors": 2}, RESPONSIVE, ("probe_error",)),
        ({"open_ports": (22,), "not_tested": 2}, RESPONSIVE, ("not_tested",)),
        # Rule 2: a refusal, but no accepted connection.
        ({"closed": 3}, OBSERVED, ()),
        ({"closed": 1, "filtered": 2}, OBSERVED, ()),
        ({"closed": 1, "errors": 2}, OBSERVED, ("probe_error",)),
        ({"closed": 1, "not_tested": 2}, OBSERVED, ("not_tested",)),
        ({"closed": 1, "errors": 1, "not_tested": 1}, OBSERVED, ("probe_error", "not_tested")),
        # Rule 3: only when every planned port timed out.
        ({"filtered": 3}, SILENT, ()),
        # Rule 4: silence with incomplete evidence is never "no response".
        ({"filtered": 2, "errors": 1}, INCONCLUSIVE, ("probe_error",)),
        ({"filtered": 2, "not_tested": 1}, INCONCLUSIVE, ("not_tested",)),
        ({"errors": 3}, INCONCLUSIVE, ("probe_error",)),
        ({"not_tested": 3}, INCONCLUSIVE, ("not_tested",)),
        ({"errors": 1, "not_tested": 2}, INCONCLUSIVE, ("probe_error", "not_tested")),
        ({"address": None, "not_tested": 3}, INCONCLUSIVE, ("unresolved",)),
    ],
)
def test_classification_rules(
    fields: dict[str, Any], expected: HostClassification, gaps: tuple[str, ...]
) -> None:
    host = _evidence(**fields)
    assert host.classification is expected
    assert tuple(map(str, host.gaps)) == gaps


def test_classification_is_total_and_never_claims_silence_on_incomplete_evidence() -> None:
    """Every split of 4 planned ports: the rules hold for all of them."""
    seen = set()
    for split in itertools.product(range(5), repeat=5):
        if sum(split) != 4:
            continue
        opened, closed, filtered, errors, untested = split
        host = _evidence(
            ports_planned=4,
            open_ports=tuple(range(1, opened + 1)),
            closed=closed,
            filtered=filtered,
            errors=errors,
            not_tested=untested,
        )
        kind = host.classification
        seen.add(kind)
        assert (kind is RESPONSIVE) == (opened > 0)
        assert (kind is OBSERVED) == (opened == 0 and closed > 0)
        assert (kind is SILENT) == (filtered == 4)
        if kind is SILENT:
            assert host.gaps == ()
            assert host.ports_tested == 4
        if kind is INCONCLUSIVE:
            assert host.gaps != ()
        assert (EvidenceGap.PROBE_ERROR in host.gaps) == (errors > 0)
        assert (EvidenceGap.NOT_TESTED in host.gaps) == (untested > 0)
        assert host.ports_tested == 4 - untested
    assert seen == set(HostClassification)


def test_classification_is_derived_not_stored() -> None:
    names = [field.name for field in dataclasses.fields(HostEvidence)]
    assert "classification" not in names
    assert "gaps" not in names
    with pytest.raises(TypeError):
        HostEvidence("t", "10.0.0.1", 1, classification="tcp_responsive")  # type: ignore[call-arg]


def test_classification_and_gap_values_are_stable() -> None:
    assert [str(kind) for kind in HostClassification] == [
        "tcp_responsive",
        "tcp_response_observed",
        "no_response_observed",
        "inconclusive",
    ]
    assert [str(gap) for gap in EvidenceGap] == ["unresolved", "probe_error", "not_tested"]


# --- evidence validation -------------------------------------------------------------


def test_evidence_is_frozen() -> None:
    host = _evidence(filtered=3)
    with pytest.raises(dataclasses.FrozenInstanceError):
        host.filtered = 0  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        host.open_ports = (1,)  # type: ignore[misc]


@pytest.mark.parametrize(
    ("fields", "error", "message"),
    [
        ({"target": None, "filtered": 3}, TypeError, "target"),
        ({"address": 1, "filtered": 3}, TypeError, "address"),
        ({"ports_planned": 0}, ValueError, "at least 1"),
        ({"ports_planned": True, "filtered": 1}, TypeError, "ports_planned"),
        ({"ports_planned": 3.0, "filtered": 3}, TypeError, "ports_planned"),
        ({"filtered": -1, "closed": 4}, ValueError, "negative"),
        ({"closed": True, "filtered": 2}, TypeError, "closed"),
        ({"errors": "3"}, TypeError, "errors"),
        ({"not_tested": None, "filtered": 3}, TypeError, "not_tested"),
        ({"open_ports": [22, 80, 443]}, TypeError, "tuple"),
        ({"open_ports": (22, 80, True)}, TypeError, "ints"),
        ({"open_ports": (0, 80, 443)}, ValueError, "outside"),
        ({"open_ports": (22, 80, 65536)}, ValueError, "outside"),
        ({"open_ports": (80, 22, 443)}, ValueError, "ascending"),
        ({"open_ports": (22, 22, 443)}, ValueError, "ascending"),
        ({"filtered": 2}, ValueError, "add up"),
        ({"filtered": 4}, ValueError, "add up"),
        ({"address": None, "closed": 3}, ValueError, "unresolved"),
        ({"address": None, "open_ports": (22,), "not_tested": 2}, ValueError, "unresolved"),
    ],
)
def test_evidence_rejects_inconsistent_values(
    fields: dict[str, Any], error: type[Exception], message: str
) -> None:
    with pytest.raises(error, match=message):
        _evidence(**fields)


def test_evidence_to_dict() -> None:
    host = _evidence(ports_planned=5, open_ports=(22, 443), closed=1, errors=1, not_tested=1)
    assert host.to_dict() == {
        "target": "t",
        "address": "10.0.0.1",
        "classification": "tcp_responsive",
        "ports_planned": 5,
        "ports_tested": 4,
        "open": 2,
        "closed": 1,
        "filtered": 0,
        "error": 1,
        "not_tested": 1,
        "open_ports": [22, 443],
        "complete": False,
        "gaps": ["probe_error", "not_tested"],
    }
    assert list(host.to_dict()) == HOST_KEYS
    unresolved = _evidence(address=None, not_tested=3).to_dict()
    assert unresolved["classification"] == "inconclusive"
    assert unresolved["ports_tested"] == 0
    assert unresolved["gaps"] == ["unresolved"]


# --- aggregation (no network) --------------------------------------------------------


def _target(label: str, *ips: str) -> Target:
    import ipaddress

    return Target(label, tuple(resolve_literal(ipaddress.ip_address(ip)) for ip in ips))


def _result(target: str, address: str, port: int, status: ScanStatus) -> ScanResult:
    error = ErrorInfo("OSError", "boom") if status is ScanStatus.ERROR else None
    return ScanResult(target, address, port, status, elapsed_ms=1.0, error=error)


def _placeholder(label: str) -> ScanResult:
    return ScanResult(label, None, None, ScanStatus.UNRESOLVED, error=ErrorInfo("E", "x"))


def test_aggregation_groups_by_target_and_address_in_plan_order() -> None:
    items = [
        _target("b.test", "10.0.0.2", "fd00::2"),
        _placeholder("gone.test"),
        _target("10.0.0.1", "10.0.0.1"),
    ]
    ports = (22, 80)
    results = [
        _result("b.test", "10.0.0.2", 22, ScanStatus.CLOSED),
        _result("b.test", "10.0.0.2", 80, ScanStatus.OPEN),
        _result("b.test", "fd00::2", 22, ScanStatus.FILTERED),
        _result("b.test", "fd00::2", 80, ScanStatus.FILTERED),
        items[1],
        _result("10.0.0.1", "10.0.0.1", 22, ScanStatus.ERROR),
        _result("10.0.0.1", "10.0.0.1", 80, ScanStatus.FILTERED),
    ]
    hosts = build_host_evidence(items, ports, results, complete=True)
    assert [(h.target, h.address, h.classification) for h in hosts] == [
        ("b.test", "10.0.0.2", RESPONSIVE),
        ("b.test", "fd00::2", SILENT),
        ("gone.test", None, INCONCLUSIVE),
        ("10.0.0.1", "10.0.0.1", INCONCLUSIVE),
    ]
    assert hosts[0].open_ports == (80,)
    assert hosts[0].closed == 1
    assert hosts[3].errors == 1
    assert hosts[3].filtered == 1


def test_the_same_address_under_two_labels_stays_two_hosts() -> None:
    items = [_target("a.test", "10.0.0.1"), _target("b.test", "10.0.0.1")]
    results = [
        _result("a.test", "10.0.0.1", 22, ScanStatus.OPEN),
        _result("b.test", "10.0.0.1", 22, ScanStatus.CLOSED),
    ]
    hosts = build_host_evidence(items, (22,), results, complete=True)
    assert [h.classification for h in hosts] == [RESPONSIVE, OBSERVED]


def test_interrupted_results_with_gaps_become_not_tested() -> None:
    """With several workers an interrupted scan may keep later ports but not earlier ones."""
    items = [_target("a", "10.0.0.1"), _placeholder("u"), _target("b", "10.0.0.2")]
    results = [
        _result("a", "10.0.0.1", 80, ScanStatus.FILTERED),
        _result("a", "10.0.0.1", 443, ScanStatus.FILTERED),
    ]
    hosts = build_host_evidence(items, (22, 80, 443), results, complete=False)
    assert [(h.classification, h.not_tested, h.gaps) for h in hosts] == [
        (INCONCLUSIVE, 1, (EvidenceGap.NOT_TESTED,)),
        (INCONCLUSIVE, 3, (EvidenceGap.UNRESOLVED,)),  # its placeholder row is missing
        (INCONCLUSIVE, 3, (EvidenceGap.NOT_TESTED,)),  # no probe ran at all
    ]


@pytest.mark.parametrize(
    "results",
    [
        [_result("a", "10.0.0.9", 22, ScanStatus.OPEN)],  # unplanned address
        [_result("x", "10.0.0.1", 22, ScanStatus.OPEN)],  # unplanned label
        [_result("a", "10.0.0.1", 25, ScanStatus.OPEN)],  # unplanned port
        [
            _result("a", "10.0.0.1", 22, ScanStatus.OPEN),
            _result("a", "10.0.0.1", 22, ScanStatus.CLOSED),
        ],  # duplicate
        [_placeholder("a")],  # unresolved row for a resolved target
        [ScanResult("u", "10.0.0.1", None, ScanStatus.UNRESOLVED)],  # placeholder with address
        [ScanResult("a", "10.0.0.1", None, ScanStatus.CLOSED)],  # no port
    ],
)
def test_results_outside_the_plan_are_refused(results: list[ScanResult]) -> None:
    items = [_target("a", "10.0.0.1"), _placeholder("u")]
    with pytest.raises(RuntimeError, match="do not match the scan plan"):
        build_host_evidence(items, (22, 80), results, complete=False)


def test_missing_results_are_refused_when_the_scan_finished() -> None:
    items = [_target("a", "10.0.0.1")]
    partial = [_result("a", "10.0.0.1", 22, ScanStatus.OPEN)]
    with pytest.raises(RuntimeError, match="do not match the scan plan"):
        build_host_evidence(items, (22, 80), partial, complete=True)
    hosts = build_host_evidence(items, (22, 80), partial, complete=False)
    assert hosts[0].not_tested == 1


def test_duplicate_planned_addresses_and_bad_ports_are_refused() -> None:
    twice = [_target("a", "10.0.0.1"), _target("a", "10.0.0.1")]
    with pytest.raises(RuntimeError):
        build_host_evidence(twice, (22,), [], complete=False)
    with pytest.raises(ValueError, match="unique"):
        build_host_evidence([_target("a", "10.0.0.1")], (), [], complete=False)
    with pytest.raises(ValueError, match="unique"):
        build_host_evidence([_target("a", "10.0.0.1")], (22, 22), [], complete=False)


def test_aggregation_touches_no_socket_and_no_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access during aggregation")

    items = [_target("a", "10.0.0.1")]
    results = [_result("a", "10.0.0.1", 22, ScanStatus.OPEN)]
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    assert build_host_evidence(items, (22,), results, complete=True)[0].classification is RESPONSIVE


def test_discovery_module_imports_only_models() -> None:
    import ast

    tree = ast.parse(Path(discovery.__file__).read_text(encoding="utf-8"))
    modules = {
        node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module
    }
    modules |= {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert modules == {"collections.abc", "netsentinel.models"}


# --- the service -----------------------------------------------------------------------


def _deps(net: Any, dns: Any = None, **extra: Any) -> ScanDeps:
    return ScanDeps(
        getaddrinfo=dns,
        socket_factory=net,
        now=_wall_clock(),
        clock=itertools.count(100, 0.25).__next__,
        **extra,
    )


def _wall_clock() -> Callable[[], datetime]:
    seconds = itertools.count()
    return lambda: datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=next(seconds))


def test_discover_defaults_to_off_and_must_be_a_bool() -> None:
    assert ScanRequest(("127.0.0.1",), (22,)).discover is False
    for bad in (1, "yes", None):
        with pytest.raises(TypeError, match="discover"):
            ScanRequest(("127.0.0.1",), (22,), discover=bad)  # type: ignore[arg-type]


def test_without_discover_the_summary_has_no_hosts(fake_network: Callable[..., Any]) -> None:
    summary = run_scan(ScanRequest(("127.0.0.1",), (22, 80)), _deps(fake_network()))
    assert summary.hosts is None


def test_discover_changes_nothing_but_the_hosts(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any]
) -> None:
    outcomes = {("10.0.0.1", 22): None, ("10.0.0.2", 80): TimeoutError, ("fd00::1", 443): OSError}
    table = {"multi.test": ["10.0.0.3", "fd00::1"]}
    targets = ("10.0.0.1", "10.0.0.2", "multi.test", "missing.test", "10.0.1.0/30")
    runs = []
    for discover in (False, True):
        net, dns = fake_network(outcomes), fake_dns(table)
        request = ScanRequest(targets, (22, 80, 443), discover=discover)
        runs.append((run_scan(request, _deps(net, dns)), net, dns))
    (plain, plain_net, plain_dns), (found, found_net, found_dns) = runs
    assert dataclasses.replace(found, hosts=None) == plain
    assert found_net.connects == plain_net.connects  # not one extra probe
    assert found_dns.calls == plain_dns.calls  # not one extra lookup
    assert len(found_net.sockets) == len(plain_net.sockets) == 6 * 3
    assert found.hosts is not None
    assert [(h.target, h.address, h.classification) for h in found.hosts] == [
        ("10.0.0.1", "10.0.0.1", RESPONSIVE),
        ("10.0.0.2", "10.0.0.2", OBSERVED),
        ("multi.test", "10.0.0.3", OBSERVED),
        ("multi.test", "fd00::1", OBSERVED),
        ("missing.test", None, INCONCLUSIVE),
        ("10.0.1.0/30", "10.0.1.1", OBSERVED),
        ("10.0.1.0/30", "10.0.1.2", OBSERVED),
    ]
    # The network and broadcast addresses of the range were never scanned or classified.
    assert {h.address for h in found.hosts}.isdisjoint({"10.0.1.0", "10.0.1.3"})


@pytest.mark.parametrize("workers", [1, 4])
def test_classification_through_the_scanner_outcomes(
    fake_network: Callable[..., Any], workers: int
) -> None:
    """Accepted, refused, timed out and failed connections, as the scanner reports them."""
    outcomes: dict[tuple[str, int], Any] = {}
    for port in (22, 80, 443):
        outcomes["10.0.0.1", port] = TimeoutError
        outcomes["10.0.0.2", port] = TimeoutError
        outcomes["10.0.0.3", port] = OSError(errno.EHOSTUNREACH, "No route to host")
        outcomes["10.0.0.5", port] = socket.timeout
    outcomes["10.0.0.1", 443] = None
    outcomes["10.0.0.2", 443] = ConnectionRefusedError
    outcomes["10.0.0.4", 22] = OSError(errno.ENETUNREACH, "Network is unreachable")
    net = fake_network(outcomes, default=TimeoutError)
    targets = tuple(f"10.0.0.{n}" for n in range(1, 6))
    request = ScanRequest(targets, (22, 80, 443), ScanConfig(workers=workers), discover=True)
    hosts = run_scan(request, _deps(net)).hosts
    assert hosts is not None
    assert [(h.classification, h.gaps) for h in hosts] == [
        (RESPONSIVE, ()),
        (OBSERVED, ()),
        (INCONCLUSIVE, (EvidenceGap.PROBE_ERROR,)),  # errors are not timeouts
        (INCONCLUSIVE, (EvidenceGap.PROBE_ERROR,)),  # 2 timeouts + 1 error: not silent
        (SILENT, ()),
    ]


def test_a_local_socket_error_is_never_counted_as_silence(
    fake_network: Callable[..., Any],
) -> None:
    net = fake_network(create_error=OSError(errno.EMFILE, "Too many open files"))
    request = ScanRequest(("10.0.0.1",), (22, 80), discover=True)
    hosts = run_scan(request, _deps(net)).hosts
    assert hosts is not None
    assert hosts[0].classification is INCONCLUSIVE
    assert hosts[0].errors == 2
    assert hosts[0].filtered == 0


def _interrupted(request: ScanRequest, net: Any) -> ScanSummary:
    with pytest.raises(ScanInterrupted) as caught:
        run_scan(request, _deps(net))
    assert caught.value.summary.interrupted
    return caught.value.summary


@pytest.mark.parametrize("workers", [1, 2])
def test_ctrl_c_during_the_scan_marks_untested_ports(
    fake_network: Callable[..., Any], workers: int
) -> None:
    outcomes = {(f"10.0.0.{n}", p): TimeoutError for n in (1, 3) for p in (22, 80, 443)}
    outcomes["10.0.0.2", 80] = KeyboardInterrupt
    net = fake_network(outcomes)
    request = ScanRequest(
        ("10.0.0.1", "10.0.0.2", "10.0.0.3"),
        (22, 80, 443),
        ScanConfig(workers=workers),
        discover=True,
    )
    summary = _interrupted(request, net)
    assert summary.hosts is not None
    first, second, third = summary.hosts
    assert (first.classification, first.gaps) == (SILENT, ())  # finished before Ctrl+C
    assert second.classification is OBSERVED  # 22 refused before Ctrl+C
    assert EvidenceGap.NOT_TESTED in second.gaps
    if workers == 1:
        assert (third.classification, third.not_tested) == (INCONCLUSIVE, 3)
    # With several workers a probe of the third host may already be running when
    # Ctrl+C arrives; however many finished, silence with gaps stays inconclusive.
    if third.not_tested:
        assert third.classification is INCONCLUSIVE
        assert third.gaps == (EvidenceGap.NOT_TESTED,)


def test_ctrl_c_before_any_response_is_inconclusive_not_silent(
    fake_network: Callable[..., Any],
) -> None:
    outcomes = {("10.0.0.1", 22): TimeoutError, ("10.0.0.1", 80): KeyboardInterrupt}
    request = ScanRequest(("10.0.0.1",), (22, 80, 443), discover=True)
    summary = _interrupted(request, fake_network(outcomes))
    assert summary.hosts is not None
    assert summary.hosts[0].classification is INCONCLUSIVE
    assert summary.hosts[0].filtered == 1
    assert summary.hosts[0].not_tested == 2


def test_ctrl_c_during_banner_collection_keeps_complete_evidence(
    fake_network: Callable[..., Any],
) -> None:
    net = fake_network(
        {("10.0.0.1", 22): None, ("10.0.0.1", 80): TimeoutError},
        replies={("10.0.0.1", 22): [KeyboardInterrupt]},
    )
    request = ScanRequest(("10.0.0.1",), (22, 80, 443), ScanConfig(banner=True), discover=True)
    summary = _interrupted(request, net)
    assert summary.banner_interrupted
    assert summary.hosts is not None
    host = summary.hosts[0]
    assert (host.classification, host.gaps, host.ports_tested) == (RESPONSIVE, (), 3)


def test_every_summary_path_carries_hosts_only_when_asked(
    fake_network: Callable[..., Any],
) -> None:
    def request(discover: bool, **config: Any) -> ScanRequest:
        return ScanRequest(("127.0.0.1",), (22, 25, 80), ScanConfig(**config), discover=discover)

    for discover in (False, True):
        finished = run_scan(request(discover), _deps(fake_network()))
        sequential = _interrupted(
            request(discover), fake_network({("127.0.0.1", 25): KeyboardInterrupt})
        )
        concurrent = _interrupted(
            request(discover, workers=2), fake_network({("127.0.0.1", 25): KeyboardInterrupt})
        )
        banners = _interrupted(
            request(discover, banner=True),
            fake_network(
                {("127.0.0.1", 22): None}, replies={("127.0.0.1", 22): [KeyboardInterrupt]}
            ),
        )
        for summary in (finished, sequential, concurrent, banners):
            assert (summary.hosts is not None) is discover


def test_banner_skips_over_the_budget_do_not_change_the_evidence(
    fake_network: Callable[..., Any],
) -> None:
    """700 open ports + banners: 324 banners are read, 376 skipped; evidence is complete."""
    ports = tuple(range(1, 701))
    net = fake_network(default=None)
    request = ScanRequest(("127.0.0.1",), ports, ScanConfig(banner=True), discover=True)
    summary = run_scan(request, _deps(net))
    assert len(net.sockets) == MAX_TOTAL_PROBES
    statuses = [r.banner_status for r in summary.results]
    assert statuses.count("skipped") == 376
    assert summary.hosts is not None
    host = summary.hosts[0]
    assert (host.classification, host.gaps, len(host.open_ports)) == (RESPONSIVE, (), 700)


# --- the command line ------------------------------------------------------------------


class Run:
    def __init__(self, code: int, out: str, err: str) -> None:
        self.code, self.out, self.err = code, out, err


@pytest.fixture(autouse=True)
def work_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def run(fake_dns: Callable[..., Any], fake_network: Callable[..., Any]) -> Callable[..., Run]:
    def _run(argv: list[str], *, dns: Any = None, net: Any = None) -> Run:
        out, err = io.StringIO(), io.StringIO()
        deps = _deps(net if net is not None else fake_network(), dns or fake_dns())
        code = cli.main(argv, stdout=out, stderr=err, deps=deps)
        return Run(code, out.getvalue(), err.getvalue())

    return _run


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[ScanRequest]:
    seen: list[ScanRequest] = []
    real = cli.run_scan

    def recording(request: ScanRequest, deps: Any = None) -> ScanSummary:
        seen.append(request)
        return real(request, deps)

    monkeypatch.setattr(cli, "run_scan", recording)
    return seen


def test_discover_option_is_a_plain_flag_with_honest_help(run: Callable[..., Run]) -> None:
    result = run(["--help"])
    assert result.code == 0
    help_text = " ".join(result.out.split())
    assert "--discover" in help_text
    assert "sends no extra probes" in help_text
    assert "Silence never proves a host is offline" in help_text
    assert run(["--discover=yes", "-p", "22", "127.0.0.1"]).code == cli.EXIT_USAGE


@pytest.mark.parametrize(
    "argv",
    [
        ["--discover", "127.0.0.1"],  # still needs -p or --profile
        ["--discover", "-p", "22", "--profile", "quick", "127.0.0.1"],
        ["--discover", "-p", "22"],  # no target
        ["--discover", "-p", "0", "127.0.0.1"],
        ["--discover", "--profile", "full", "127.0.0.1"],
    ],
)
def test_discover_does_not_relax_usage_rules(
    run: Callable[..., Run], fake_network: Callable[..., Any], argv: list[str]
) -> None:
    net = fake_network()
    assert run(argv, net=net).code == cli.EXIT_USAGE
    assert net.sockets == []


def test_cli_passes_discover_and_the_same_ports(
    run: Callable[..., Run], requests: list[ScanRequest]
) -> None:
    run(["-p", "22,80", "127.0.0.1"])
    run(["-p", "22,80", "--discover", "127.0.0.1"])
    run(["--profile", "quick", "--discover", "127.0.0.1"])
    assert [(r.ports, r.discover, r.profile) for r in requests] == [
        ((22, 80), False, None),
        ((22, 80), True, None),
        (profile_ports("quick"), True, "quick"),
    ]


@pytest.mark.parametrize(
    "argv",
    [
        ["--discover", "-p", "22", "8.8.8.8"],
        ["--discover", "--profile", "quick", "1.1.1.1", "127.0.0.1"],
        ["--discover", "-p", "22", "2606:4700::1111"],
        ["--discover", "-p", "22", "8.8.8.0/30"],
        ["--discover", "-p", "22", "public.test"],
    ],
)
def test_public_targets_are_still_refused(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    fake_dns: Callable[..., Any],
    argv: list[str],
) -> None:
    net = fake_network()
    result = run(argv, net=net, dns=fake_dns({"public.test": ["93.184.216.34"]}))
    assert result.code == cli.EXIT_SAFETY_REFUSAL
    assert net.sockets == []
    assert result.out == ""


def test_allow_public_still_works_with_discover(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network({("8.8.8.8", 53): None})
    result = run(
        ["--discover", "--allow-public", "-p", "53", "--format", "json", "8.8.8.8"], net=net
    )
    assert result.code == 0
    data = json.loads(result.out)
    assert data["host_discovery"]["hosts"][0]["classification"] == "tcp_responsive"
    assert net.endpoints == [("8.8.8.8", 53)]


@pytest.mark.parametrize(
    "argv",
    [
        ["--discover", "-p", "1-1024", "127.0.0.1", "127.0.0.2"],  # 2048 probes
        ["--discover", "--profile", "common", "10.0.0.0/27"],  # 30 x 50 probes
        ["--discover", "-p", "22", *(f"10.0.0.{n}" for n in range(1, MAX_TARGETS + 2))],
    ],
)
def test_limits_still_refuse_before_any_socket(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    fake_dns: Callable[..., Any],
    argv: list[str],
) -> None:
    net, dns = fake_network(), fake_dns()
    result = run(argv, net=net, dns=dns)
    assert result.code == cli.EXIT_USAGE
    assert net.sockets == []
    assert dns.calls == []
    assert result.out == ""


def test_exactly_the_probe_budget_is_allowed(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    result = run(["--discover", "-p", "1-512", "--format", "json", "127.0.0.1", "::1"], net=net)
    assert result.code == 0
    assert len(net.sockets) == MAX_TOTAL_PROBES
    hosts = json.loads(result.out)["host_discovery"]["hosts"]
    assert [(h["address"], h["ports_tested"]) for h in hosts] == [("127.0.0.1", 512), ("::1", 512)]


@pytest.mark.parametrize(("workers", "rate"), [("1", "10"), ("8", "100")])
def test_workers_and_rate_pass_through_unchanged(
    run: Callable[..., Run], requests: list[ScanRequest], workers: str, rate: str
) -> None:
    run(["--discover", "-p", "22", "--workers", workers, "--rate", rate, "127.0.0.1"])
    assert (requests[0].config.workers, requests[0].config.rate) == (int(workers), float(rate))


# --- reports ---------------------------------------------------------------------------

ARGV = ["-p", "22,80,443", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "nope.test"]


def _mixed_network(fake_network: Callable[..., Any]) -> Any:
    outcomes: dict[tuple[str, int], Any] = {("10.0.0.1", 22): None}
    outcomes |= {("10.0.0.2", p): TimeoutError for p in (22, 80, 443)}
    outcomes |= {("10.0.0.3", p): TimeoutError for p in (80, 443)}
    outcomes["10.0.0.3", 22] = OSError(errno.EHOSTUNREACH, "No route to host")
    return fake_network(outcomes)


@pytest.mark.parametrize("fmt", ["text", "json", "csv"])
def test_reports_without_discover_are_unchanged_by_this_feature(
    run: Callable[..., Run], fake_network: Callable[..., Any], fmt: str
) -> None:
    plain = run([*ARGV, "--format", fmt], net=_mixed_network(fake_network))
    assert plain.code == 0
    assert "host_discovery" not in plain.out
    assert "host_classification" not in plain.out
    assert DISCOVERY_HEADING not in plain.out
    assert "tcp_respons" not in plain.out


def test_text_report_adds_only_the_discovery_section(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    plain = run(ARGV, net=_mixed_network(fake_network))
    found = run([*ARGV, "--discover"], net=_mixed_network(fake_network))
    assert found.code == plain.code == 0
    assert found.err == plain.err == ""
    assert found.out.startswith(plain.out)
    extra = found.out[len(plain.out) :].splitlines()
    assert extra[:8] == [
        "",
        DISCOVERY_HEADING,
        "TARGET     ADDRESS   CLASSIFICATION         EVIDENCE",
        "10.0.0.1   10.0.0.1  tcp_responsive         1 open (22), 2 closed; 3/3 ports tested",
        "10.0.0.2   10.0.0.2  no_response_observed   3 filtered; 3/3 ports tested",
        "10.0.0.3   10.0.0.3  inconclusive           "
        "2 filtered, 1 error; 3/3 ports tested; incomplete: probe_error",
        "10.0.0.4   10.0.0.4  tcp_response_observed  3 closed; 3/3 ports tested",
        "nope.test  -         inconclusive           target not resolved; no port tested",
    ]
    assert extra[8] == (
        "Hosts: 1 tcp_responsive, 1 tcp_response_observed, 1 no_response_observed, "
        "2 inconclusive (5 addresses)"
    )
    notes = " ".join(extra[9:])
    assert "TCP silence does not prove a host is offline" in notes
    assert "firewall" in notes
    assert "middlebox" in notes
    assert "offline" not in " ".join(extra[:9])  # no classification claims it


def test_text_lists_at_most_five_open_ports_per_host(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    result = run(["--discover", "-p", "1-8", "127.0.0.1"], net=fake_network(default=None))
    assert "8 open (1, 2, 3, 4, 5, ...); 8/8 ports tested" in result.out


def test_json_report_adds_one_last_key(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    plain = json.loads(run([*ARGV, "--format", "json"], net=_mixed_network(fake_network)).out)
    found = json.loads(
        run([*ARGV, "--format", "json", "--discover"], net=_mixed_network(fake_network)).out
    )
    block = found.pop("host_discovery")
    assert found == plain  # every existing key and value is untouched
    assert list(block) == ["counts", "hosts"]
    assert block["counts"] == {
        "tcp_responsive": 1,
        "tcp_response_observed": 1,
        "no_response_observed": 1,
        "inconclusive": 2,
    }
    assert [list(host) for host in block["hosts"]] == [HOST_KEYS] * 5
    assert [(h["address"], h["classification"], h["gaps"]) for h in block["hosts"]] == [
        ("10.0.0.1", "tcp_responsive", []),
        ("10.0.0.2", "no_response_observed", []),
        ("10.0.0.3", "inconclusive", ["probe_error"]),
        ("10.0.0.4", "tcp_response_observed", []),
        (None, "inconclusive", ["unresolved"]),
    ]
    assert block["hosts"][0]["open_ports"] == [22]
    assert block["hosts"][2]["error"] == 1


def test_csv_report_appends_one_column(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    plain = list(
        csv.reader(
            io.StringIO(run([*ARGV, "--format", "csv"], net=_mixed_network(fake_network)).out)
        )
    )
    found = list(
        csv.reader(
            io.StringIO(
                run([*ARGV, "--format", "csv", "--discover"], net=_mixed_network(fake_network)).out
            )
        )
    )
    assert plain[0] == list(CSV_COLUMNS)
    assert found[0] == list(DISCOVERY_CSV_COLUMNS) == [*CSV_COLUMNS, "host_classification"]
    assert [row[:-1] for row in found] == plain  # every existing cell is untouched
    classes = {(row[0], row[1]): row[-1] for row in found[1:]}
    assert classes == {
        ("10.0.0.1", "10.0.0.1"): "tcp_responsive",
        ("10.0.0.2", "10.0.0.2"): "no_response_observed",
        ("10.0.0.3", "10.0.0.3"): "inconclusive",
        ("10.0.0.4", "10.0.0.4"): "tcp_response_observed",
        ("nope.test", ""): "inconclusive",
    }


@pytest.mark.parametrize(("fmt", "name"), [("text", "d.txt"), ("json", "d.json"), ("csv", "d.csv")])
def test_reports_written_to_a_file_include_discovery(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    work_dir: Path,
    fmt: str,
    name: str,
) -> None:
    result = run(
        [*ARGV, "--discover", "--format", fmt, "-o", name], net=_mixed_network(fake_network)
    )
    assert result.code == 0
    assert result.out == ""
    text = (work_dir / "reports" / name).read_text(encoding="ascii")
    assert "no_response_observed" in text
    # Still one file, never a second one for the host data.
    assert sorted(p.name for p in (work_dir / "reports").iterdir()) == [name]


def test_report_path_rules_still_apply(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    result = run(["--discover", "-p", "22", "-o", "../escape.json", "127.0.0.1"], net=net)
    assert result.code == cli.EXIT_USAGE
    assert net.sockets == []


@pytest.mark.parametrize("workers", ["1", "2"])
def test_ctrl_c_report_shows_incomplete_hosts(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path, workers: str
) -> None:
    net = fake_network({("10.0.0.1", 80): KeyboardInterrupt}, default=TimeoutError)
    argv = ["-p", "22,80,443", "--discover", "--workers", workers, "--format", "json"]
    result = run([*argv, "-o", "i.json", "10.0.0.1", "10.0.0.2"], net=net)
    assert result.code == cli.EXIT_INTERRUPTED
    data = json.loads((work_dir / "reports" / "i.json").read_text(encoding="ascii"))
    assert data["interrupted"] is True
    first, second = data["host_discovery"]["hosts"]
    assert (first["classification"], first["gaps"]) == ("inconclusive", ["not_tested"])
    assert first["not_tested"] >= 1  # port 80 never produced a result
    # One worker stops at port 80; with two, port 443 may finish beside it.
    assert first["filtered"] == 1 if workers == "1" else first["filtered"] in {1, 2}
    if workers == "1":
        assert (second["classification"], second["ports_tested"]) == ("inconclusive", 0)
    # Every timed-out host with an untested port is inconclusive, never silent.
    if second["not_tested"]:
        assert (second["classification"], second["gaps"]) == ("inconclusive", ["not_tested"])


def _summary(**fields: Any) -> ScanSummary:
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    return ScanSummary(moment, moment, **fields)


@pytest.mark.parametrize("hosts", [[], (object(),), ("tcp_responsive",)])
def test_invalid_host_data_cannot_be_reported(hosts: Any) -> None:
    summary = _summary(results=(), hosts=hosts)
    for fmt in ("text", "json", "csv"):
        with pytest.raises(ReportError, match="host discovery data is not valid"):
            render(summary, fmt)


def test_csv_refuses_a_row_without_a_host() -> None:
    row = _result("a", "10.0.0.1", 22, ScanStatus.OPEN)
    summary = _summary(results=(row,), hosts=(_evidence(target="b", filtered=3),))
    with pytest.raises(ReportError, match="host_classification"):
        format_csv(summary)


def test_host_text_is_escaped_in_every_format() -> None:
    hostile = "evil\x1b[31m\r\n=cmd"
    row = _result(hostile, "10.0.0.1", 22, ScanStatus.OPEN)
    host = _evidence(target=hostile, ports_planned=1, open_ports=(22,))
    summary = _summary(results=(row,), hosts=(host,))
    text = format_text(summary)
    assert "\x1b" not in text
    assert "evil\\x1b[31m\\r\\n=cmd" in text
    assert "\x1b" not in json.dumps(to_json_obj(summary), ensure_ascii=True)
    cells = next(iter(csv.reader(io.StringIO(format_csv(summary).splitlines()[1]))))
    assert cells[0].startswith("evil\\x1b")
    assert cells[-1] == "tcp_responsive"


def test_empty_host_list_is_reported_as_zero_hosts() -> None:
    text = format_text(_summary(results=(), hosts=()))
    assert DISCOVERY_HEADING in text
    assert "(0 addresses)" in text
    assert to_json_obj(_summary(results=(), hosts=()))["host_discovery"] == {
        "counts": dict.fromkeys(map(str, HostClassification), 0),
        "hosts": [],
    }
