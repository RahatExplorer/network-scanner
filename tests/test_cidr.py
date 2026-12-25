"""Phase 3 P1.1: CIDR range targets.

Parsing and limits, exact unique-address counting (checked against brute
force), expansion order and de-duplication, the probe limit before any
expansion or lookup, safety checks on every address of a range, and the
stderr-only notice for skipped addresses.

Everything here uses fake DNS and fake sockets; nothing touches a network.
"""

import io
import ipaddress
import json
import random
import socket
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

import pytest

from netsentinel import cli, service
from netsentinel.config import MAX_TOTAL_PROBES, ScanConfig
from netsentinel.errors import SafetyViolation, TargetSpecError, ValidationError
from netsentinel.models import IPAddress, IPNetwork, ScanResult, SkippedAddress, Target
from netsentinel.safety import SafetyPolicy, check_target
from netsentinel.service import ScanDeps, ScanInterrupted, ScanRequest, run_scan
from netsentinel.validator import (
    count_unique_addresses,
    expand_network,
    parse_network,
    parse_target,
    parse_targets,
    plain_address,
    skipped_addresses,
)

V4N = ipaddress.IPv4Network
V6N = ipaddress.IPv6Network


class _NoSockets:
    """A socket factory that fails the test if anything tries to connect."""

    def __call__(self, *_args: Any) -> Any:
        raise AssertionError("a socket was created")


def _plan(targets: Iterable[str], ports: tuple[int, ...] = (80,), **kwargs: Any) -> Any:
    deps = kwargs.pop("deps", None) or ScanDeps(getaddrinfo=kwargs.pop("dns", None))
    request = ScanRequest(tuple(targets), ports, ScanConfig(**kwargs))
    return service._plan_scan(request, deps)


def _layout(plan: Any) -> list[tuple[str, list[str]]]:
    return [
        (item.label, [str(address.ip) for address in item.addresses])
        for item in plan.items
        if isinstance(item, Target)
    ]


def _cli(argv: list[str], dns: Any, net: Any, now: Any) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(getaddrinfo=dns, socket_factory=net, now=now)
    code = cli.main(argv, stdout=out, stderr=err, deps=deps)
    return code, out.getvalue(), err.getvalue()


# --- parsing and per-range limits ------------------------------------------


@pytest.mark.parametrize(
    ("text", "size"),
    [
        ("10.0.0.0/22", 1024),
        ("10.0.4.0/23", 512),
        ("10.0.0.0/30", 4),
        ("10.0.0.0/31", 2),
        ("10.0.0.7/32", 1),
        ("127.0.0.1/32", 1),
        ("fd00::/118", 1024),
        ("fd00::/126", 4),
        ("fd00::/127", 2),
        ("fd00::1/128", 1),
        ("::1/128", 1),
    ],
)
def test_ranges_within_the_limits_are_accepted(text: str, size: int) -> None:
    network = parse_target(text)
    assert network == ipaddress.ip_network(text)
    assert isinstance(network, (V4N, V6N))
    assert network.num_addresses == size


@pytest.mark.parametrize(
    ("text", "minimum"),
    [
        ("10.0.0.0/21", "/22"),
        ("10.0.0.0/8", "/22"),
        ("0.0.0.0/0", "/22"),
        ("fd00::/117", "/118"),
        ("fd00::/64", "/118"),
        ("::/0", "/118"),
    ],
)
def test_ranges_past_the_limits_are_refused(text: str, minimum: str) -> None:
    with pytest.raises(TargetSpecError, match=f"too large: IPv[46] ranges must be {minimum}"):
        parse_target(text)


@pytest.mark.parametrize(
    ("text", "suggestion"),
    [
        ("10.0.0.1/24", "10.0.0.0/24"),
        ("10.0.0.2/31", "10.0.0.2/31"),  # valid: the control case
        ("10.0.0.5/30", "10.0.0.4/30"),
        ("fd00::1/120", "fd00::/120"),
    ],
)
def test_host_bits_are_refused_with_a_suggestion(text: str, suggestion: str) -> None:
    if text == suggestion:
        assert str(parse_network(text)) == suggestion
        return
    with pytest.raises(TargetSpecError, match="host bits set") as info:
        parse_network(text)
    assert f"did you mean {suggestion}?" in str(info.value)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("10.0.0.0/255.255.255.0", "plain decimal"),
        ("10.0.0.0/0.0.0.255", "plain decimal"),
        ("10.0.0.0/024", "plain decimal"),
        ("10.0.0.0/+24", "plain decimal"),
        ("10.0.0.0/-1", "plain decimal"),
        ("10.0.0.0/2a", "plain decimal"),
        ("10.0.0.0/٢٤", "plain decimal"),  # Arabic-Indic digits "24"
        ("10.0.0.0/1000", "plain decimal"),
        ("10.0.0.0/", "expected ADDRESS/PREFIX"),
        ("/24", "expected ADDRESS/PREFIX"),
        ("10.0.0.0/24/1", "expected ADDRESS/PREFIX"),
        ("10.0.0.0/33", "0-32"),
        ("fd00::/129", "0-128"),
        ("localhost/24", "is not an IP address"),
        ("host.example/30", "is not an IP address"),
        ("010.0.0.0/24", "is not an IP address"),
        ("10.0.0/24", "is not an IP address"),
        ("[fd00::]/120", "remove the brackets"),
    ],
)
def test_malformed_ranges_are_refused(text: str, reason: str) -> None:
    with pytest.raises(TargetSpecError, match="CIDR") as info:
        parse_target(text)
    assert reason in str(info.value)


@pytest.mark.parametrize("text", ["fe80::%eth0/64", "fd00::%1/120"])
def test_zone_identifiers_in_ranges_are_refused(text: str) -> None:
    with pytest.raises(TargetSpecError, match="zone"):
        parse_target(text)


@pytest.mark.parametrize("text", ["::ffff:10.0.0.0/120", "::ffff:127.0.0.1/128", "::ffff:0:0/118"])
def test_ipv4_mapped_ipv6_ranges_are_refused(text: str) -> None:
    with pytest.raises(TargetSpecError, match="IPv4-mapped IPv6 CIDR ranges are not supported"):
        parse_target(text)


@pytest.mark.parametrize(
    "text", ["fe80::%eth0/120", "fd00::%1/120", "fe80::/120%eth0", "%/120", "fd00::%/120"]
)
def test_direct_parse_network_refuses_zone_identifiers(text: str) -> None:
    with pytest.raises(TargetSpecError, match="zone identifiers are not supported"):
        parse_network(text)


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("", "must not be empty"),
        ("10.0.0.0/30 ", "whitespace or control characters"),
        (" 10.0.0.0/30", "whitespace or control characters"),
        ("10.0.0.0/\t30", "whitespace or control characters"),
        ("fd00::/120\n", "whitespace or control characters"),
        ("10.0.0.0/30\x00", "whitespace or control characters"),
        ("10.0.0.0/\u200b30", "whitespace or control characters"),
        ("1" * 253 + "/30", "longer than 255 characters"),
    ],
)
def test_direct_parse_network_applies_the_target_input_checks(text: str, reason: str) -> None:
    with pytest.raises(TargetSpecError, match=reason):
        parse_network(text)


@pytest.mark.parametrize("value", [None, 30, b"10.0.0.0/30", ipaddress.ip_network("10.0.0.0/30")])
def test_direct_parse_network_refuses_non_strings(value: Any) -> None:
    with pytest.raises(TargetSpecError, match="target must be a string"):
        parse_network(value)


@pytest.mark.parametrize(
    "text",
    [
        "fe80::%eth0/120",
        "10.0.0.0/30 ",
        "10.0.0.1/24",
        "10.0.0.0/8",
        "fd00::/117",
        "::ffff:10.0.0.0/120",
        "10.0.0.0/255.255.255.0",
        "[fd00::]/120",
        "localhost/24",
        "10.0.0.0/33",
        "/24",
    ],
)
def test_direct_parse_network_refuses_what_parse_target_refuses(text: str) -> None:
    with pytest.raises(TargetSpecError) as via_target:
        parse_target(text)
    with pytest.raises(TargetSpecError) as direct:
        parse_network(text)
    assert str(direct.value) == str(via_target.value)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("10.0.0.0/22", V4N("10.0.0.0/22")),
        ("10.0.0.0/30", V4N("10.0.0.0/30")),
        ("127.0.0.1/32", V4N("127.0.0.1/32")),
        ("fd00::/118", V6N("fd00::/118")),
        ("FD00:0::/126", V6N("fd00::/126")),
        ("::1/128", V6N("::1/128")),
        ("::/128", V6N("::/128")),
    ],
)
def test_direct_parse_network_accepts_valid_ranges(text: str, expected: IPNetwork) -> None:
    network = parse_network(text)
    assert network == expected
    assert type(network) is type(expected)
    assert parse_target(text) == network


def test_duplicate_ranges_keep_the_first_spelling() -> None:
    parsed = parse_targets(["fd00::/126", "FD00:0::/126", "10.0.0.0/30", "10.0.0.0/30"])
    assert [label for label, _spec in parsed] == ["fd00::/126", "10.0.0.0/30"]


def test_a_range_and_the_same_single_address_are_different_targets() -> None:
    parsed = parse_targets(["10.0.0.1/32", "10.0.0.1"])
    assert [label for label, _spec in parsed] == ["10.0.0.1/32", "10.0.0.1"]


# --- expansion and skipped addresses ---------------------------------------


@pytest.mark.parametrize(
    ("text", "expected", "skipped"),
    [
        ("10.0.0.0/30", ["10.0.0.1", "10.0.0.2"], ["10.0.0.0", "10.0.0.3"]),
        (
            "10.0.0.8/29",
            [f"10.0.0.{n}" for n in range(9, 15)],
            ["10.0.0.8", "10.0.0.15"],
        ),
        ("10.0.0.0/31", ["10.0.0.0", "10.0.0.1"], []),
        ("10.0.0.7/32", ["10.0.0.7"], []),
        ("fd00::/126", ["fd00::", "fd00::1", "fd00::2", "fd00::3"], []),
        ("fd00::/127", ["fd00::", "fd00::1"], []),
        ("fd00::5/128", ["fd00::5"], []),
    ],
)
def test_expansion_order_and_skip_rules(text: str, expected: list[str], skipped: list[str]) -> None:
    network = parse_network(text)
    assert [str(ip) for ip in expand_network(network)] == expected
    assert [str(ip) for ip in skipped_addresses(network)] == skipped


def test_a_slash_22_expands_to_1022_ascending_addresses() -> None:
    addresses = list(expand_network(V4N("10.0.0.0/22")))
    assert len(addresses) == 1022
    assert addresses == sorted(addresses)
    assert (str(addresses[0]), str(addresses[-1])) == ("10.0.0.1", "10.0.3.254")


def test_ipv6_ranges_keep_the_all_zeros_address() -> None:
    addresses = list(expand_network(V6N("fd00::/118")))
    assert len(addresses) == 1024
    assert addresses[0] == ipaddress.IPv6Address("fd00::")


# --- exact unique-address counting -----------------------------------------


def _brute_force(specs: Iterable[IPAddress | IPNetwork]) -> int:
    seen: set[IPAddress] = set()
    for spec in specs:
        if isinstance(spec, (V4N, V6N)):
            seen.update(expand_network(spec))
        else:
            seen.add(plain_address(spec))
    return len(seen)


def _specs(*texts: str) -> list[IPAddress | IPNetwork]:
    return [
        ipaddress.ip_network(text) if "/" in text else ipaddress.ip_address(text) for text in texts
    ]


@pytest.mark.parametrize(
    "texts",
    [
        (),
        ("10.0.0.0/30",),
        ("10.0.0.0/30", "10.0.0.0/30"),
        ("10.0.0.0/29", "10.0.0.0/30"),  # nested: .0 skipped by both, .3 included by /29
        ("10.0.0.4/30", "10.0.0.0/29"),  # .4 is skipped by the /30 but a host of the /29
        ("10.0.0.0/30", "10.0.0.4/30"),  # adjacent
        ("10.0.0.0/30", "10.0.0.3"),  # a literal on a skipped broadcast address
        ("10.0.0.0/30", "::ffff:10.0.0.0"),  # an IPv4-mapped literal on a skipped address
        ("10.0.0.0/31", "10.0.0.0/30"),  # /31 keeps .0, which the /30 skips
        ("10.0.0.0/22", "10.0.0.0/23", "10.0.2.0/23", "10.0.1.0/24"),
        ("10.0.0.0/30", "fd00::/126", "fd00::1", "10.0.0.1"),  # both versions
        ("fd00::/118", "fd00::/120", "fd00::3ff"),
        ("10.0.0.1", "10.0.0.1", "::ffff:10.0.0.1"),
    ],
)
def test_count_matches_brute_force_for_hand_picked_cases(texts: tuple[str, ...]) -> None:
    specs = _specs(*texts)
    assert count_unique_addresses(specs) == _brute_force(specs)


def _random_spec(rng: random.Random) -> IPAddress | IPNetwork:
    choice = rng.random()
    if choice < 0.4:
        prefix = rng.randint(22, 32)
        base = int(ipaddress.IPv4Address("10.0.0.0")) + rng.randrange(0, 1 << 12)
        return V4N((base >> (32 - prefix) << (32 - prefix), prefix))
    if choice < 0.6:
        prefix = rng.randint(118, 128)
        base = int(ipaddress.IPv6Address("fd00::")) + rng.randrange(0, 1 << 12)
        return V6N((base >> (128 - prefix) << (128 - prefix), prefix))
    if choice < 0.8:
        return ipaddress.IPv4Address(
            int(ipaddress.IPv4Address("10.0.0.0")) + rng.randrange(1 << 12)
        )
    if choice < 0.9:
        mapped = int(ipaddress.IPv4Address("10.0.0.0")) + rng.randrange(1 << 12)
        return ipaddress.IPv6Address((0xFFFF << 32) | mapped)
    return ipaddress.IPv6Address(int(ipaddress.IPv6Address("fd00::")) + rng.randrange(1 << 12))


def test_count_matches_brute_force_for_generated_cases() -> None:
    # Seeded, so the same cases run every time; test data, not security.
    rng = random.Random(20261212)  # noqa: S311
    for _case in range(400):
        specs = [_random_spec(rng) for _spec in range(rng.randint(1, 8))]
        assert count_unique_addresses(specs) == _brute_force(specs), specs


def test_counting_never_expands_a_network() -> None:
    # Far too large to expand: the count is arithmetic.
    assert count_unique_addresses([V4N("10.0.0.0/8")]) == (1 << 24) - 2
    assert (
        count_unique_addresses([V6N("fd00::/64"), V4N("10.0.0.0/8")]) == (1 << 64) + (1 << 24) - 2
    )


def test_counting_keeps_ipv4_and_ipv6_apart() -> None:
    # collapse_addresses raises TypeError for mixed versions.
    specs = _specs("10.0.0.0/31", "fd00::/127", "::1", "127.0.0.1")
    assert count_unique_addresses(specs) == 6


# --- planning: order, labels and de-duplication ----------------------------


def test_ranges_expand_in_input_order_and_the_first_label_wins() -> None:
    plan = _plan(["10.0.0.4/30", "10.0.0.0/29", "10.0.0.9"])
    assert _layout(plan) == [
        ("10.0.0.4/30", ["10.0.0.5", "10.0.0.6"]),
        # .4 is the /30's skipped network address but a host of the /29.
        ("10.0.0.0/29", ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]),
        ("10.0.0.9", ["10.0.0.9"]),
    ]


def test_a_literal_before_a_range_keeps_its_label() -> None:
    plan = _plan(["10.0.0.2", "10.0.0.0/30"])
    assert _layout(plan) == [("10.0.0.2", ["10.0.0.2"]), ("10.0.0.0/30", ["10.0.0.1"])]


def test_a_literal_inside_an_earlier_range_is_not_scanned_again() -> None:
    plan = _plan(["10.0.0.0/30", "10.0.0.2", "::ffff:10.0.0.1", "10.0.0.3"])
    assert _layout(plan) == [
        ("10.0.0.0/30", ["10.0.0.1", "10.0.0.2"]),
        ("10.0.0.3", ["10.0.0.3"]),  # skipped by the range, so still scanned here
    ]


def test_a_range_wholly_covered_by_earlier_targets_is_dropped_not_refused() -> None:
    plan = _plan(["10.0.0.0/29", "10.0.0.0/30"])
    assert _layout(plan) == [("10.0.0.0/29", [f"10.0.0.{n}" for n in range(1, 7)])]
    plan = _plan(["10.0.0.1", "10.0.0.2", "10.0.0.0/30"])
    assert _layout(plan) == [("10.0.0.1", ["10.0.0.1"]), ("10.0.0.2", ["10.0.0.2"])]


def test_a_single_host_range_and_the_same_literal_are_scanned_once() -> None:
    assert _layout(_plan(["10.0.0.1/32", "10.0.0.1"])) == [("10.0.0.1/32", ["10.0.0.1"])]
    assert _layout(_plan(["10.0.0.1", "10.0.0.1/32"])) == [("10.0.0.1", ["10.0.0.1"])]


def test_hostname_answers_are_not_merged_with_ranges(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"a.test": ["10.0.0.1"]})
    plan = _plan(["10.0.0.0/30", "a.test"], dns=dns)
    assert _layout(plan) == [
        ("10.0.0.0/30", ["10.0.0.1", "10.0.0.2"]),
        ("a.test", ["10.0.0.1"]),
    ]


def test_ranges_are_never_resolved_and_hostnames_once(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"a.test": ["10.0.1.1", "fd00::1:1"]})
    _plan(["10.0.0.0/30", "a.test", "fd00::/126", "A.TEST."], dns=dns)
    assert dns.hosts == ["a.test"]
    assert {call[2] for call in dns.calls} == {socket.AF_UNSPEC}


def test_ipv6_range_scans_the_all_zeros_address() -> None:
    assert _layout(_plan(["fd00::/126"])) == [
        ("fd00::/126", ["fd00::", "fd00::1", "fd00::2", "fd00::3"])
    ]


def test_plan_records_skipped_addresses_in_input_order() -> None:
    plan = _plan(["10.0.0.4/30", "10.0.0.0/31", "fd00::/126", "10.0.0.8/29"])
    assert plan.skipped == (
        SkippedAddress("10.0.0.4/30", "10.0.0.4", "network"),
        SkippedAddress("10.0.0.4/30", "10.0.0.7", "broadcast"),
        SkippedAddress("10.0.0.8/29", "10.0.0.8", "network"),
        SkippedAddress("10.0.0.8/29", "10.0.0.15", "broadcast"),
    )


def test_inputs_without_ranges_record_nothing_skipped() -> None:
    assert _plan(["10.0.0.1", "fd00::1"]).skipped == ()


def test_identical_input_gives_an_identical_plan(fake_dns: Callable[..., Any]) -> None:
    def plan() -> Any:
        deps = ScanDeps(
            getaddrinfo=fake_dns({"a.test": ["10.0.9.1"]}),
            now=lambda: datetime(2026, 1, 1, tzinfo=UTC),
        )
        return _plan(["10.0.0.4/30", "a.test", "10.0.0.0/29", "fd00::/126"], deps=deps)

    assert plan() == plan()


# --- the probe limit: before expansion, before DNS, and after DNS ----------


def _forbid_expansion(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_network: Any) -> Any:
        raise AssertionError("a range was expanded")

    monkeypatch.setattr(service, "expand_network", refuse)


def test_two_slash_22s_are_refused_before_expansion(
    monkeypatch: pytest.MonkeyPatch, fake_dns: Callable[..., Any]
) -> None:
    _forbid_expansion(monkeypatch)
    dns = fake_dns()
    with pytest.raises(ValidationError, match="2044 probes; the maximum is 1024"):
        _plan(["10.0.0.0/22", "10.0.4.0/22"], deps=ScanDeps(getaddrinfo=dns))
    assert dns.calls == []


def test_a_range_with_too_many_ports_is_refused_before_dns(
    monkeypatch: pytest.MonkeyPatch,
    fake_dns: Callable[..., Any],
) -> None:
    _forbid_expansion(monkeypatch)
    dns = fake_dns({"a.test": ["10.0.9.1"]})
    deps = ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets())
    with pytest.raises(ValidationError, match="at least 2044 probes"):
        _plan(["10.0.0.0/22", "a.test"], (80, 443), deps=deps)
    assert dns.calls == []


def test_the_combined_limit_is_inclusive() -> None:
    at_limit = ["10.0.0.0/22", "10.0.4.1", "10.0.4.2"]  # 1022 + 2 addresses
    assert _plan(at_limit).total_probes == MAX_TOTAL_PROBES
    with pytest.raises(ValidationError, match="1025 probes"):
        _plan([*at_limit, "10.0.4.3"])


def test_overlapping_ranges_are_counted_once() -> None:
    # Their sizes add up to 2304, but together they cover only 1022 addresses.
    plan = _plan(["10.0.0.0/22", "10.0.0.0/23", "10.0.2.0/23", "10.0.1.0/24"])
    assert plan.total_probes == 1022
    assert [label for label, _ in _layout(plan)] == ["10.0.0.0/22"]


def test_the_limit_is_checked_again_after_dns(fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"big.test": ["10.0.9.1", "10.0.9.2", "10.0.9.3", "10.0.9.4"]})
    deps = ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets())
    # 510 range addresses x 2 ports pass the early check; the 4 answers do not.
    with pytest.raises(ValidationError, match="scan would need 1028 probes"):
        _plan(["10.0.0.0/23", "big.test"], (1, 2), deps=deps)
    assert dns.hosts == ["big.test"]


def test_a_limit_only_the_dns_answers_exceed_is_checked_after_dns(
    fake_dns: Callable[..., Any],
) -> None:
    # The literal alone needs 1000 probes, within the limit: only the DNS
    # answer takes the scan over it, so the lookup has to run first.
    dns = fake_dns({"a.test": ["10.0.9.1"]})
    ports = tuple(range(1, 1001))
    with pytest.raises(ValidationError, match="scan would need 2000 probes"):
        _plan(["10.0.0.1", "a.test"], ports, dns=dns)
    assert dns.hosts == ["a.test"]


# --- P5.1 A-01: literal addresses are counted before any lookup, ranges or not ---


@pytest.mark.parametrize(
    "literals",
    [
        ["10.0.0.1", "10.0.0.2"],
        ["fd00::1", "fd00::2"],
        ["10.0.0.1", "::ffff:10.0.0.2"],  # an IPv4-mapped literal counts as its IPv4 address
    ],
)
def test_literals_alone_over_the_limit_are_refused_before_any_lookup(
    fake_dns: Callable[..., Any], literals: list[str]
) -> None:
    dns = fake_dns({"a.test": ["10.0.9.1"], "b.test": ["10.0.9.2"]})
    deps = ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets())
    ports = tuple(range(1, 1001))
    with pytest.raises(
        ValidationError,
        match=r"^scan would need at least 2000 probes; the maximum is 1024$",
    ):
        _plan([*literals, "a.test", "b.test"], ports, deps=deps)
    assert dns.calls == []


def test_literal_only_scan_over_the_limit_keeps_its_exact_message(
    fake_dns: Callable[..., Any],
) -> None:
    # No hostname: the count is exact, so the message has no "at least",
    # exactly as when the limit was only checked after DNS.
    dns = fake_dns()
    deps = ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets())
    with pytest.raises(
        ValidationError, match=r"^scan would need 2048 probes; the maximum is 1024$"
    ):
        _plan(["10.0.0.1", "10.0.0.2"], tuple(range(1, 1025)), deps=deps)
    assert dns.calls == []


def test_duplicate_literals_are_counted_once_by_the_early_check(
    fake_dns: Callable[..., Any],
) -> None:
    # Two spellings of one address: 1024 probes, exactly at the limit.
    plan = _plan(["10.0.0.1", "::ffff:10.0.0.1"], tuple(range(1, 1025)), dns=fake_dns())
    assert plan.total_probes == MAX_TOTAL_PROBES
    assert _layout(plan) == [("10.0.0.1", ["10.0.0.1"])]


def test_literal_limit_is_refused_before_the_safety_policy_as_ranges_are(
    fake_dns: Callable[..., Any],
) -> None:
    # The same order as with ranges: an oversized request is a usage error
    # whether or not its addresses would pass the policy.
    ports = tuple(range(1, 1001))
    for targets in (["8.8.8.8", "9.9.9.9"], ["8.8.8.0/31"]):
        with pytest.raises(ValidationError, match=r"^scan would need 2000 probes;"):
            _plan(targets, ports, dns=fake_dns())


def test_literal_limit_via_cli_exits_2_without_dns_or_sockets(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    dns = fake_dns({"a.test": ["10.0.9.1"]})
    net = fake_network()
    code, out, err = _cli(["-p", "1-1000", "127.0.0.1", "127.0.0.2", "a.test"], dns, net, fixed_now)
    assert code == 2
    assert out == ""
    assert err == "netsentinel: error: scan would need at least 2000 probes; the maximum is 1024\n"
    assert dns.calls == []
    assert net.connects == []


# --- -4 / -6 ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "family", "message"),
    [
        ("fd00::/126", socket.AF_INET, "fd00::/126 is an IPv6 range but -4 was given"),
        ("10.0.0.0/30", socket.AF_INET6, "10.0.0.0/30 is an IPv4 range but -6 was given"),
    ],
)
def test_family_mismatch_is_refused_before_dns(
    fake_dns: Callable[..., Any], target: str, family: int, message: str
) -> None:
    dns = fake_dns({"a.test": ["10.0.9.1", "fd00::9"]})
    with pytest.raises(TargetSpecError, match=message):
        _plan(["a.test", target], family=family, dns=dns)
    assert dns.calls == []


def test_matching_family_ranges_are_kept() -> None:
    plan = _plan(["10.0.0.0/30"], family=socket.AF_INET)
    assert plan.total_probes == 2
    plan = _plan(["fd00::/127"], family=socket.AF_INET6)
    assert plan.total_probes == 2


# --- safety ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "category"),
    [
        ("100.64.0.0/30", "cgnat"),
        ("169.254.0.0/30", "link-local"),
        ("192.0.2.0/30", "documentation"),
        ("224.0.0.0/30", "multicast"),
        ("0.0.0.0/30", "unspecified"),
        ("fe80::/126", "link-local"),
        ("2001:db8::/126", "documentation"),
    ],
)
def test_a_refused_range_blocks_the_whole_run_before_any_socket(target: str, category: str) -> None:
    deps = ScanDeps(socket_factory=_NoSockets())
    with pytest.raises(SafetyViolation) as info:
        _plan(["10.0.0.1", target], deps=deps)
    assert info.value.reason_code == category
    assert target in str(info.value)


def test_one_refused_address_anywhere_in_a_range_refuses_it() -> None:
    # 192.0.0.0/22: 192.0.0.0/24 is reserved and 192.0.2.0/24 documentation,
    # while 192.0.1.0/24 and 192.0.3.0/24 are public. Even --allow-public
    # cannot make it scannable.
    with pytest.raises(SafetyViolation):
        _plan(["192.0.0.0/22"], allow_public=True)


def test_a_public_range_requires_allow_public() -> None:
    with pytest.raises(SafetyViolation, match="--allow-public"):
        _plan(["1.1.1.0/30"])
    assert _plan(["1.1.1.0/30"], allow_public=True).total_probes == 2


def test_every_address_of_a_range_is_checked_including_skipped_ones(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checked: list[tuple[str, list[str]]] = []

    def record(label: str, addresses: Iterable[IPAddress], policy: SafetyPolicy) -> Any:
        addresses = tuple(addresses)
        checked.append((label, [str(ip) for ip in addresses]))
        return check_target(label, addresses, policy)

    monkeypatch.setattr(service, "check_target", record)
    # The range adds nothing new to scan, but is still checked in full.
    _plan(["10.0.0.1", "10.0.0.2", "10.0.0.0/30", "fd00::/127"])
    assert checked == [
        ("10.0.0.1", ["10.0.0.1"]),
        ("10.0.0.2", ["10.0.0.2"]),
        ("10.0.0.0/30", ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"]),
        ("fd00::/127", ["fd00::", "fd00::1"]),
    ]


def test_a_refused_skipped_address_still_refuses_the_range(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse_broadcast(label: str, addresses: Iterable[IPAddress], policy: SafetyPolicy) -> Any:
        addresses = tuple(addresses)
        if ipaddress.IPv4Address("10.0.0.3") in addresses:
            raise SafetyViolation(f"refusing to scan {label}", reason_code="test")
        return check_target(label, addresses, policy)

    monkeypatch.setattr(service, "check_target", refuse_broadcast)
    deps = ScanDeps(socket_factory=_NoSockets())
    with pytest.raises(SafetyViolation, match=r"10\.0\.0\.0/30"):
        _plan(["10.0.0.0/30"], deps=deps)


def test_the_first_refused_target_in_input_order_is_reported() -> None:
    with pytest.raises(SafetyViolation) as info:
        _plan(["10.0.0.0/30", "100.64.0.0/30", "169.254.0.0/30"])
    assert "100.64.0.0/30" in str(info.value)
    assert "169.254" not in str(info.value)


def test_an_unsafe_dns_answer_still_refuses_a_run_with_ranges(
    fake_dns: Callable[..., Any],
) -> None:
    dns = fake_dns({"split.test": ["10.0.9.1", "8.8.8.8"]})
    deps = ScanDeps(getaddrinfo=dns, socket_factory=_NoSockets())
    with pytest.raises(SafetyViolation, match=r"split\.test"):
        _plan(["10.0.0.0/30", "split.test"], deps=deps)


# --- execution ---------------------------------------------------------------


def test_a_range_is_scanned_address_by_address_in_order(
    fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("10.0.0.2", 22): None})
    summary = run_scan(
        ScanRequest(("10.0.0.0/30",), (80, 22)), ScanDeps(socket_factory=net, now=fixed_now)
    )
    assert net.endpoints == [("10.0.0.1", 22), ("10.0.0.1", 80), ("10.0.0.2", 22), ("10.0.0.2", 80)]
    assert [(r.target, r.address, r.port, str(r.status)) for r in summary.results] == [
        ("10.0.0.0/30", "10.0.0.1", 22, "closed"),
        ("10.0.0.0/30", "10.0.0.1", 80, "closed"),
        ("10.0.0.0/30", "10.0.0.2", 22, "open"),
        ("10.0.0.0/30", "10.0.0.2", 80, "closed"),
    ]
    assert summary.skipped == (
        SkippedAddress("10.0.0.0/30", "10.0.0.0", "network"),
        SkippedAddress("10.0.0.0/30", "10.0.0.3", "broadcast"),
    )


def test_interrupt_during_a_range_keeps_completed_results_and_skips(
    fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("10.0.0.2", 80): KeyboardInterrupt})
    with pytest.raises(ScanInterrupted) as info:
        run_scan(ScanRequest(("10.0.0.0/30",), (80,)), ScanDeps(socket_factory=net, now=fixed_now))
    partial = info.value.summary
    assert partial.interrupted is True
    assert [(r.address, r.port) for r in partial.results] == [("10.0.0.1", 80)]
    assert [s.address for s in partial.skipped] == ["10.0.0.0", "10.0.0.3"]


def test_interrupt_while_expanding_stays_a_plain_keyboard_interrupt(
    monkeypatch: pytest.MonkeyPatch, fake_network: Callable[..., Any]
) -> None:
    def interrupted(_network: Any) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setattr(service, "expand_network", interrupted)
    net = fake_network()
    with pytest.raises(KeyboardInterrupt) as info:
        run_scan(ScanRequest(("10.0.0.0/30",), (80,)), ScanDeps(socket_factory=net))
    assert not isinstance(info.value, ScanInterrupted)
    assert net.connects == []


def test_unresolved_hostnames_keep_their_place_between_ranges(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    summary = run_scan(
        ScanRequest(("10.0.0.0/31", "missing.test", "fd00::/127"), (80,)),
        ScanDeps(getaddrinfo=fake_dns(), socket_factory=fake_network(), now=fixed_now),
    )
    assert [(r.target, r.address) for r in summary.results] == [
        ("10.0.0.0/31", "10.0.0.0"),
        ("10.0.0.0/31", "10.0.0.1"),
        ("missing.test", None),
        ("fd00::/127", "fd00::"),
        ("fd00::/127", "fd00::1"),
    ]
    assert isinstance(summary.results[2], ScanResult)


# --- CLI ---------------------------------------------------------------------


def test_cli_reports_skipped_addresses_on_stderr_only(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    code, out, err = _cli(
        ["-p", "80", "10.0.0.0/30", "10.0.0.8/29", "fd00::/126", "10.0.0.20/31"],
        fake_dns(),
        fake_network(),
        fixed_now,
    )
    assert code == 0, err
    prefix = "netsentinel: "
    assert err.splitlines() == [
        prefix + "10.0.0.0/30: skipped network address 10.0.0.0 and broadcast address 10.0.0.3",
        prefix + "10.0.0.8/29: skipped network address 10.0.0.8 and broadcast address 10.0.0.15",
    ]
    assert "skipped" not in out
    assert "10.0.0.3 " not in out


def test_cli_json_report_fields_for_a_range(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    code, out, err = _cli(
        ["-p", "80", "--format", "json", "10.0.0.0/30"], fake_dns(), fake_network(), fixed_now
    )
    assert code == 0, err
    data = json.loads(out)
    assert set(data) == {
        "schema_version",
        "tool",
        "version",
        "started_at",
        "finished_at",
        "interrupted",
        "counts",
        "results",
        "scan_profile",  # P4.2: null here, because -p was used
        "banner_interrupted",  # P4.4
        "error_counts",  # P4.4
    }
    assert data["scan_profile"] is None
    assert data["schema_version"] == 1
    assert [r["address"] for r in data["results"]] == ["10.0.0.1", "10.0.0.2"]
    assert "skipped network address 10.0.0.0" in err


def test_cli_reports_skipped_addresses_when_interrupted(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("10.0.0.2", 80): KeyboardInterrupt})
    code, out, err = _cli(["-p", "80", "10.0.0.0/30"], fake_dns(), net, fixed_now)
    assert code == 130
    assert "interrupted; reporting partial results" in err
    assert "skipped network address 10.0.0.0 and broadcast address 10.0.0.3" in err
    assert "INTERRUPTED" in out


def test_cli_refused_range_exits_3_without_connecting(
    fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    code, out, err = _cli(["-p", "80", "100.64.0.0/30"], fake_dns(), _NoSockets(), fixed_now)
    assert code == 3
    assert out == ""
    assert "100.64.0.0/30" in err
    assert "skipped" not in err


def test_cli_oversized_request_exits_2_before_dns(
    fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    dns = fake_dns({"a.test": ["10.0.9.1"]})
    code, _out, err = _cli(["-p", "1-2", "10.0.0.0/22", "a.test"], dns, _NoSockets(), fixed_now)
    assert code == 2
    assert "at least 2044 probes" in err
    assert dns.calls == []


def test_cli_public_range_exits_3_without_allow_public(
    fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    dns = fake_dns()
    code, out, err = _cli(["-p", "80", "8.8.8.0/22"], dns, _NoSockets(), fixed_now)
    assert code == 3
    assert out == ""
    assert "8.8.8.0/22" in err
    assert "--allow-public" in err
    assert "skipped" not in err
    assert dns.calls == []


def test_cli_public_range_passes_safety_with_allow_public(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> None:
    # Fake sockets only: every "probe" is recorded, nothing is sent.
    dns = fake_dns()
    net = fake_network()
    code, out, err = _cli(
        ["-p", "80", "--allow-public", "--format", "json", "8.8.8.0/22"], dns, net, fixed_now
    )
    assert code == 0, err
    expected = [str(ip) for ip in V4N("8.8.8.0/22").hosts()]
    assert len(expected) == 1022
    assert net.endpoints == [(ip, 80) for ip in expected]
    assert [r["address"] for r in json.loads(out)["results"]] == expected
    assert dns.calls == []
    assert err == (
        "netsentinel: 8.8.8.0/22: skipped network address 8.8.8.0 "
        "and broadcast address 8.8.11.255\n"
    )


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_output_file_gets_the_report_and_stderr_gets_the_skip_notice(
    fmt: str,
    *,
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
) -> None:
    monkeypatch.chdir(tmp_path)
    net = fake_network({("10.0.0.1", 80): None})
    code, out, err = _cli(
        ["-p", "80", "--format", fmt, "-o", "cidr.out", "10.0.0.0/30"], fake_dns(), net, fixed_now
    )
    assert code == 0, err
    assert out == ""
    report_path = tmp_path / "reports" / "cidr.out"
    report = report_path.read_text(encoding="utf-8")
    assert "skipped" not in report
    assert "broadcast" not in report
    assert "netsentinel: " not in report
    assert "10.0.0.3" not in report
    lines = err.splitlines()
    assert lines[0] == (
        "netsentinel: 10.0.0.0/30: skipped network address 10.0.0.0 and broadcast address 10.0.0.3"
    )
    assert lines[1].startswith("netsentinel: report written to ")
    assert len(lines) == 2
    if fmt == "json":
        data = json.loads(report)
        assert data["schema_version"] == 1
        assert [r["address"] for r in data["results"]] == ["10.0.0.1", "10.0.0.2"]
    else:
        assert "10.0.0.0/30  10.0.0.1  80    open" in report


def _scan_output(argv: list[str], fake_dns: Any, fake_network: Any) -> str:
    """Scan with fakes and a fresh fixed clock, so two runs share timestamps."""
    moments = iter([datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, 0, 0, 1, tzinfo=UTC)])
    net = fake_network({("10.0.0.1", 80): None})
    code, out, err = _cli(["-p", "80,81", *argv], fake_dns(), net, lambda: next(moments))
    assert code == 0, err
    return out


def test_json_report_for_a_range_matches_the_literal_schema(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    ranged = json.loads(_scan_output(["--format", "json", "10.0.0.0/30"], fake_dns, fake_network))
    literal = json.loads(
        _scan_output(["--format", "json", "10.0.0.1", "10.0.0.2"], fake_dns, fake_network)
    )

    def normalised(report: dict[str, Any]) -> dict[str, Any]:
        results = [
            {**r, "target": None, "elapsed_ms": type(r["elapsed_ms"])} for r in report["results"]
        ]
        return {**report, "results": results}

    assert list(ranged) == list(literal)
    assert [list(r) for r in ranged["results"]] == [list(r) for r in literal["results"]]
    assert normalised(ranged) == normalised(literal)
    assert {r["target"] for r in ranged["results"]} == {"10.0.0.0/30"}


@pytest.mark.parametrize("show_closed", [False, True])
def test_text_report_for_a_range_matches_the_literal_layout(
    show_closed: bool,
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
) -> None:
    extra = ["--show-closed"] if show_closed else []
    ranged = _scan_output([*extra, "10.0.0.0/30"], fake_dns, fake_network)
    literal = _scan_output([*extra, "10.0.0.1", "10.0.0.2"], fake_dns, fake_network)
    ranged_lines, literal_lines = ranged.splitlines(), literal.splitlines()
    assert len(ranged_lines) == len(literal_lines)
    table = False
    for ranged_line, literal_line in zip(ranged_lines, literal_lines, strict=True):
        if ranged_line.startswith("TARGET"):
            table = True
        elif not ranged_line:
            table = False
        elif table:
            # Result rows differ only in the TARGET column.
            assert ranged_line.split()[0] == "10.0.0.0/30"
            assert ranged_line.split()[1:] == literal_line.split()[1:]
            continue
        assert ranged_line.split() == literal_line.split()


def test_cli_help_mentions_cidr_ranges() -> None:
    out = io.StringIO()
    assert cli.main(["--help"], stdout=out, stderr=io.StringIO()) == 0
    assert "CIDR" in out.getvalue()
