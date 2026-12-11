import ipaddress

import pytest

from netsentinel.errors import SafetyViolation
from netsentinel.safety import (
    PERMITTED_CATEGORIES,
    AddressCategory,
    SafetyPolicy,
    check_target,
    classify_address,
    evaluate_address,
)

C = AddressCategory

CLASSIFICATION = [
    # loopback
    ("127.0.0.1", C.LOOPBACK),
    ("127.255.255.254", C.LOOPBACK),
    ("::1", C.LOOPBACK),
    # RFC 1918 private IPv4, including boundaries
    ("10.0.0.1", C.PRIVATE),
    ("10.255.255.255", C.PRIVATE),
    ("172.16.0.0", C.PRIVATE),
    ("172.31.255.255", C.PRIVATE),
    ("192.168.1.1", C.PRIVATE),
    ("172.15.255.255", C.PUBLIC),
    ("172.32.0.0", C.PUBLIC),
    # IPv6 unique-local
    ("fc00::1", C.PRIVATE),
    ("fd12:3456::1", C.PRIVATE),
    # public
    ("8.8.8.8", C.PUBLIC),
    ("1.1.1.1", C.PUBLIC),
    ("2606:4700:4700::1111", C.PUBLIC),
    ("2001:4860:4860::8888", C.PUBLIC),
    # unspecified / "this network"
    ("0.0.0.0", C.UNSPECIFIED),  # noqa: S104 - address under test
    ("0.1.2.3", C.UNSPECIFIED),
    ("::", C.UNSPECIFIED),
    # multicast
    ("224.0.0.1", C.MULTICAST),
    ("239.255.255.255", C.MULTICAST),
    ("ff02::1", C.MULTICAST),
    # broadcast
    ("255.255.255.255", C.BROADCAST),
    # link-local, including the cloud metadata address
    ("169.254.1.1", C.LINK_LOCAL),
    ("169.254.169.254", C.LINK_LOCAL),
    ("fe80::1", C.LINK_LOCAL),
    # CGNAT shared address space
    ("100.64.0.1", C.CGNAT),
    ("100.127.255.255", C.CGNAT),
    ("100.63.255.255", C.PUBLIC),
    ("100.128.0.0", C.PUBLIC),
    # documentation
    ("192.0.2.1", C.DOCUMENTATION),
    ("198.51.100.1", C.DOCUMENTATION),
    ("203.0.113.1", C.DOCUMENTATION),
    ("2001:db8::1", C.DOCUMENTATION),
    ("3fff::1", C.DOCUMENTATION),
    # reserved and special-purpose
    ("240.0.0.1", C.RESERVED),
    ("255.255.255.254", C.RESERVED),
    ("192.0.0.1", C.RESERVED),
    ("192.88.99.1", C.RESERVED),
    ("198.18.0.1", C.RESERVED),
    ("198.19.255.255", C.RESERVED),
    ("2001::1", C.RESERVED),  # Teredo
    ("2002:808:808::1", C.RESERVED),  # 6to4 embedding 8.8.8.8
    ("64:ff9b::808:808", C.RESERVED),  # NAT64 embedding 8.8.8.8
    ("64:ff9b:1::1", C.RESERVED),
    ("100::1", C.RESERVED),
    ("fec0::1", C.RESERVED),
    ("5f00::1", C.RESERVED),
    ("4000::1", C.RESERVED),  # outside global unicast
    ("::2", C.RESERVED),
    ("::ffff:0:0:1", C.RESERVED),  # IPv4-translated, not IPv4-mapped
    # IPv4-mapped IPv6 is classified by the embedded IPv4 address
    ("::ffff:8.8.8.8", C.PUBLIC),
    ("::ffff:10.0.0.1", C.PRIVATE),
    ("::ffff:127.0.0.1", C.LOOPBACK),
    ("::ffff:169.254.169.254", C.LINK_LOCAL),
    ("::ffff:100.64.0.1", C.CGNAT),
    ("::ffff:192.0.2.1", C.DOCUMENTATION),
    ("::ffff:255.255.255.255", C.BROADCAST),
]


@pytest.mark.parametrize(("text", "category"), CLASSIFICATION)
def test_classify_address(text: str, category: AddressCategory) -> None:
    assert classify_address(ipaddress.ip_address(text)) is category


def test_every_category_is_covered() -> None:
    assert {category for _, category in CLASSIFICATION} == set(AddressCategory)


@pytest.mark.parametrize(
    "text",
    ["192.0.2.1", "198.18.0.1", "240.0.0.1", "0.0.0.0", "255.255.255.255"],  # noqa: S104 - data
)
def test_policy_does_not_trust_is_private(text: str) -> None:
    """Python reports these as is_private; the policy must still refuse them."""
    ip = ipaddress.ip_address(text)
    if not ip.is_private:
        pytest.skip("this Python no longer reports the address as is_private")
    for allow_public in (False, True):
        assert not evaluate_address(ip, SafetyPolicy(allow_public=allow_public)).allowed


@pytest.mark.parametrize(
    ("text", "allowed_default", "allowed_with_flag"),
    [
        ("127.0.0.1", True, True),
        ("::1", True, True),
        ("10.0.0.1", True, True),
        ("fd00::1", True, True),
        ("8.8.8.8", False, True),
        ("2606:4700:4700::1111", False, True),
        ("::ffff:8.8.8.8", False, True),
        ("0.0.0.0", False, False),  # noqa: S104 - address under test
        ("224.0.0.1", False, False),
        ("255.255.255.255", False, False),
        ("240.0.0.1", False, False),
        ("169.254.169.254", False, False),
        ("fe80::1", False, False),
        ("100.64.0.1", False, False),
        ("192.0.2.1", False, False),
        ("2001:db8::1", False, False),
        ("64:ff9b::808:808", False, False),
    ],
)
def test_policy_matrix(text: str, allowed_default: bool, allowed_with_flag: bool) -> None:
    ip = ipaddress.ip_address(text)
    assert evaluate_address(ip, SafetyPolicy()).allowed is allowed_default
    assert evaluate_address(ip, SafetyPolicy(allow_public=True)).allowed is allowed_with_flag


def test_public_refusal_mentions_flag() -> None:
    decision = evaluate_address(ipaddress.ip_address("8.8.8.8"), SafetyPolicy())
    assert "--allow-public" in decision.reason


def test_zone_identifier_refused_even_for_link_local() -> None:
    ip = ipaddress.IPv6Address("fe80::1%4")
    decision = evaluate_address(ip, SafetyPolicy(allow_public=True))
    assert not decision.allowed
    assert "zone" in decision.reason
    with pytest.raises(SafetyViolation) as info:
        check_target("ll", [ip], SafetyPolicy())
    assert info.value.reason_code == "zone-id"


def test_check_target_returns_decisions_when_all_allowed() -> None:
    ips = [ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")]
    decisions = check_target("localhost", ips, SafetyPolicy())
    assert [d.category for d in decisions] == [C.LOOPBACK, C.LOOPBACK]
    assert all(d.allowed for d in decisions)


def test_check_target_refuses_public_without_flag() -> None:
    with pytest.raises(SafetyViolation) as info:
        check_target("dns.test", [ipaddress.ip_address("8.8.8.8")], SafetyPolicy())
    assert info.value.reason_code == "public"
    assert info.value.address == "8.8.8.8"
    assert "dns.test" in str(info.value)


def test_check_target_allows_public_with_flag() -> None:
    decisions = check_target(
        "dns.test", [ipaddress.ip_address("8.8.8.8")], SafetyPolicy(allow_public=True)
    )
    assert decisions[0].allowed


@pytest.mark.parametrize("allow_public", [False, True])
@pytest.mark.parametrize(
    "mix",
    [
        ["10.0.0.5", "8.8.8.8"],
        ["8.8.8.8", "127.0.0.1"],
        ["fd00::1", "2606:4700:4700::1111"],
        ["::ffff:10.0.0.1", "8.8.4.4"],
    ],
)
def test_mixed_public_and_private_always_refused(mix: list[str], allow_public: bool) -> None:
    ips = [ipaddress.ip_address(text) for text in mix]
    with pytest.raises(SafetyViolation) as info:
        check_target("rebind.test", ips, SafetyPolicy(allow_public=allow_public))
    assert info.value.reason_code == "mixed"


def test_one_refused_address_refuses_the_target() -> None:
    ips = [ipaddress.ip_address("10.0.0.5"), ipaddress.ip_address("169.254.169.254")]
    with pytest.raises(SafetyViolation) as info:
        check_target("meta.test", ips, SafetyPolicy(allow_public=True))
    assert info.value.reason_code == "link-local"
    assert info.value.address == "169.254.169.254"


def test_target_without_addresses_refused() -> None:
    with pytest.raises(SafetyViolation) as info:
        check_target("none.test", [], SafetyPolicy())
    assert info.value.reason_code == "empty"


def test_permitted_categories() -> None:
    assert frozenset({C.LOOPBACK, C.PRIVATE}) == PERMITTED_CATEGORIES
