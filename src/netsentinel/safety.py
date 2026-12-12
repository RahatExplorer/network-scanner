"""Target safety policy.

Pure functions over already-resolved ``ipaddress`` objects. This module never
parses user text and never resolves names.

The policy is deny by default:

* loopback, RFC 1918 private IPv4 and IPv6 unique-local addresses are allowed;
* public addresses require an explicit ``allow_public``;
* everything else (unspecified, multicast, broadcast, reserved, link-local,
  CGNAT, documentation, transition and unallocated ranges) is always refused;
* a target whose addresses mix public and loopback/private addresses is
  always refused.

The classification uses explicit network tables. ``ipaddress.is_private`` and
``is_global`` are not used: Python 3.13 reports ``is_private`` as True for
ranges such as 192.0.2.0/24, 198.18.0.0/15 and 240.0.0.0/4.
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from netsentinel.errors import SafetyViolation
from netsentinel.models import IPAddress


class AddressCategory(StrEnum):
    LOOPBACK = "loopback"
    PRIVATE = "private"
    PUBLIC = "public"
    UNSPECIFIED = "unspecified"
    MULTICAST = "multicast"
    BROADCAST = "broadcast"
    LINK_LOCAL = "link-local"
    CGNAT = "cgnat"
    DOCUMENTATION = "documentation"
    RESERVED = "reserved"


PERMITTED_CATEGORIES = frozenset({AddressCategory.LOOPBACK, AddressCategory.PRIVATE})


def _v4(*cidrs: str) -> tuple[ipaddress.IPv4Network, ...]:
    return tuple(ipaddress.IPv4Network(cidr) for cidr in cidrs)


def _v6(*cidrs: str) -> tuple[ipaddress.IPv6Network, ...]:
    return tuple(ipaddress.IPv6Network(cidr) for cidr in cidrs)


# Order matters: the first matching row wins.
_IPV4_TABLE: tuple[tuple[AddressCategory, tuple[ipaddress.IPv4Network, ...]], ...] = (
    (AddressCategory.UNSPECIFIED, _v4("0.0.0.0/8")),
    (AddressCategory.BROADCAST, _v4("255.255.255.255/32")),
    (AddressCategory.LOOPBACK, _v4("127.0.0.0/8")),
    (AddressCategory.MULTICAST, _v4("224.0.0.0/4")),
    (AddressCategory.LINK_LOCAL, _v4("169.254.0.0/16")),
    (AddressCategory.CGNAT, _v4("100.64.0.0/10")),
    (AddressCategory.DOCUMENTATION, _v4("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")),
    (
        AddressCategory.RESERVED,
        _v4("192.0.0.0/24", "192.88.99.0/24", "198.18.0.0/15", "240.0.0.0/4"),
    ),
    (AddressCategory.PRIVATE, _v4("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
)

_IPV6_TABLE: tuple[tuple[AddressCategory, tuple[ipaddress.IPv6Network, ...]], ...] = (
    (AddressCategory.UNSPECIFIED, _v6("::/128")),
    (AddressCategory.LOOPBACK, _v6("::1/128")),
    (AddressCategory.MULTICAST, _v6("ff00::/8")),
    (AddressCategory.LINK_LOCAL, _v6("fe80::/10")),
    (AddressCategory.DOCUMENTATION, _v6("2001:db8::/32", "3fff::/20")),
    (AddressCategory.PRIVATE, _v6("fc00::/7")),
    (
        AddressCategory.RESERVED,
        _v6(
            "2001::/23",  # IETF protocol assignments, including Teredo
            "2002::/16",  # 6to4: embeds an IPv4 address
            "64:ff9b::/96",  # NAT64 well-known prefix: embeds an IPv4 address
            "64:ff9b:1::/48",  # local-use NAT64
            "100::/64",  # discard-only
            "fec0::/10",  # deprecated site-local
            "5f00::/16",  # SRv6 SIDs
            "3ffe::/16",  # former 6bone test range, returned to IANA (RFC 3701)
        ),
    ),
)

_IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")


@dataclass(frozen=True, slots=True)
class SafetyPolicy:
    allow_public: bool = False


@dataclass(frozen=True, slots=True)
class AddressDecision:
    address: IPAddress
    category: AddressCategory
    allowed: bool
    reason: str


def classify_address(ip: IPAddress) -> AddressCategory:
    """Return the safety category of one address."""
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = ip.ipv4_mapped
        if mapped is not None:
            return classify_address(mapped)
        for category, v6_networks in _IPV6_TABLE:
            if any(ip in network for network in v6_networks):
                return category
        if ip not in _IPV6_GLOBAL_UNICAST:
            return AddressCategory.RESERVED
        return AddressCategory.PUBLIC
    for category, v4_networks in _IPV4_TABLE:
        if any(ip in network for network in v4_networks):
            return category
    return AddressCategory.PUBLIC


def evaluate_address(ip: IPAddress, policy: SafetyPolicy) -> AddressDecision:
    """Decide whether one address may be scanned under ``policy``."""
    category = classify_address(ip)
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id is not None:
        return AddressDecision(ip, category, False, "IPv6 zone identifiers are not supported")
    if category in PERMITTED_CATEGORIES:
        return AddressDecision(ip, category, True, f"{category} address")
    if category is AddressCategory.PUBLIC:
        if policy.allow_public:
            return AddressDecision(ip, category, True, "public address allowed by --allow-public")
        return AddressDecision(ip, category, False, "public addresses require --allow-public")
    return AddressDecision(ip, category, False, f"{category} addresses are never scanned")


def check_target(
    label: str, addresses: Iterable[IPAddress], policy: SafetyPolicy
) -> tuple[AddressDecision, ...]:
    """Check every address of one target; raise if any is refused.

    Raises:
        SafetyViolation: if the target has no addresses, mixes public with
            loopback/private addresses, or contains any refused address.
    """
    decisions = tuple(evaluate_address(ip, policy) for ip in addresses)
    if not decisions:
        raise SafetyViolation(f"refusing to scan {label}: no addresses", reason_code="empty")

    categories = {decision.category for decision in decisions}
    if AddressCategory.PUBLIC in categories and categories & PERMITTED_CATEGORIES:
        raise SafetyViolation(
            f"refusing to scan {label}: it resolves to both public and "
            "loopback/private addresses",
            reason_code="mixed",
        )

    for decision in decisions:
        if not decision.allowed:
            reason_code = (
                "zone-id"
                if isinstance(decision.address, ipaddress.IPv6Address)
                and decision.address.scope_id is not None
                else str(decision.category)
            )
            raise SafetyViolation(
                f"refusing to scan {label} ({decision.address}): {decision.reason}",
                reason_code=reason_code,
                address=str(decision.address),
            )
    return decisions
