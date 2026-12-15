"""Pure parsing of user input into typed values.

Nothing here performs DNS lookups, opens sockets or applies the safety policy.
The safety decision is made later, on resolved addresses, by ``safety``.
"""

import ipaddress
import re
import stringprep
from collections.abc import Iterable, Iterator, Sequence

from netsentinel.config import (
    MAX_DNS_TIMEOUT,
    MAX_PORT,
    MAX_PORT_SPEC_LENGTH,
    MAX_PORTS,
    MAX_TARGET_LENGTH,
    MAX_TARGETS,
    MAX_TIMEOUT,
    MIN_DNS_TIMEOUT,
    MIN_IPV4_CIDR_PREFIX,
    MIN_IPV6_CIDR_PREFIX,
    MIN_PORT,
    MIN_TIMEOUT,
    check_rate,
    check_seconds,
    check_workers,
)
from netsentinel.errors import ConfigError, PortSpecError, TargetSpecError
from netsentinel.models import HostName, IPAddress, IPNetwork, TargetSpec

_MAX_HOSTNAME_LENGTH = 253
# A CIDR prefix length: plain ASCII decimal, no sign and no leading zeros.
# Netmask (/255.255.255.0) and hostmask (/0.0.0.255) forms are rejected.
_PREFIX_RE = re.compile(r"(?:0|[1-9][0-9]{0,2})\Z")
# IPv4 ranges up to this prefix length lose their network and broadcast
# addresses; /31 (RFC 3021) and /32 keep every address.
_IPV4_LAST_SKIPPING_PREFIX = 30
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# Labels that a permissive resolver could read as part of a numeric address,
# such as "127.1", "2130706433" or "0x7f.1".
_NUMERIC_LABEL_RE = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)\Z")
_SHOW_LIMIT = 40
_PORT_SPEC_CHARS = frozenset("0123456789,- ")
_DECIMAL_RE = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z")
_WHOLE_RE = re.compile(r"[0-9]+\Z")
# More digits than this cannot be a valid worker count; checked before int()
# so a huge digit string is refused without converting it.
_MAX_WORKER_DIGITS = 4


def _show(value: object) -> str:
    """Return a short, ASCII-safe representation of user input for messages."""
    text = ascii(value)
    if len(text) > _SHOW_LIMIT:
        text = text[: _SHOW_LIMIT - 3] + "..."
    return text


def parse_port(value: str | int) -> int:
    """Parse one TCP port number (1-65535).

    Strings must be plain ASCII decimal digits: no sign, whitespace, leading
    zeros or other numeral systems.
    """
    if isinstance(value, bool):
        raise PortSpecError(f"invalid port {_show(value)}")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        if not value or not value.isascii() or not value.isdigit():
            raise PortSpecError(f"invalid port {_show(value)}: expected a decimal number")
        if len(value) > 1 and value.startswith("0"):
            raise PortSpecError(f"invalid port {_show(value)}: leading zeros are not allowed")
        if len(value) > len(str(MAX_PORT)):
            raise PortSpecError(f"port {_show(value)} is out of range ({MIN_PORT}-{MAX_PORT})")
        number = int(value)
    else:
        raise PortSpecError(f"invalid port {_show(value)}")
    if not MIN_PORT <= number <= MAX_PORT:
        raise PortSpecError(f"port {number} is out of range ({MIN_PORT}-{MAX_PORT})")
    return number


def parse_ports(spec: str, *, max_ports: int = MAX_PORTS) -> tuple[int, ...]:
    """Parse a port specification such as ``"80"``, ``"22,80,443"`` or ``"1-1024"``.

    Only ASCII digits, commas, hyphens and spaces are accepted; tabs and other
    control characters are rejected rather than silently stripped. The total
    size is checked before any range is expanded. Returns the unique ports in
    ascending order.
    """
    if not isinstance(spec, str):
        raise PortSpecError("port specification must be a string")
    if len(spec) > MAX_PORT_SPEC_LENGTH:
        raise PortSpecError(
            f"port specification is too long (maximum {MAX_PORT_SPEC_LENGTH} characters)"
        )
    for char in spec:
        if char not in _PORT_SPEC_CHARS:
            raise PortSpecError(f"port specification contains an invalid character {_show(char)}")
    if not spec.strip():
        raise PortSpecError("port specification must not be empty")

    ranges: list[tuple[int, int]] = []
    total = 0
    for raw_item in spec.split(","):
        item = raw_item.strip()
        if not item:
            raise PortSpecError("port specification contains an empty entry")
        if "-" in item:
            start_text, _, end_text = item.partition("-")
            start = parse_port(start_text.strip())
            end = parse_port(end_text.strip())
            if start > end:
                raise PortSpecError(f"port range {_show(item)} is reversed")
        else:
            start = end = parse_port(item)
        total += end - start + 1
        if total > max_ports:
            raise PortSpecError(f"port specification covers more than {max_ports} ports")
        ranges.append((start, end))

    unique = {port for start, end in ranges for port in range(start, end + 1)}
    return tuple(sorted(unique))


def parse_timeout(
    value: str | float,
    *,
    name: str = "timeout",
    minimum: float = MIN_TIMEOUT,
    maximum: float = MAX_TIMEOUT,
) -> float:
    """Parse a timeout in seconds; it must be finite and within bounds.

    Text must be a plain decimal number: ASCII digits with an optional
    fractional part, such as ``2``, ``0.5`` or ``30``, optionally surrounded
    by ASCII spaces. Signs, exponents (``1e1``), underscore separators
    (``1_0``), ``inf``/``nan`` and any other character are rejected. The
    check runs on the original text, so tabs, line breaks and non-ASCII
    whitespace are rejected rather than stripped.
    """
    if isinstance(value, str):
        text = value.strip(" ")
        if not value.isascii() or not _DECIMAL_RE.match(text):
            raise ConfigError(f"{name} must be a number of seconds, got {_show(value)}")
        number: object = float(text)
    else:
        number = value
    return check_seconds(number, name=name, minimum=minimum, maximum=maximum)


def parse_dns_timeout(value: str | float) -> float:
    """Parse the DNS deadline in seconds."""
    return parse_timeout(
        value, name="dns timeout", minimum=MIN_DNS_TIMEOUT, maximum=MAX_DNS_TIMEOUT
    )


def parse_workers(value: str | int) -> int:
    """Parse the number of probes in flight at once (1-32).

    Text must be ASCII decimal digits, optionally surrounded by ASCII spaces
    (as for ``--rate`` and the timeouts). Signs, decimal points, exponents,
    underscores, leading zeros, other whitespace and non-ASCII digits are
    rejected; zero and values above the maximum fail the bounds check.
    """
    if isinstance(value, str):
        text = value.strip(" ")
        if not value.isascii() or not _WHOLE_RE.match(text):
            raise ConfigError(f"workers must be a whole number, got {_show(value)}")
        if len(text) > 1 and text.startswith("0"):
            raise ConfigError(f"workers {_show(value)}: leading zeros are not allowed")
        number: object = int(text) if len(text) <= _MAX_WORKER_DIGITS else 10**_MAX_WORKER_DIGITS
    else:
        number = value
    return check_workers(number)


def parse_rate(value: str | float) -> float:
    """Parse the probe rate in probe starts per second (0.1-100).

    Text follows the same rules as ``parse_timeout``: a plain decimal number
    such as ``10``, ``0.5`` or ``100``, optionally surrounded by ASCII spaces.
    Signs, exponents, underscore separators, ``inf``/``nan`` and any other
    character are rejected; zero and out-of-range values fail the bounds
    check.
    """
    if isinstance(value, str):
        text = value.strip(" ")
        if not value.isascii() or not _DECIMAL_RE.match(text):
            raise ConfigError(f"rate must be a number of probes per second, got {_show(value)}")
        number: object = float(text)
    else:
        number = value
    return check_rate(number)


def _check_hostname_text(text: object) -> None:
    """Type, length and character checks made before any IDNA conversion."""
    if not isinstance(text, str):
        raise TargetSpecError("hostname must be a string")
    if len(text) > MAX_TARGET_LENGTH:
        raise TargetSpecError(f"hostname is longer than {MAX_TARGET_LENGTH} characters")
    if any(char.isspace() or not char.isprintable() for char in text):
        raise TargetSpecError(f"hostname {_show(text)} contains whitespace or invisible characters")
    # RFC 3454 table B.1: characters IDNA 2003 maps to nothing. Some are
    # "printable" (combining grapheme joiner, variation selectors), but they
    # would vanish silently and make two different names resolve alike.
    if any(stringprep.in_table_b1(char) for char in text):
        raise TargetSpecError(f"hostname {_show(text)} contains whitespace or invisible characters")


def parse_hostname(text: str) -> str:
    """Validate a hostname and return its lower-case ASCII (IDNA) form.

    A trailing dot (fully qualified form) is kept. Single-label names other
    than ``localhost`` are rejected, because Windows may resolve them through
    LLMNR or NetBIOS broadcasts that any host on the LAN can answer.

    Non-ASCII names are converted with Python's built-in ``idna`` codec, which
    implements IDNA 2003 (not IDNA 2008 / UTS #46), so a few names (for
    example ones containing ``ß``) map differently than in some browsers.
    That codec silently deletes some invisible characters (soft hyphen,
    zero-width space), so names containing whitespace or any non-printable
    character are rejected before conversion. ASCII ``xn--`` labels must
    decode as valid IDNA.
    """
    _check_hostname_text(text)
    absolute = text.endswith(".")
    name = text[:-1] if absolute else text
    if not name:
        raise TargetSpecError(f"invalid hostname {_show(text)}")
    if name.isascii():
        ascii_name = name
    else:
        try:
            ascii_name = name.encode("idna").decode("ascii")
        except UnicodeError:
            raise TargetSpecError(f"invalid internationalized hostname {_show(text)}") from None
    ascii_name = ascii_name.lower()
    if len(ascii_name) > _MAX_HOSTNAME_LENGTH:
        raise TargetSpecError(
            f"hostname {_show(text)} is longer than {_MAX_HOSTNAME_LENGTH} characters"
        )

    labels = ascii_name.split(".")
    if all(_NUMERIC_LABEL_RE.match(label) for label in labels):
        raise TargetSpecError(
            f"ambiguous numeric address {_show(text)}: use a standard IPv4 dotted-quad "
            "or IPv6 address"
        )
    for label in labels:
        if not _LABEL_RE.match(label):
            raise TargetSpecError(f"invalid hostname {_show(text)}")
    _check_a_labels(labels, text)
    if labels[-1].isdigit():
        raise TargetSpecError(f"invalid hostname {_show(text)}: top-level label is numeric")
    if len(labels) == 1 and ascii_name != "localhost":
        raise TargetSpecError(
            f"single-label hostname {_show(text)} is not allowed: use a fully qualified name"
        )
    return ascii_name + "." if absolute else ascii_name


def _check_a_labels(labels: Sequence[str], text: str) -> None:
    """Reject ``xn--`` labels that are not valid IDNA (bad Punycode, or one
    that does not round-trip, such as ``xn--zz`` or ``xn--abc-``)."""
    for label in labels:
        if not label.startswith("xn--"):
            continue
        try:
            label.encode("ascii").decode("idna")
        except UnicodeError:
            raise TargetSpecError(
                f"invalid hostname {_show(text)}: {_show(label)} is not a valid IDNA label"
            ) from None


def _check_target_text(text: object) -> None:
    """Apply the input checks shared by ``parse_target`` and ``parse_network``."""
    if not isinstance(text, str):
        raise TargetSpecError("target must be a string")
    if not text:
        raise TargetSpecError("target must not be empty")
    if len(text) > MAX_TARGET_LENGTH:
        raise TargetSpecError(f"target is longer than {MAX_TARGET_LENGTH} characters")
    if any(char.isspace() or not char.isprintable() for char in text):
        raise TargetSpecError(f"target {_show(text)} contains whitespace or control characters")
    if "%" in text:
        raise TargetSpecError(f"IPv6 zone identifiers are not supported: {_show(text)}")


def parse_network(text: str) -> IPNetwork:
    """Parse a CIDR range such as ``10.0.0.0/30`` or ``fd00::/120``.

    The prefix length must be plain decimal; netmask and hostmask forms are
    rejected. The range must not have host bits set (``10.0.0.1/24`` is
    rejected), must be at least /22 for IPv4 or /118 for IPv6 (at most 1024
    addresses), and must not be an IPv4-mapped IPv6 range. The size is
    checked arithmetically; nothing is expanded here.

    Direct calls get the same input checks as ``parse_target`` (type, length,
    whitespace and control characters, IPv6 zone identifiers).
    """
    _check_target_text(text)
    address_text, _, prefix_text = text.partition("/")
    if not address_text or not prefix_text or "/" in prefix_text:
        raise TargetSpecError(f"invalid CIDR range {_show(text)}: expected ADDRESS/PREFIX")
    if not _PREFIX_RE.match(prefix_text):
        raise TargetSpecError(
            f"invalid CIDR range {_show(text)}: the prefix length must be a plain "
            "decimal number such as /24"
        )
    if address_text.startswith("[") or address_text.endswith("]"):
        raise TargetSpecError(f"invalid CIDR range {_show(text)}: remove the brackets")
    try:
        address = ipaddress.ip_address(address_text)
    except ValueError:
        raise TargetSpecError(
            f"invalid CIDR range {_show(text)}: {_show(address_text)} is not an IP address"
        ) from None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        raise TargetSpecError(
            f"IPv4-mapped IPv6 CIDR ranges are not supported: {_show(text)}; use the IPv4 range"
        )
    prefix = int(prefix_text)
    if prefix > address.max_prefixlen:
        raise TargetSpecError(
            f"invalid CIDR range {_show(text)}: the prefix length must be 0-{address.max_prefixlen}"
        )
    network_text = f"{address}/{prefix}"
    try:
        network = ipaddress.ip_network(network_text, strict=True)
    except ValueError:
        suggestion = ipaddress.ip_network(network_text, strict=False)
        raise TargetSpecError(
            f"CIDR range {_show(text)} has host bits set; did you mean {suggestion}?"
        ) from None
    minimum = MIN_IPV4_CIDR_PREFIX if network.version == 4 else MIN_IPV6_CIDR_PREFIX
    if prefix < minimum:
        raise TargetSpecError(
            f"CIDR range {_show(text)} is too large: IPv{network.version} ranges must be "
            f"/{minimum} or longer"
        )
    return network


def skipped_addresses(network: IPNetwork) -> tuple[IPAddress, ...]:
    """Return the addresses of ``network`` that are never scanned.

    IPv4 ranges of /30 and wider lose their network and broadcast addresses.
    /31 and /32 ranges, and all IPv6 ranges (which have no broadcast address;
    the all-zeros address is kept), keep every address.
    """
    if isinstance(network, ipaddress.IPv4Network) and (
        network.prefixlen <= _IPV4_LAST_SKIPPING_PREFIX
    ):
        return (network.network_address, network.broadcast_address)
    return ()


def expand_network(network: IPNetwork) -> Iterator[IPAddress]:
    """Yield the addresses of ``network`` to scan, in ascending order."""
    skipped = skipped_addresses(network)
    for address in network:
        if address not in skipped:
            yield address


def plain_address(ip: IPAddress) -> IPAddress:
    """Return an IPv4-mapped IPv6 address as the IPv4 address it carries."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def count_unique_addresses(specs: Iterable[IPAddress | IPNetwork]) -> int:
    """Count the distinct addresses that ``specs`` scan, without expanding them.

    IPv4 and IPv6 are collapsed separately (``collapse_addresses`` cannot mix
    versions); literals count as single-address networks. Each skipped
    network or broadcast address is then subtracted, unless a literal or
    another range that does not skip it still includes it.
    """
    networks: list[IPNetwork] = []
    literals: set[IPAddress] = set()
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for spec in specs:
        if isinstance(spec, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            networks.append(spec)
            member: IPNetwork = spec
        else:
            ip = plain_address(spec)
            literals.add(ip)
            member = ipaddress.ip_network(ip)
        if isinstance(member, ipaddress.IPv4Network):
            v4.append(member)
        else:
            v6.append(member)
    union = sum(n.num_addresses for n in ipaddress.collapse_addresses(v4)) + sum(
        n.num_addresses for n in ipaddress.collapse_addresses(v6)
    )
    candidates = {address for network in networks for address in skipped_addresses(network)}
    uncovered = sum(
        1
        for address in candidates
        if address not in literals
        and not any(
            address in network and address not in skipped_addresses(network) for network in networks
        )
    )
    return union - uncovered


def target_key(spec: TargetSpec) -> tuple[str, str]:
    """Return the normalised identity of a target, used to detect duplicates.

    Hostnames compare without their trailing dot; IPv4-mapped IPv6 addresses
    compare as the IPv4 address they carry; CIDR ranges compare by network.
    """
    if isinstance(spec, HostName):
        return ("host", spec.name.rstrip("."))
    if isinstance(spec, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return ("net", str(spec))
    return ("ip", str(plain_address(spec)))


def parse_target(text: str) -> TargetSpec:
    """Parse one target: an IPv4 or IPv6 address, a CIDR range or a hostname.

    IPv6 zone identifiers are rejected. CIDR ranges are parsed by
    ``parse_network``.
    """
    _check_target_text(text)
    if "/" in text:
        return parse_network(text)
    if text.startswith("[") or text.endswith("]"):
        raise TargetSpecError(f"remove the brackets around IPv6 address {_show(text)}")
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        pass
    if ":" in text:
        raise TargetSpecError(f"invalid IPv6 address {_show(text)}")
    return HostName(parse_hostname(text))


def parse_targets(texts: Sequence[str]) -> tuple[tuple[str, TargetSpec], ...]:
    """Parse all targets before any is resolved.

    Duplicates are detected after normalisation (case, trailing dot, IPv6
    spelling, IPv4-mapped form); the first spelling is kept as the label.
    """
    if isinstance(texts, (str, bytes, bytearray, memoryview)):
        raise TargetSpecError("targets must be a sequence of strings")
    if not texts:
        raise TargetSpecError("at least one target is required")
    if len(texts) > MAX_TARGETS:
        raise TargetSpecError(f"too many targets (maximum {MAX_TARGETS})")
    parsed: dict[tuple[str, str], tuple[str, TargetSpec]] = {}
    for text in texts:
        spec = parse_target(text)
        parsed.setdefault(target_key(spec), (text, spec))
    return tuple(parsed.values())
