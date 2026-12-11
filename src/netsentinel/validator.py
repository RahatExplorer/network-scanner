"""Pure parsing of user input into typed values.

Nothing here performs DNS lookups, opens sockets or applies the safety policy.
The safety decision is made later, on resolved addresses, by ``safety``.
"""

import ipaddress
import re
from collections.abc import Sequence

from netsentinel.config import (
    MAX_DNS_TIMEOUT,
    MAX_PORT,
    MAX_PORT_SPEC_LENGTH,
    MAX_PORTS,
    MAX_TARGET_LENGTH,
    MAX_TARGETS,
    MAX_TIMEOUT,
    MIN_DNS_TIMEOUT,
    MIN_PORT,
    MIN_TIMEOUT,
    check_seconds,
)
from netsentinel.errors import ConfigError, PortSpecError, TargetSpecError
from netsentinel.models import HostName, TargetSpec

_MAX_HOSTNAME_LENGTH = 253
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# Labels that a permissive resolver could read as part of a numeric address,
# such as "127.1", "2130706433" or "0x7f.1".
_NUMERIC_LABEL_RE = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)\Z")
_SHOW_LIMIT = 40


def _show(value: object) -> str:
    """Return a short, ASCII-safe representation of user input for messages."""
    text = ascii(value)
    if len(text) > _SHOW_LIMIT:
        text = text[: _SHOW_LIMIT - 3] + "..."
    return text


def parse_port(value: str | int) -> int:
    """Parse one TCP port number (1-65535).

    Strings must be plain ASCII decimal digits: no sign, whitespace or other
    numeral systems.
    """
    if isinstance(value, bool):
        raise PortSpecError(f"invalid port {_show(value)}")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        if not value or not value.isascii() or not value.isdigit():
            raise PortSpecError(f"invalid port {_show(value)}: expected a decimal number")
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

    The total size is checked before any range is expanded. Returns the
    unique ports in ascending order.
    """
    if not isinstance(spec, str):
        raise PortSpecError("port specification must be a string")
    if len(spec) > MAX_PORT_SPEC_LENGTH:
        raise PortSpecError(
            f"port specification is too long (maximum {MAX_PORT_SPEC_LENGTH} characters)"
        )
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
    """Parse a timeout in seconds; it must be finite and within bounds."""
    if isinstance(value, str):
        text = value.strip()
        if not text or not text.isascii():
            raise ConfigError(f"{name} must be a number of seconds, got {_show(value)}")
        try:
            number: object = float(text)
        except ValueError:
            raise ConfigError(f"{name} must be a number of seconds, got {_show(value)}") from None
    else:
        number = value
    return check_seconds(number, name=name, minimum=minimum, maximum=maximum)


def parse_dns_timeout(value: str | float) -> float:
    """Parse the DNS deadline in seconds."""
    return parse_timeout(
        value, name="dns timeout", minimum=MIN_DNS_TIMEOUT, maximum=MAX_DNS_TIMEOUT
    )


def parse_hostname(text: str) -> str:
    """Validate a hostname and return its lower-case ASCII (IDNA) form.

    A trailing dot (fully qualified form) is kept. Single-label names other
    than ``localhost`` are rejected, because Windows may resolve them through
    LLMNR or NetBIOS broadcasts that any host on the LAN can answer.
    """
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
    if labels[-1].isdigit():
        raise TargetSpecError(f"invalid hostname {_show(text)}: top-level label is numeric")
    if len(labels) == 1 and ascii_name != "localhost":
        raise TargetSpecError(
            f"single-label hostname {_show(text)} is not allowed: use a fully qualified name"
        )
    return ascii_name + "." if absolute else ascii_name


def target_key(spec: TargetSpec) -> tuple[str, str]:
    """Return the normalised identity of a target, used to detect duplicates.

    Hostnames compare without their trailing dot; IPv4-mapped IPv6 addresses
    compare as the IPv4 address they carry.
    """
    if isinstance(spec, HostName):
        return ("host", spec.name.rstrip("."))
    if isinstance(spec, ipaddress.IPv6Address) and spec.ipv4_mapped is not None:
        return ("ip", str(spec.ipv4_mapped))
    return ("ip", str(spec))


def parse_target(text: str) -> TargetSpec:
    """Parse one target: an IPv4 address, an IPv6 address or a hostname.

    CIDR ranges and IPv6 zone identifiers are rejected in this version.
    """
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
    if "/" in text:
        raise TargetSpecError(f"CIDR ranges are not supported in this version: {_show(text)}")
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
    if isinstance(texts, str):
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
