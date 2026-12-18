"""Built-in TCP scan profiles: named, fixed port lists.

A profile is only a shorthand for a port list. Selecting one changes which
ports are probed and nothing else: the ports then go through exactly the
same validation, safety policy, limits, rate limit and worker limit as ports
given with ``-p``. A profile says nothing about what is running on a host;
any port in it may be closed, filtered or used by a different service.

The profiles are part of NetSentinel. Nothing is read from files, the
environment or the network, so a profile name always means the same ports.
Every profile is checked when this module is imported: its name is lower-case
ASCII letters, its ports are TCP ports in strictly ascending order (so there
are no duplicates) and there are no more than ``MAX_PORTS`` of them.

This module never creates a socket and imports nothing that does.
"""

import re
import textwrap
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from netsentinel.config import MAX_PORT, MAX_PORTS, MIN_PORT
from netsentinel.errors import ProfileError

_NAME_RE: Final = re.compile(r"[a-z]+")


@dataclass(frozen=True, slots=True)
class ScanProfile:
    """One built-in profile. Instances are immutable and always valid."""

    name: str
    description: str
    ports: tuple[int, ...]

    def __post_init__(self) -> None:
        if type(self.name) is not str or not _NAME_RE.fullmatch(self.name):
            raise ValueError(f"invalid profile name: {self.name!r}")
        if type(self.description) is not str or not self.description.isascii():
            raise ValueError(f"profile {self.name}: description must be ASCII text")
        if type(self.ports) is not tuple or not self.ports or len(self.ports) > MAX_PORTS:
            raise ValueError(f"profile {self.name}: ports must be a non-empty tuple")
        for port in self.ports:
            if type(port) is not int or not MIN_PORT <= port <= MAX_PORT:
                raise ValueError(f"profile {self.name}: invalid port {port!r}")
        if any(a >= b for a, b in zip(self.ports, self.ports[1:], strict=False)):
            raise ValueError(f"profile {self.name}: ports must be ascending and unique")


# The port tables are data: kept several to a line rather than one per line.
# fmt: off
_QUICK: Final = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 3306, 3389, 5432,
    5900, 8080,
)
_WEB: Final = (
    80, 443, 3000, 5000, 5001, 7001, 7002, 8000, 8008, 8080, 8081, 8088, 8089, 8181, 8443,
    8888, 9000, 9080, 9443, 10000,
)
_COMMON: Final = (
    21, 22, 23, 25, 53, 79, 80, 110, 111, 119, 135, 139, 143, 179, 389, 443, 445, 465, 587,
    593, 636, 993, 995, 1025, 1080, 1433, 1521, 1723, 1883, 2049, 2375, 2376, 3000, 3306,
    3389, 3690, 5000, 5432, 5900, 5985, 5986, 6379, 6443, 7001, 8000, 8080, 8443, 8888,
    9200, 9418,
)
_INFRASTRUCTURE: Final = (
    22, 25, 53, 88, 135, 139, 389, 445, 464, 636, 873, 993, 995, 1433, 1521, 2049, 3306,
    3389, 5432, 5985, 5986, 6379, 6443, 9200, 11211, 27017, 50000,
)
# fmt: on

_ALL: Final = (
    ScanProfile(
        "quick",
        "frequently used ports for remote access, mail, name service, "
        "file sharing, databases and web servers",
        _QUICK,
    ),
    ScanProfile(
        "web",
        "ports often used by web servers, application servers, proxies and "
        "web administration interfaces",
        _WEB,
    ),
    ScanProfile("common", "ports often used by widely deployed TCP services", _COMMON),
    ScanProfile(
        "infrastructure",
        "ports often used by directory, authentication, file-sharing, "
        "database, cache and remote-management services",
        _INFRASTRUCTURE,
    ),
)

# Read-only, in the documented order (quick, web, common, infrastructure).
PROFILES: Final[Mapping[str, ScanProfile]] = MappingProxyType(
    {profile.name: profile for profile in _ALL}
)
PROFILE_NAMES: Final = tuple(PROFILES)


def get_profile(name: object) -> ScanProfile:
    """Return the built-in profile called ``name``.

    Raises:
        ProfileError: ``name`` is not the exact name of a built-in profile
            (names are lower case; no other spelling is accepted).
    """
    if type(name) is not str or name not in PROFILES:
        choices = ", ".join(PROFILE_NAMES)
        raise ProfileError(f"unknown scan profile; choose one of: {choices}")
    return PROFILES[name]


def profile_ports(name: object) -> tuple[int, ...]:
    """Return the ports of profile ``name``, ascending and unique.

    Raises:
        ProfileError: unknown profile name.
    """
    return get_profile(name).ports


_LIST_WIDTH: Final = 78
LIST_HEADING: Final = (
    "Built-in TCP scan profiles. Each is a fixed list of ports; a port in a list "
    "may be closed, filtered or used by a different service."
)


def _wrap(text: str, first: str, rest: str | None = None) -> list[str]:
    return textwrap.wrap(
        text,
        width=_LIST_WIDTH,
        initial_indent=first,
        subsequent_indent=first if rest is None else rest,
        break_on_hyphens=False,
    )


def describe_profiles() -> str:
    """Return the ``--list-profiles`` text: every profile with all its ports.

    Pure: builds a string from the built-in data and does nothing else.
    """
    lines = [*_wrap(LIST_HEADING, ""), ""]
    for profile in PROFILES.values():
        lines.append(f"{profile.name} - {len(profile.ports)} ports")
        lines.extend(_wrap(profile.description, "    "))
        lines.extend(_wrap(", ".join(map(str, profile.ports)), "    ports: ", "           "))
        lines.append("")
    lines.append("Use one with --profile NAME instead of -p/--ports.")
    return "\n".join(lines) + "\n"
