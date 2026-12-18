"""Limits, defaults and the validated scan configuration.

Pure data: nothing here reads environment variables, files or arguments.
"""

import math
import socket
from dataclasses import dataclass
from typing import Final

from netsentinel.errors import ConfigError

DEFAULT_TIMEOUT: Final = 3.0
MIN_TIMEOUT: Final = 0.05
MAX_TIMEOUT: Final = 30.0

DEFAULT_DNS_TIMEOUT: Final = 5.0
MIN_DNS_TIMEOUT: Final = 0.05
MAX_DNS_TIMEOUT: Final = 30.0

# Probe starts per second, enforced at socket creation for the whole scan.
# Burst size is one: the first probe starts at once, every later socket is
# created at least 1/rate seconds after the previous one was created. The
# limit cannot be switched off.
DEFAULT_RATE: Final = 10.0
MIN_RATE: Final = 0.1
MAX_RATE: Final = 100.0

# Probes in flight at once. One worker scans in the calling thread, exactly as
# before; more workers run probes in a bounded thread pool. Socket creation
# stays serialized and rate-limited by the scan's single start gate.
DEFAULT_WORKERS: Final = 1
MIN_WORKERS: Final = 1
MAX_WORKERS: Final = 32

MIN_PORT: Final = 1
MAX_PORT: Final = 65535

# Phase 1 limits for sequential scanning.
# Upper bound on ports per invocation. Checked while parsing, before any range
# is expanded; overlapping ranges count in full.
MAX_PORTS: Final = 1024
MAX_PORT_SPEC_LENGTH: Final = 4096

MAX_TARGETS: Final = 64
MAX_TARGET_LENGTH: Final = 255

# Upper bound on (address, port) probes per invocation. With --banner, banner
# connections share this limit: together with the probes, a run never makes
# more than MAX_TOTAL_PROBES connection attempts.
MAX_TOTAL_PROBES: Final = 1024

# Banner collection (--banner). After the scan, each open port gets one new
# connection that only reads, never sends. Reading stops at the first LF, at
# BANNER_MAX_BYTES bytes, when the peer closes, or when BANNER_READ_SECONDS
# have passed since the connection was made (one deadline for the whole read).
BANNER_MAX_BYTES: Final = 1024
BANNER_READ_SECONDS: Final = 2.0

# Shortest CIDR prefix accepted for a target range: at most 1024 addresses
# per range. Ranges are also bounded together, by MAX_TOTAL_PROBES.
MIN_IPV4_CIDR_PREFIX: Final = 22
MIN_IPV6_CIDR_PREFIX: Final = 118

# Reports may only be written inside this directory, relative to the current
# working directory.
REPORTS_DIR: Final = "reports"

# Upper bound on DNS lookups in flight at once. A timed-out lookup cannot be
# cancelled, so this caps how many abandoned lookup threads can accumulate.
MAX_CONCURRENT_DNS_LOOKUPS: Final = 8

# Upper bound on getaddrinfo entries examined for one hostname. Real answers
# are far smaller; a target with more entries is treated as unresolved rather
# than partly checked. This bounds NetSentinel's own processing only: the
# entries have already been allocated by getaddrinfo when the check runs.
MAX_DNS_ENTRIES: Final = 4096

SUPPORTED_FAMILIES: Final = (socket.AF_INET, socket.AF_INET6)


def check_seconds(value: object, *, name: str, minimum: float, maximum: float) -> float:
    """Return ``value`` as a float if it is a finite number within bounds.

    Raises:
        ConfigError: if the value is not a real number, is NaN or infinite,
            or lies outside ``[minimum, maximum]``.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{name} must be a number of seconds")
    try:
        seconds = float(value)
    except OverflowError:
        raise ConfigError(f"{name} must be a finite number of seconds") from None
    if not math.isfinite(seconds):
        raise ConfigError(f"{name} must be a finite number of seconds")
    if not minimum <= seconds <= maximum:
        raise ConfigError(f"{name} must be between {minimum:g} and {maximum:g} seconds")
    return seconds


def check_rate(value: object, *, minimum: float = MIN_RATE, maximum: float = MAX_RATE) -> float:
    """Return ``value`` as a float if it is a finite probe rate within bounds.

    Raises:
        ConfigError: if the value is not a real number (``bool`` included),
            is NaN or infinite, or lies outside ``[minimum, maximum]``.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError("rate must be a number of probes per second")
    try:
        rate = float(value)
    except OverflowError:
        raise ConfigError("rate must be a finite number of probes per second") from None
    if not math.isfinite(rate):
        raise ConfigError("rate must be a finite number of probes per second")
    if not minimum <= rate <= maximum:
        raise ConfigError(f"rate must be between {minimum:g} and {maximum:g} probes per second")
    return rate


def check_workers(value: object, *, minimum: int = MIN_WORKERS, maximum: int = MAX_WORKERS) -> int:
    """Return ``value`` if it is a whole number of workers within bounds.

    Raises:
        ConfigError: if the value is not exactly an ``int`` (``bool`` and
            ``float`` included) or lies outside ``[minimum, maximum]``.
    """
    if type(value) is not int:
        raise ConfigError("workers must be a whole number")
    if not minimum <= value <= maximum:
        raise ConfigError(f"workers must be between {minimum} and {maximum}")
    return value


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Validated settings for one scan. An invalid instance cannot exist."""

    timeout: float = DEFAULT_TIMEOUT
    dns_timeout: float = DEFAULT_DNS_TIMEOUT
    allow_public: bool = False
    family: int | None = None
    rate: float = DEFAULT_RATE
    workers: int = DEFAULT_WORKERS
    banner: bool = False

    def __post_init__(self) -> None:
        timeout = check_seconds(
            self.timeout, name="timeout", minimum=MIN_TIMEOUT, maximum=MAX_TIMEOUT
        )
        dns_timeout = check_seconds(
            self.dns_timeout,
            name="dns timeout",
            minimum=MIN_DNS_TIMEOUT,
            maximum=MAX_DNS_TIMEOUT,
        )
        object.__setattr__(self, "timeout", timeout)
        object.__setattr__(self, "dns_timeout", dns_timeout)
        object.__setattr__(self, "rate", check_rate(self.rate))
        check_workers(self.workers)
        if not isinstance(self.allow_public, bool):
            raise ConfigError("allow_public must be a boolean")
        if not isinstance(self.banner, bool):
            raise ConfigError("banner must be a boolean")
        if self.family is not None and self.family not in SUPPORTED_FAMILIES:
            raise ConfigError("family must be AF_INET, AF_INET6 or None")
