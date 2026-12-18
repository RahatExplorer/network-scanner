"""Exception hierarchy for NetSentinel.

This module is a leaf: it imports nothing from the package, so every other
module can depend on it without creating import cycles.

Scan outcomes such as a closed or filtered port are *results*, not exceptions.
Exceptions are reserved for invalid input, policy refusals and failures that
prevent a scan from running. ``KeyboardInterrupt`` and ``SystemExit`` are never
wrapped.
"""


class NetSentinelError(Exception):
    """Base class for all NetSentinel errors."""


class ValidationError(NetSentinelError, ValueError):
    """User input is syntactically or semantically invalid."""


class PortSpecError(ValidationError):
    """A port number or port specification is invalid."""


class TargetSpecError(ValidationError):
    """A target (IP address, CIDR range or hostname) is invalid or unsupported."""


class ConfigError(ValidationError):
    """A configuration value (for example a timeout) is invalid."""


class ProfileError(ValidationError):
    """A scan profile name is unknown, or does not match the ports given."""


class ResolutionError(NetSentinelError):
    """A hostname could not be resolved to any usable address."""

    def __init__(self, host: str, message: str, *, cause: BaseException | None = None) -> None:
        super().__init__(message)
        self.host = host
        self.cause = cause


class ResolutionTimeout(ResolutionError):
    """Hostname resolution did not finish within the DNS deadline."""


class ResolutionCapacityError(ResolutionError):
    """No DNS lookup slot was free: earlier lookups are still running."""


class NoResolvableTargets(NetSentinelError):
    """None of the requested targets could be resolved."""

    def __init__(self, failures: tuple[ResolutionError, ...]) -> None:
        details = "; ".join(str(failure) for failure in failures) or "no targets"
        super().__init__(f"no target could be resolved: {details}")
        self.failures = failures


class SafetyViolation(NetSentinelError):
    """The safety policy refused to scan a target."""

    def __init__(self, message: str, *, reason_code: str, address: str | None = None) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.address = address


class ReportError(NetSentinelError):
    """A report could not be produced or written."""
