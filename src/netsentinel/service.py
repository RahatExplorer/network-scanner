"""The scan pipeline: validate, resolve, check safety, filter, scan.

Order is a security property:

1. Every target is parsed (and de-duplicated) before any DNS lookup.
2. Every hostname is resolved exactly once, for both IPv4 and IPv6.
3. Every DNS answer of every target passes the safety policy before any
   connection is attempted, and before any -4/-6 filtering, so an unsafe
   answer in the other family still refuses the whole invocation.
4. The scanner connects only to the stored resolved socket addresses.
"""

import ipaddress
import logging
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from netsentinel.config import MAX_PORTS, MAX_TOTAL_PROBES, ScanConfig
from netsentinel.errors import (
    NoResolvableTargets,
    PortSpecError,
    ResolutionError,
    TargetSpecError,
    ValidationError,
)
from netsentinel.models import (
    ErrorInfo,
    HostName,
    ResolvedAddress,
    ScanResult,
    ScanStatus,
    ScanSummary,
    Target,
    TargetSpec,
)
from netsentinel.resolver import GetAddrInfo, resolve, resolve_literal
from netsentinel.safety import SafetyPolicy, check_target
from netsentinel.scanner import Clock, SocketFactory, iter_scan
from netsentinel.validator import parse_port, parse_targets

_log = logging.getLogger(__name__)

_FAMILY_NAMES: dict[int, str] = {socket.AF_INET: "IPv4", socket.AF_INET6: "IPv6"}


@dataclass(frozen=True, slots=True)
class ScanRequest:
    """What to scan. Targets are raw user text; ports are already parsed."""

    targets: tuple[str, ...]
    ports: tuple[int, ...]
    config: ScanConfig = field(default_factory=ScanConfig)

    def __post_init__(self) -> None:
        if not self.ports:
            raise PortSpecError("at least one port is required")
        if len(self.ports) > MAX_PORTS:
            raise PortSpecError(f"too many ports (maximum {MAX_PORTS})")
        for port in self.ports:
            if type(port) is not int:
                raise PortSpecError("ports must be integers")
            parse_port(port)
        object.__setattr__(self, "ports", tuple(sorted(set(self.ports))))


@dataclass(frozen=True, slots=True)
class ScanDeps:
    """Replaceable dependencies. ``None`` means the real implementation."""

    getaddrinfo: GetAddrInfo | None = None
    socket_factory: SocketFactory | None = None
    clock: Clock | None = None
    now: Callable[[], datetime] | None = None


class ScanInterrupted(KeyboardInterrupt):
    """Ctrl+C during scanning. Carries every result completed before it.

    It subclasses ``KeyboardInterrupt``, so code that does not know about
    partial results still sees an ordinary interrupt.
    """

    def __init__(self, summary: ScanSummary) -> None:
        super().__init__()
        self.summary = summary


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _check_family(label: str, spec: TargetSpec, family: int | None) -> None:
    if isinstance(spec, ipaddress.IPv6Address) and spec.ipv4_mapped is not None:
        spec = spec.ipv4_mapped  # scanned over IPv4; see resolver.resolve_literal
    if family == socket.AF_INET and isinstance(spec, ipaddress.IPv6Address):
        raise TargetSpecError(f"{label} is an IPv6 address but -4 was given")
    if family == socket.AF_INET6 and isinstance(spec, ipaddress.IPv4Address):
        raise TargetSpecError(f"{label} is an IPv4 address but -6 was given")


def _unresolved(label: str, error: ResolutionError) -> ScanResult:
    return ScanResult(
        target=label,
        address=None,
        port=None,
        status=ScanStatus.UNRESOLVED,
        error=ErrorInfo(type_name=type(error).__name__, message=str(error)),
    )


# One ordered pipeline: the step order is itself a safety property.
def run_scan(  # noqa: PLR0912, PLR0915
    request: ScanRequest, deps: ScanDeps | None = None
) -> ScanSummary:
    """Run the full pipeline and return the results.

    Raises:
        ValidationError: invalid targets, family mismatch or too many probes.
        NoResolvableTargets: no target has an address to scan.
        SafetyViolation: any DNS answer of any target was refused.
        ScanInterrupted: Ctrl+C during scanning; carries the partial results.
    """
    deps = deps if deps is not None else ScanDeps()
    now = deps.now if deps.now is not None else _utc_now
    config = request.config
    started_at = now()

    # 1. Parse and de-duplicate everything before any lookup.
    specs = parse_targets(request.targets)
    for label, spec in specs:
        _check_family(label, spec, config.family)

    # 2. Resolve each hostname once, asking for every address family.
    prepared: list[Target | ScanResult] = []
    failures: list[ResolutionError] = []
    for label, spec in specs:
        if isinstance(spec, HostName):
            try:
                addresses: tuple[ResolvedAddress, ...] = resolve(
                    spec.name, timeout=config.dns_timeout, getaddrinfo=deps.getaddrinfo
                )
            except ResolutionError as exc:
                _log.debug("could not resolve %s: %s", label, exc)
                failures.append(exc)
                prepared.append(_unresolved(label, exc))
                continue
        else:
            addresses = (resolve_literal(spec),)
        prepared.append(Target(label=label, addresses=addresses))

    if not any(isinstance(item, Target) for item in prepared):
        raise NoResolvableTargets(tuple(failures))

    # 3. Every answer of every target must pass before anything is filtered
    #    or scanned.
    policy = SafetyPolicy(allow_public=config.allow_public)
    for item in prepared:
        if isinstance(item, Target):
            check_target(item.label, (address.ip for address in item.addresses), policy)

    # 4. Apply the -4/-6 restriction to the approved answers.
    if config.family is not None:
        family_name = _FAMILY_NAMES[config.family]
        for index, item in enumerate(prepared):
            if not isinstance(item, Target):
                continue
            kept = tuple(a for a in item.addresses if a.family == config.family)
            if kept:
                prepared[index] = Target(label=item.label, addresses=kept)
            else:
                error = ResolutionError(item.label, f"{item.label} has no {family_name} addresses")
                failures.append(error)
                prepared[index] = _unresolved(item.label, error)
        if not any(isinstance(item, Target) for item in prepared):
            raise NoResolvableTargets(tuple(failures))

    targets = [item for item in prepared if isinstance(item, Target)]
    total_probes = sum(len(target.addresses) for target in targets) * len(request.ports)
    if total_probes > MAX_TOTAL_PROBES:
        raise ValidationError(
            f"scan would need {total_probes} probes; the maximum is {MAX_TOTAL_PROBES}"
        )

    # 5. Connect only to the stored addresses, in target order. Completed
    #    results survive Ctrl+C.
    results: list[ScanResult] = []
    try:
        for item in prepared:
            if isinstance(item, ScanResult):
                results.append(item)
                continue
            for result in iter_scan(
                [item],
                request.ports,
                timeout=config.timeout,
                socket_factory=deps.socket_factory,
                clock=deps.clock,
            ):
                # One at a time, so results already made survive Ctrl+C.
                results.append(result)  # noqa: PERF402
    except KeyboardInterrupt as exc:
        partial = ScanSummary(
            started_at=started_at, finished_at=now(), results=tuple(results), interrupted=True
        )
        raise ScanInterrupted(partial) from exc

    return ScanSummary(started_at=started_at, finished_at=now(), results=tuple(results))
