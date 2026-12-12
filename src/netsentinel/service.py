"""The scan pipeline: validate, resolve, check safety, filter, scan.

Order is a security property:

1. Every target is parsed (and de-duplicated) before any DNS lookup.
2. Every hostname is resolved exactly once, for both IPv4 and IPv6.
3. Every DNS answer of every target passes the safety policy before any
   connection is attempted, and before any -4/-6 filtering, so an unsafe
   answer in the other family still refuses the whole invocation.
4. The scanner connects only to the stored resolved socket addresses.

``run_scan`` runs two private stages: ``_plan_scan`` (steps 1-3 plus the
-4/-6 filter and the probe limit; it never creates a socket) builds an
immutable ``_ScanPlan``, and ``_execute_plan`` scans exactly what the plan
holds (step 4).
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


type _Prepared = list[Target | ScanResult]
"""Targets in their original order; unresolved ones are ``ScanResult`` placeholders."""


@dataclass(frozen=True, slots=True)
class _ScanPlan:
    """Approved work, in scan order. Private: built only by ``_plan_scan``.

    By the time a plan exists every DNS answer of every target has passed the
    safety policy, the -4/-6 restriction has been applied and the probe limit
    has been checked. ``_execute_plan`` only connects to the stored socket
    addresses; it never resolves, re-checks or widens anything.
    """

    started_at: datetime
    items: tuple[Target | ScanResult, ...]
    ports: tuple[int, ...]
    timeout: float
    total_probes: int


def _now_function(deps: ScanDeps) -> Callable[[], datetime]:
    return deps.now if deps.now is not None else _utc_now


def _has_targets(prepared: _Prepared) -> bool:
    return any(isinstance(item, Target) for item in prepared)


def _parse_specs(
    targets: tuple[str, ...], family: int | None
) -> tuple[tuple[str, TargetSpec], ...]:
    """Step 1: parse and de-duplicate every target before any lookup."""
    specs = parse_targets(targets)
    for label, spec in specs:
        _check_family(label, spec, family)
    return specs


def _resolve_specs(
    specs: tuple[tuple[str, TargetSpec], ...], config: ScanConfig, deps: ScanDeps
) -> tuple[_Prepared, list[ResolutionError]]:
    """Step 2: resolve each hostname once, asking for every address family.

    Raises:
        NoResolvableTargets: no target has an address.
    """
    prepared: _Prepared = []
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

    if not _has_targets(prepared):
        raise NoResolvableTargets(tuple(failures))
    return prepared, failures


def _approve(prepared: _Prepared, policy: SafetyPolicy) -> None:
    """Step 3: every answer of every target must pass, before any filtering.

    Raises:
        SafetyViolation: for the first target with a refused answer.
    """
    for item in prepared:
        if isinstance(item, Target):
            check_target(item.label, (address.ip for address in item.addresses), policy)


def _filter_family(
    prepared: _Prepared, failures: list[ResolutionError], family: int | None
) -> _Prepared:
    """Step 4: apply the -4/-6 restriction to the approved answers.

    A target left with no address becomes an unresolved placeholder in place;
    its error is appended to ``failures``.

    Raises:
        NoResolvableTargets: no target has an address in the selected family.
    """
    if family is None:
        return prepared
    family_name = _FAMILY_NAMES[family]
    filtered: _Prepared = []
    for item in prepared:
        if not isinstance(item, Target):
            filtered.append(item)
            continue
        kept = tuple(address for address in item.addresses if address.family == family)
        if kept:
            filtered.append(Target(label=item.label, addresses=kept))
        else:
            error = ResolutionError(item.label, f"{item.label} has no {family_name} addresses")
            failures.append(error)
            filtered.append(_unresolved(item.label, error))
    if not _has_targets(filtered):
        raise NoResolvableTargets(tuple(failures))
    return filtered


def _count_probes(prepared: _Prepared, ports: tuple[int, ...]) -> int:
    """The probe limit, counted on the filtered addresses.

    Raises:
        ValidationError: the scan would need more than ``MAX_TOTAL_PROBES``.
    """
    addresses = sum(len(item.addresses) for item in prepared if isinstance(item, Target))
    total_probes = addresses * len(ports)
    if total_probes > MAX_TOTAL_PROBES:
        raise ValidationError(
            f"scan would need {total_probes} probes; the maximum is {MAX_TOTAL_PROBES}"
        )
    return total_probes


def _plan_scan(request: ScanRequest, deps: ScanDeps) -> _ScanPlan:
    """Steps 1-4. Never creates a socket. The step order is a safety property.

    A Ctrl+C here is an ordinary ``KeyboardInterrupt``: nothing has been
    scanned yet, so there are no partial results to keep.
    """
    config = request.config
    started_at = _now_function(deps)()
    specs = _parse_specs(request.targets, config.family)
    prepared, failures = _resolve_specs(specs, config, deps)
    _approve(prepared, SafetyPolicy(allow_public=config.allow_public))
    prepared = _filter_family(prepared, failures, config.family)
    total_probes = _count_probes(prepared, request.ports)
    return _ScanPlan(
        started_at=started_at,
        items=tuple(prepared),
        ports=request.ports,
        timeout=config.timeout,
        total_probes=total_probes,
    )


def _execute_plan(plan: _ScanPlan, deps: ScanDeps, now: Callable[[], datetime]) -> ScanSummary:
    """Step 5: connect only to the stored addresses, in plan order.

    Completed results survive Ctrl+C.

    Raises:
        ScanInterrupted: Ctrl+C during scanning; carries the partial results.
    """
    results: list[ScanResult] = []
    try:
        for item in plan.items:
            if isinstance(item, ScanResult):
                results.append(item)
                continue
            for result in iter_scan(
                [item],
                plan.ports,
                timeout=plan.timeout,
                socket_factory=deps.socket_factory,
                clock=deps.clock,
            ):
                # One at a time, so results already made survive Ctrl+C.
                results.append(result)  # noqa: PERF402
    except KeyboardInterrupt as exc:
        partial = ScanSummary(
            started_at=plan.started_at,
            finished_at=now(),
            results=tuple(results),
            interrupted=True,
        )
        raise ScanInterrupted(partial) from exc

    return ScanSummary(started_at=plan.started_at, finished_at=now(), results=tuple(results))


def run_scan(request: ScanRequest, deps: ScanDeps | None = None) -> ScanSummary:
    """Run the full pipeline and return the results.

    Planning (validation, resolution, safety, filtering, limits) finishes
    before execution creates the first socket.

    Raises:
        ValidationError: invalid targets, family mismatch or too many probes.
        NoResolvableTargets: no target has an address to scan.
        SafetyViolation: any DNS answer of any target was refused.
        ScanInterrupted: Ctrl+C during scanning; carries the partial results.
    """
    deps = deps if deps is not None else ScanDeps()
    plan = _plan_scan(request, deps)
    return _execute_plan(plan, deps, _now_function(deps))
