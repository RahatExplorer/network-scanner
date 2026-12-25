"""The scan pipeline: validate, resolve, check safety, filter, scan.

Order is a security property:

1. Every target is parsed (and de-duplicated) before any DNS lookup. The
   unique addresses of all ranges and literals are counted without
   expanding anything and checked against the probe limit; only then are
   any ranges expanded (in input order, ascending within a range, first
   label wins).
2. Every hostname is resolved exactly once, for both IPv4 and IPv6. Ranges
   are never resolved.
3. Every DNS answer of every target, and every address of every range
   (including skipped network and broadcast addresses), passes the safety
   policy before any connection is attempted, and before any -4/-6
   filtering, so an unsafe answer in the other family still refuses the
   whole invocation.
4. The scanner connects only to the stored resolved socket addresses. Every
   socket is created through one start gate per scan, in plan order and at
   most ``config.rate`` creations per second (the first one at once). With
   ``config.workers`` above 1, up to that many probes run at once in worker
   threads (``_dispatch``); results stay in plan order. One worker scans in
   the calling thread and starts no thread.

``run_scan`` runs two private stages: ``_plan_scan`` (steps 1-3 plus the
-4/-6 filter and the probe limit; it never creates a socket) builds an
immutable ``_ScanPlan``, and ``_execute_plan`` scans exactly what the plan
holds (step 4).

After probing, every OPEN result gets the conventional service name for its
port number from ``known_ports`` (``_name_services``), including the results
of an interrupted scan. This is a lookup only: it creates no socket and
never changes a result's status or any other field.

With ``config.banner`` (``--banner``), a final step follows a scan that
finished: banner collection (``_collect_banners``). Each OPEN result gets one
new connection, to the resolved socket address stored in the plan, that only
reads what the service sends (see ``_banner``). Reads run one at a time in
the calling thread, through the scan's start gate (so the rate limit
continues without a gap or a burst), and only while the scan's connection
budget lasts: probes and banner connections together never exceed
``MAX_TOTAL_PROBES``. OPEN results beyond the budget are marked SKIPPED.
Banner collection never changes a result's status or any other field. If
the scan itself is interrupted, no banner is read and every OPEN result is
marked INTERRUPTED. If banner collection is interrupted, every port result
and every banner read so far is kept, and the rest are marked INTERRUPTED.
Without ``config.banner`` none of this runs.

A scan profile (``ScanRequest.profile``) only names where the ports came
from. The request carries the profile's ports like any other ports, so they
pass the same checks and limits; the request is refused unless its ports are
exactly the profile's ports, so a report never names a profile it did not use.

Host discovery (``ScanRequest.discover``) adds no network activity at all.
After the scan (finished or interrupted), ``discovery.build_host_evidence``
groups the results already collected by planned address and the summary
gets the host-level evidence (``ScanSummary.hosts``). Without it, nothing
changes.
"""

import dataclasses
import ipaddress
import logging
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from netsentinel._banner import grab_banner
from netsentinel._dispatch import Notice, run_concurrent
from netsentinel._ratelimit import _Pacer, _StartGate, new_gate
from netsentinel.config import (
    DEFAULT_RATE,
    DEFAULT_WORKERS,
    MAX_PORTS,
    MAX_TOTAL_PROBES,
    ScanConfig,
)
from netsentinel.discovery import build_host_evidence
from netsentinel.errors import (
    NoResolvableTargets,
    PortSpecError,
    ProfileError,
    ResolutionError,
    TargetSpecError,
    ValidationError,
)
from netsentinel.known_ports import conventional_service
from netsentinel.models import (
    BannerInfo,
    BannerStatus,
    ErrorInfo,
    HostName,
    IPAddress,
    ResolvedAddress,
    ScanResult,
    ScanStatus,
    ScanSummary,
    SkippedAddress,
    Target,
    TargetSpec,
)
from netsentinel.profiles import profile_ports
from netsentinel.resolver import GetAddrInfo, resolve, resolve_literal
from netsentinel.safety import SafetyPolicy, check_target
from netsentinel.scanner import Clock, SocketFactory, iter_scan
from netsentinel.validator import (
    count_unique_addresses,
    expand_network,
    parse_port,
    parse_targets,
    plain_address,
    skipped_addresses,
)

_log = logging.getLogger(__name__)

_FAMILY_NAMES: dict[int, str] = {socket.AF_INET: "IPv4", socket.AF_INET6: "IPv6"}


@dataclass(frozen=True, slots=True)
class ScanRequest:
    """What to scan. Targets are raw user text; ports are already parsed.

    ``profile`` is the name of the built-in profile the ports came from, or
    ``None`` when they were given explicitly (``-p``). With a profile, the
    ports must be exactly that profile's ports.

    ``discover`` asks for host-level TCP evidence in the summary; it changes
    nothing about what is scanned.
    """

    targets: tuple[str, ...]
    ports: tuple[int, ...]
    config: ScanConfig = field(default_factory=ScanConfig)
    profile: str | None = None
    discover: bool = False

    def __post_init__(self) -> None:
        if type(self.discover) is not bool:
            raise TypeError("discover must be a bool")
        if not self.ports:
            raise PortSpecError("at least one port is required")
        if len(self.ports) > MAX_PORTS:
            raise PortSpecError(f"too many ports (maximum {MAX_PORTS})")
        for port in self.ports:
            if type(port) is not int:
                raise PortSpecError("ports must be integers")
            parse_port(port)
        object.__setattr__(self, "ports", tuple(sorted(set(self.ports))))
        if self.profile is not None and self.ports != profile_ports(self.profile):
            raise ProfileError(f"the ports are not the ports of scan profile {self.profile}")


@dataclass(frozen=True, slots=True)
class ScanDeps:
    """Replaceable dependencies. ``None`` means the real implementation.

    ``clock`` times each probe for ``elapsed_ms``; with more than one worker
    it is called from several threads at once and must be thread-safe. With
    banner collection it is also the monotonic clock for each banner read's
    deadline.
    ``pacer`` is the rate limiter's separate time source (``monotonic``,
    ``sleep`` and ``wait``); it is private to NetSentinel and meant for
    tests, and must suit the worker count. Waiting for the rate limit is
    never part of ``elapsed_ms``.

    ``notice`` receives progress messages that the caller may show, such as
    "waiting for running probes" after Ctrl+C with several workers. It is
    only called from the thread that called ``run_scan``. Without it nothing
    is reported.
    """

    getaddrinfo: GetAddrInfo | None = None
    socket_factory: SocketFactory | None = None
    clock: Clock | None = None
    now: Callable[[], datetime] | None = None
    pacer: _Pacer | None = None
    notice: Notice | None = None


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
    if isinstance(spec, HostName):
        return
    if isinstance(spec, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        version, kind = spec.version, "range"
    else:
        # IPv4-mapped addresses are scanned over IPv4; see resolver.resolve_literal.
        version, kind = plain_address(spec).version, "address"
    if family == socket.AF_INET and version == 6:
        raise TargetSpecError(f"{label} is an IPv6 {kind} but -4 was given")
    if family == socket.AF_INET6 and version == 4:
        raise TargetSpecError(f"{label} is an IPv4 {kind} but -6 was given")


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

    By the time a plan exists every DNS answer of every target and every
    address of every CIDR range has passed the safety policy, the -4/-6
    restriction has been applied and the probe limit has been checked.
    ``skipped`` lists the network and broadcast addresses left out of IPv4
    ranges, for reporting only. ``_execute_plan`` only connects to the stored socket
    addresses; it never resolves, re-checks or widens anything.
    """

    started_at: datetime
    items: tuple[Target | ScanResult, ...]
    ports: tuple[int, ...]
    timeout: float
    total_probes: int
    skipped: tuple[SkippedAddress, ...] = ()
    rate: float = DEFAULT_RATE
    workers: int = DEFAULT_WORKERS
    banner: bool = False
    profile: str | None = None
    discover: bool = False


_NETWORK_TYPES = (ipaddress.IPv4Network, ipaddress.IPv6Network)


@dataclass(frozen=True, slots=True)
class _Entry:
    """One parsed target after range expansion, in input order.

    For a CIDR range, ``addresses`` holds what it scans (after skipped
    addresses and addresses already taken by an earlier target are removed;
    it may be empty) and ``candidates`` holds every address of the range,
    all of which the safety policy must pass.
    """

    label: str
    spec: TargetSpec
    addresses: tuple[IPAddress, ...] = ()
    candidates: tuple[IPAddress, ...] = ()


type _SafetyChecks = list[tuple[str, tuple[IPAddress, ...]]]
"""(label, addresses) for every target with addresses, in input order."""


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


def _check_fixed_probes(specs: tuple[tuple[str, TargetSpec], ...], ports: tuple[int, ...]) -> None:
    """The probe limit for literal addresses and CIDR ranges, before expansion.

    Their unique addresses are counted arithmetically, so an oversized
    request is refused before any range is expanded and before any lookup.

    Raises:
        ValidationError: the scan would need more than ``MAX_TOTAL_PROBES``.
    """
    fixed = [spec for _label, spec in specs if not isinstance(spec, HostName)]
    probes = count_unique_addresses(fixed) * len(ports)
    if probes > MAX_TOTAL_PROBES:
        at_least = "at least " if len(fixed) < len(specs) else ""
        raise ValidationError(
            f"scan would need {at_least}{probes} probes; the maximum is {MAX_TOTAL_PROBES}"
        )


def _expand_specs(
    specs: tuple[tuple[str, TargetSpec], ...], ports: tuple[int, ...]
) -> tuple[tuple[_Entry, ...], tuple[SkippedAddress, ...]]:
    """Step 1, continued: check the limit, then expand CIDR ranges in input order.

    The limit is checked first for every scan, so literal addresses and
    ranges that alone need too many probes are refused before any lookup.
    Without ranges the targets then pass through unchanged. With ranges, an
    address already taken by an earlier literal or range is not scanned
    again (the first label wins); hostnames are never merged with them.
    """
    _check_fixed_probes(specs, ports)
    if not any(isinstance(spec, _NETWORK_TYPES) for _label, spec in specs):
        return tuple(_Entry(label, spec) for label, spec in specs), ()
    seen: set[IPAddress] = set()
    entries: list[_Entry] = []
    skipped: list[SkippedAddress] = []
    for label, spec in specs:
        if isinstance(spec, HostName):
            entries.append(_Entry(label, spec))
        elif isinstance(spec, _NETWORK_TYPES):
            kept = tuple(ip for ip in expand_network(spec) if ip not in seen)
            seen.update(kept)
            skipped.extend(
                SkippedAddress(target=label, address=str(ip), reason=reason)
                for ip, reason in zip(
                    skipped_addresses(spec), ("network", "broadcast"), strict=False
                )
            )
            if not kept:
                _log.debug("%s adds no addresses not already given", label)
            entries.append(_Entry(label, spec, addresses=kept, candidates=tuple(spec)))
        elif plain_address(spec) in seen:
            _log.debug("%s is already covered by an earlier range", label)
        else:
            seen.add(plain_address(spec))
            entries.append(_Entry(label, spec))
    return tuple(entries), tuple(skipped)


def _resolve_specs(
    entries: tuple[_Entry, ...], config: ScanConfig, deps: ScanDeps
) -> tuple[_Prepared, list[ResolutionError], _SafetyChecks]:
    """Step 2: resolve each hostname once, asking for every address family.

    CIDR ranges and literal addresses are never resolved. Also returns what
    the safety policy must check: every answer of every resolved target and
    every address of every range, even a range with nothing left to scan.

    Raises:
        NoResolvableTargets: no target has an address.
    """
    prepared: _Prepared = []
    failures: list[ResolutionError] = []
    checks: _SafetyChecks = []
    for entry in entries:
        label, spec = entry.label, entry.spec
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
        elif isinstance(spec, _NETWORK_TYPES):
            checks.append((label, entry.candidates))
            if entry.addresses:
                prepared.append(
                    Target(label=label, addresses=tuple(map(resolve_literal, entry.addresses)))
                )
            continue
        else:
            addresses = (resolve_literal(spec),)
        prepared.append(Target(label=label, addresses=addresses))
        checks.append((label, tuple(address.ip for address in addresses)))

    if not _has_targets(prepared):
        raise NoResolvableTargets(tuple(failures))
    return prepared, failures, checks


def _approve(checks: _SafetyChecks, policy: SafetyPolicy) -> None:
    """Step 3: every answer of every target must pass, before any filtering.

    A CIDR range is checked as one target with every address in it,
    including its skipped network and broadcast addresses.

    Raises:
        SafetyViolation: for the first target with a refused answer.
    """
    for label, addresses in checks:
        check_target(label, addresses, policy)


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
    entries, skipped = _expand_specs(specs, request.ports)
    prepared, failures, checks = _resolve_specs(entries, config, deps)
    _approve(checks, SafetyPolicy(allow_public=config.allow_public))
    prepared = _filter_family(prepared, failures, config.family)
    total_probes = _count_probes(prepared, request.ports)
    return _ScanPlan(
        started_at=started_at,
        items=tuple(prepared),
        ports=request.ports,
        timeout=config.timeout,
        total_probes=total_probes,
        skipped=skipped,
        rate=config.rate,
        workers=config.workers,
        banner=config.banner,
        profile=request.profile,
        discover=request.discover,
    )


def _name_services(results: Sequence[ScanResult]) -> tuple[ScanResult, ...]:
    """Add the conventional service name to each OPEN result.

    Only OPEN results with a port are looked up; every other result, and
    every field other than ``service``, is returned unchanged, in order.
    """
    return tuple(
        dataclasses.replace(result, service=conventional_service(result.port))
        if result.status is ScanStatus.OPEN and result.port is not None
        else result
        for result in results
    )


def _execute_plan(plan: _ScanPlan, deps: ScanDeps, now: Callable[[], datetime]) -> ScanSummary:
    """Step 5: connect only to the stored addresses, in plan order.

    One start gate paces every socket creation of the scan. Completed results
    survive Ctrl+C; the gate is cancelled first, so no further socket can be
    created.

    Raises:
        ScanInterrupted: Ctrl+C during scanning; carries the partial results.
    """
    gate = new_gate(plan.rate, deps.pacer, plan.workers)
    if plan.workers > 1:
        return _execute_concurrently(plan, deps, now, gate)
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
                gate=gate,
            ):
                # One at a time, so results already made survive Ctrl+C.
                results.append(result)  # noqa: PERF402
    except KeyboardInterrupt as exc:
        gate.cancel()
        partial = ScanSummary(
            started_at=plan.started_at,
            finished_at=now(),
            results=_banners_interrupted(plan, _name_services(results)),
            interrupted=True,
            skipped=plan.skipped,
            profile=plan.profile,
        )
        raise ScanInterrupted(partial) from exc

    return _finish(plan, deps, now, gate, _name_services(results))


def _execute_concurrently(
    plan: _ScanPlan, deps: ScanDeps, now: Callable[[], datetime], gate: _StartGate
) -> ScanSummary:
    """Step 5 with several workers; see ``_dispatch`` for the guarantees.

    ``finished_at`` is read only after every worker thread has finished.

    Raises:
        ScanInterrupted: Ctrl+C during scanning; carries every completed
            result in plan order, and each placeholder whose earlier probes
            all completed.
    """
    outcome = run_concurrent(
        plan.items,
        plan.ports,
        workers=plan.workers,
        timeout=plan.timeout,
        gate=gate,
        socket_factory=deps.socket_factory,
        clock=deps.clock,
        notice=deps.notice,
    )
    results = _name_services(outcome.results)
    if outcome.interrupt is not None:
        summary = ScanSummary(
            started_at=plan.started_at,
            finished_at=now(),
            results=_banners_interrupted(plan, results),
            interrupted=True,
            skipped=plan.skipped,
            profile=plan.profile,
        )
        raise ScanInterrupted(summary) from outcome.interrupt
    return _finish(plan, deps, now, gate, results)


def _finish(
    plan: _ScanPlan,
    deps: ScanDeps,
    now: Callable[[], datetime],
    gate: _StartGate,
    results: tuple[ScanResult, ...],
) -> ScanSummary:
    """Build the summary of a scan that finished, collecting banners first
    if they were requested. ``finished_at`` is read after the last banner.

    Raises:
        ScanInterrupted: Ctrl+C during banner collection.
    """
    if plan.banner:
        results = _collect_banners(plan, results, deps, gate, now)
    return ScanSummary(
        started_at=plan.started_at,
        finished_at=now(),
        results=results,
        skipped=plan.skipped,
        profile=plan.profile,
    )


def _is_banner_candidate(result: ScanResult) -> bool:
    return result.status is ScanStatus.OPEN and result.port is not None


def _with_banner(result: ScanResult, status: BannerStatus) -> ScanResult:
    return dataclasses.replace(result, banner=BannerInfo(status))


def _banners_interrupted(
    plan: _ScanPlan, results: tuple[ScanResult, ...]
) -> tuple[ScanResult, ...]:
    """The scan was interrupted: with ``--banner``, mark OPEN results
    INTERRUPTED, because their banners were requested but never read."""
    if not plan.banner:
        return results
    return tuple(
        _with_banner(result, BannerStatus.INTERRUPTED) if _is_banner_candidate(result) else result
        for result in results
    )


def _planned_addresses(
    plan: _ScanPlan, results: tuple[ScanResult, ...]
) -> list[ResolvedAddress | None]:
    """The planned resolved address behind each result of a finished scan.

    A finished scan has exactly one result per plan entry, in plan order: the
    placeholder itself for an unresolved target, then one result per address
    and port. Each result is checked against its entry, so a banner
    connection can only ever go to an address the plan approved.

    Raises:
        RuntimeError: the results do not match the plan.
    """
    expected: list[ScanResult | tuple[str, ResolvedAddress, int]] = []
    for item in plan.items:
        if isinstance(item, ScanResult):
            expected.append(item)
            continue
        expected.extend(
            (item.label, address, port) for address in item.addresses for port in plan.ports
        )
    if len(expected) != len(results):
        raise RuntimeError("scan results do not match the scan plan")
    addresses: list[ResolvedAddress | None] = []
    for entry, result in zip(expected, results, strict=True):
        if isinstance(entry, ScanResult):
            if result != entry:
                raise RuntimeError("scan results do not match the scan plan")
            addresses.append(None)
            continue
        label, address, port = entry
        if (result.target, result.address, result.port) != (label, address.ip_text, port):
            raise RuntimeError("scan results do not match the scan plan")
        addresses.append(address)
    return addresses


def _notify(deps: ScanDeps, message: str) -> None:
    if deps.notice is not None:
        deps.notice(message)


def _collect_banners(
    plan: _ScanPlan,
    results: tuple[ScanResult, ...],
    deps: ScanDeps,
    gate: _StartGate,
    now: Callable[[], datetime],
) -> tuple[ScanResult, ...]:
    """Step 6: read the banner of each OPEN result, one at a time.

    Only the planned addresses are connected to, through ``gate``, and only
    as many as the connection budget left after the scan allows; the rest
    are marked SKIPPED. Nothing read is logged.

    Raises:
        ScanInterrupted: Ctrl+C; carries every port result, every banner
            read so far, and INTERRUPTED for the rest.
        RuntimeError: the results do not match the plan, or the gate was
            cancelled before a read could start.
    """
    rows = list(results)
    addresses = _planned_addresses(plan, results)
    eligible = [
        index
        for index, result in enumerate(rows)
        if _is_banner_candidate(result) and addresses[index] is not None
    ]
    allowance = max(0, MAX_TOTAL_PROBES - plan.total_probes)
    to_read, over_budget = eligible[:allowance], eligible[allowance:]
    for index in over_budget:
        rows[index] = _with_banner(rows[index], BannerStatus.SKIPPED)
    done = 0
    try:
        if over_budget:
            _notify(
                deps,
                f"banner collection skipped for {len(over_budget)} open port(s): "
                f"the limit of {MAX_TOTAL_PROBES} connections per run was reached",
            )
        if to_read:
            _notify(deps, f"collecting banners from {len(to_read)} open port(s), one at a time")
        for index in to_read:
            address = addresses[index]
            port = rows[index].port
            assert address is not None  # noqa: S101 - eligible rows have both
            assert port is not None  # noqa: S101
            info = grab_banner(
                address,
                port,
                timeout=plan.timeout,
                gate=gate,
                socket_factory=deps.socket_factory,
                clock=deps.clock,
            )
            if info is None:
                raise RuntimeError("the start gate was cancelled during banner collection")
            rows[index] = dataclasses.replace(rows[index], banner=info)
            done += 1
    except KeyboardInterrupt as exc:
        gate.cancel()
        for index in to_read[done:]:
            rows[index] = _with_banner(rows[index], BannerStatus.INTERRUPTED)
        summary = ScanSummary(
            started_at=plan.started_at,
            finished_at=now(),
            results=tuple(rows),
            interrupted=True,
            skipped=plan.skipped,
            banner_interrupted=True,
            profile=plan.profile,
        )
        raise ScanInterrupted(summary) from exc
    _log.debug(
        "banner collection: %d read, %d skipped for the connection limit",
        len(to_read),
        len(over_budget),
    )
    return tuple(rows)


def run_scan(request: ScanRequest, deps: ScanDeps | None = None) -> ScanSummary:
    """Run the full pipeline and return the results.

    Planning (validation, resolution, safety, filtering, limits) finishes
    before execution creates the first socket.

    Raises:
        ValidationError: invalid targets, family mismatch or too many probes.
        NoResolvableTargets: no target has an address to scan.
        SafetyViolation: any DNS answer of any target, or any address of any
            CIDR range, was refused.
        ScanInterrupted: Ctrl+C during scanning; carries the partial results.
    """
    deps = deps if deps is not None else ScanDeps()
    plan = _plan_scan(request, deps)
    try:
        summary = _execute_plan(plan, deps, _now_function(deps))
    except ScanInterrupted as interrupted:
        interrupted.summary = _with_hosts(plan, interrupted.summary)
        raise
    return _with_hosts(plan, summary)


def _with_hosts(plan: _ScanPlan, summary: ScanSummary) -> ScanSummary:
    """Add the host-level evidence if host discovery was requested.

    Pure aggregation of ``summary.results`` against the plan: no socket,
    no lookup. The port results are complete unless the port scan itself
    was interrupted (an interrupted banner collection leaves them complete).
    """
    if not plan.discover:
        return summary
    complete = not summary.interrupted or summary.banner_interrupted
    hosts = build_host_evidence(plan.items, plan.ports, summary.results, complete=complete)
    return dataclasses.replace(summary, hosts=hosts)
