"""Evidence-based TCP host discovery (``--discover``): aggregation only.

This module never creates a socket, resolves a name or sends anything. It
groups the results a scan already produced by (target, address) and counts,
for each planned address, how its planned ports ended: open, closed
(refused), filtered (timed out), error, or not tested. The classification
rules live with the evidence in ``models.HostEvidence``.

The expected work comes from the scan plan, not from the results, so an
address whose probes never ran (Ctrl+C) still gets an entry, with every
port not tested, instead of silently disappearing. Every result must belong
to the plan; anything else is a programming error and raises.

The probe limit cannot leave a host partly scanned: a scan that would need
more than ``MAX_TOTAL_PROBES`` probes is refused before any socket is
created. Banner collection never changes a port result, so it never changes
the evidence either.
"""

from collections.abc import Sequence

from netsentinel.models import HostEvidence, ScanResult, ScanStatus, Target

type _Key = tuple[str, str | None]
type _Found = dict[_Key, dict[int, ScanStatus]]


def _mismatch() -> RuntimeError:
    return RuntimeError("scan results do not match the scan plan")


def _planned(items: Sequence[Target | ScanResult]) -> tuple[set[str], _Found]:
    """The unresolved labels, and an empty result map per planned address."""
    unresolved: set[str] = set()
    found: _Found = {}
    for item in items:
        if isinstance(item, ScanResult):
            unresolved.add(item.target)
            continue
        for address in item.addresses:
            key = (item.label, address.ip_text)
            if key in found:
                raise _mismatch()
            found[key] = {}
    return unresolved, found


def _record(
    results: Sequence[ScanResult], ports: frozenset[int], unresolved: set[str], found: _Found
) -> None:
    """File each result under its planned address; refuse anything unplanned."""
    for result in results:
        if result.status is ScanStatus.UNRESOLVED:
            if result.target not in unresolved or result.address is not None:
                raise _mismatch()
            continue
        statuses = found.get((result.target, result.address))
        if statuses is None or result.port not in ports or result.port in statuses:
            raise _mismatch()
        statuses[result.port] = result.status


def _evidence(
    label: str, address: str, planned: int, statuses: dict[int, ScanStatus]
) -> HostEvidence:
    values = list(statuses.values())
    return HostEvidence(
        target=label,
        address=address,
        ports_planned=planned,
        open_ports=tuple(
            sorted(port for port, status in statuses.items() if status is ScanStatus.OPEN)
        ),
        closed=values.count(ScanStatus.CLOSED),
        filtered=values.count(ScanStatus.FILTERED),
        errors=values.count(ScanStatus.ERROR),
        not_tested=planned - len(statuses),
    )


def build_host_evidence(
    items: Sequence[Target | ScanResult],
    ports: Sequence[int],
    results: Sequence[ScanResult],
    *,
    complete: bool,
) -> tuple[HostEvidence, ...]:
    """Return the TCP evidence of every planned address, in plan order.

    ``items`` are the plan's targets and unresolved placeholders, ``ports``
    its ports and ``results`` the scan's results. ``complete`` means every
    planned probe ran (the port scan was not interrupted), so every planned
    port of every address must have exactly one result.

    Raises:
        ValueError: ``ports`` is empty or has duplicates.
        RuntimeError: a result is not part of the plan, is duplicated, or is
            missing although ``complete`` is set.
    """
    planned_ports = frozenset(ports)
    if not planned_ports or len(planned_ports) != len(ports):
        raise ValueError("ports must be non-empty and unique")
    planned = len(planned_ports)
    unresolved, found = _planned(items)
    _record(results, planned_ports, unresolved, found)
    evidence: list[HostEvidence] = []
    for item in items:
        if isinstance(item, ScanResult):
            evidence.append(
                HostEvidence(item.target, None, ports_planned=planned, not_tested=planned)
            )
            continue
        for address in item.addresses:
            statuses = found[(item.label, address.ip_text)]
            if complete and len(statuses) != planned:
                raise _mismatch()
            evidence.append(_evidence(item.label, address.ip_text, planned, statuses))
    return tuple(evidence)
