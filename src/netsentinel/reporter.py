"""Pure report formatting.

Functions return strings or write to a stream supplied by the caller; nothing
here prints or opens files. All output is ASCII, so it cannot fail on a legacy
Windows code page or when redirected.

A CSV report is rendered completely, every value checked, before anything is
returned: a value that cannot be written safely raises ``ReportError`` and no
partial report exists.

Banners are untrusted bytes from the network. Every format shows them only
through the same escaping (``models.escape_bytes``): printable ASCII stays,
``\\`` is doubled and every other byte becomes an escape such as ``\\x1b``,
``\\r`` or ``\\n``, so no control character from a banner reaches a terminal,
a JSON consumer or a spreadsheet. CSV cells also get the formula guard.

The scan profile is the same in every format: the text report has a
``Profile:`` line, JSON a top-level ``scan_profile`` and CSV a ``scan_profile``
column. Without a profile the text report has no such line, JSON has
``null`` and the CSV cell is empty. Only built-in profile names are accepted.

Host discovery (``summary.hosts``) is reported only when it was requested:
the text report gets a "Host discovery" section with each address's
classification, evidence and limitations, JSON a top-level
``host_discovery`` object (added after every other key), and CSV a final
``host_classification`` column holding the classification of each row's
target and address. Without it every format is exactly as before.

Each error also has a category (``models.ErrorCategory``), derived from its
recorded codes or type, never from the message text. JSON error objects end
with ``category``, a top-level ``error_counts`` counts the categories of
port errors, failed lookups and banner errors separately, and CSV has
``error_category`` and ``banner_error_category`` columns. The text report
gets an "Errors by cause" section only when there are errors. JSON also has
``banner_interrupted``, which the text report shows as its own
"INTERRUPTED" line.
"""

import csv
import io
import json
import math
from typing import TextIO

from netsentinel import __version__
from netsentinel.errors import ReportError
from netsentinel.models import (
    RESOLUTION_ERROR_CATEGORIES,
    SERVICE_BASIS_PORT,
    SOCKET_ERROR_CATEGORIES,
    BannerInfo,
    BannerStatus,
    ErrorCategory,
    ErrorInfo,
    HostClassification,
    HostEvidence,
    ScanResult,
    ScanStatus,
    ScanSummary,
    escape_bytes,
    socket_error_category,
)
from netsentinel.profiles import PROFILES

SCHEMA_VERSION = 1
FORMATS = ("text", "json", "csv")

CSV_COLUMNS = (
    "target",
    "address",
    "port",
    "status",
    "elapsed_ms",
    "error_type",
    "error_message",
    "errno",
    "winerror",
    "service",
    "service_basis",
    "banner_status",
    "banner",
    "banner_bytes",
    "banner_truncated",
    "banner_error_type",
    "banner_error_message",
    "scan_profile",
    "error_category",
    "banner_error_category",
)
# The CSV columns with host discovery: one more, last.
DISCOVERY_CSV_COLUMNS = (*CSV_COLUMNS, "host_classification")
# A text cell whose first character (after leading spaces) is one of these
# could be read as a formula by a spreadsheet. Tab, CR and LF cannot survive
# sanitize_ascii; they are listed so the guard does not depend on that.
_FORMULA_TRIGGERS = frozenset("=+-@\t\r\n")
_MIN_PORT = 1
_MAX_PORT = 65535

_HEADERS = ("TARGET", "ADDRESS", "PORT", "STATUS", "SERVICE", "DETAIL")

SERVICE_NOTE = (
    "Service names are inferred from the port number only; "
    "the application on the port was not verified."
)

INTERRUPTED_LINE = "INTERRUPTED: partial results; the scan did not finish"
BANNER_INTERRUPTED_LINE = (
    "INTERRUPTED: banner collection did not finish; the port results are complete"
)
BANNER_HEADING = "Banners (data each service sent after a new connection; not verified):"
# The text report shows at most this many bytes of each banner.
TEXT_BANNER_LIMIT = 100
BANNER_CUT_NOTE = (
    f"Banners longer than {TEXT_BANNER_LIMIT} bytes are shortened here; "
    "the JSON and CSV reports have them in full."
)
DISCOVERY_HEADING = "Host discovery (from the TCP results above; no other probes were sent):"
_DISCOVERY_HEADERS = ("TARGET", "ADDRESS", "CLASSIFICATION", "EVIDENCE")
DISCOVERY_NOTES = (
    "tcp_responsive: a TCP connection was accepted on at least one tested port.",
    "tcp_response_observed: a tested port refused the connection; none accepted it.",
    "no_response_observed: every tested port timed out.",
    "inconclusive: no response was seen, and errors, untested ports or a",
    "  failed lookup leave the evidence incomplete.",
    "TCP silence does not prove a host is offline or absent: a firewall can drop",
    "the probes, and the ports tested may simply be unused. A response may come",
    "from a firewall, proxy or other middlebox rather than the host itself.",
)

ERROR_HEADING = "Errors by cause (from the error codes; JSON and CSV have the raw details):"
# Where an error happened: its key in JSON ``error_counts``, its text label
# and the categories it can have, in report order.
ERROR_SOURCES = (
    ("port", "Port probes", SOCKET_ERROR_CATEGORIES),
    ("resolution", "Name lookups", RESOLUTION_ERROR_CATEGORIES),
    ("banner", "Banner reads", SOCKET_ERROR_CATEGORIES),
)
# One fixed explanation per category. They describe what was observed and
# never claim that a host is down.
ERROR_EXPLANATIONS: dict[ErrorCategory, tuple[str, ...]] = {
    ErrorCategory.RESOLUTION_FAILED: (
        "resolution_failed: the target gave no usable address; no port was tested.",
    ),
    ErrorCategory.RESOLUTION_TIMEOUT: (
        "resolution_timeout: the lookup did not finish in time; no port was tested.",
    ),
    ErrorCategory.RESOLUTION_CAPACITY: (
        "resolution_capacity: earlier lookups were still running, so this one was",
        "  not started; no port was tested.",
    ),
    ErrorCategory.PERMISSION_DENIED: (
        "permission_denied: this computer refused the attempt (for example a local",
        "  firewall or policy); it says nothing about the target.",
    ),
    ErrorCategory.LOCAL_RESOURCES: (
        "local_resources: this computer ran out of sockets, buffers or memory; it",
        "  says nothing about the target.",
    ),
    ErrorCategory.ADDRESS_UNAVAILABLE: (
        "address_unavailable: this computer could not use the address or its family",
        "  (for example no IPv6 connectivity); it says nothing about the target.",
    ),
    ErrorCategory.HOST_UNREACHABLE: (
        "host_unreachable: the host was reported unreachable, possibly by a router",
        "  or firewall on the way; this does not prove the host is down.",
    ),
    ErrorCategory.NETWORK_UNREACHABLE: (
        "network_unreachable: no route to the network was available, or a local",
        "  network was down; this does not prove the host is down.",
    ),
    ErrorCategory.CONNECTION_REFUSED: (
        "connection_refused: a connection was refused (for a banner read: the port",
        "  accepted the scan's connection but refused the later one).",
    ),
    ErrorCategory.CONNECTION_RESET: (
        "connection_reset: the connection was reset or aborted, by the peer or by",
        "  something on the way.",
    ),
    ErrorCategory.OTHER: (
        "other: the error codes are missing, not recognised or contradictory; see",
        "  the raw message and codes.",
    ),
}


def sanitize_ascii(text: str) -> str:
    """Return ``text`` with every non-printable or non-ASCII character escaped.

    Backslashes are doubled so an escape in the output is never ambiguous.
    """
    parts: list[str] = []
    for char in text:
        if char == "\\":
            parts.append("\\\\")
        elif " " <= char <= "~":
            parts.append(char)
        else:
            parts.append(char.encode("unicode_escape").decode("ascii"))
    return "".join(parts)


def _detail(result: ScanResult) -> str:
    if result.error is None:
        return ""
    codes = []
    if result.error.errno is not None:
        codes.append(f"errno {result.error.errno}")
    if result.error.winerror is not None:
        codes.append(f"winerror {result.error.winerror}")
    suffix = f" [{', '.join(codes)}]" if codes else ""
    return sanitize_ascii(f"{result.error.message}{suffix}")


def _profile(summary: ScanSummary) -> str | None:
    """The summary's profile name, checked: ``None`` or a built-in name."""
    name = summary.profile
    if name is not None and (type(name) is not str or name not in PROFILES):
        raise ReportError("cannot write report: unknown scan profile")
    return name


def _hosts(summary: ScanSummary) -> tuple[HostEvidence, ...] | None:
    """The summary's host evidence, checked: ``None`` or a tuple of evidence."""
    hosts = summary.hosts
    if hosts is None:
        return None
    if type(hosts) is not tuple or any(type(host) is not HostEvidence for host in hosts):
        raise ReportError("cannot write report: host discovery data is not valid")
    return hosts


def _evidence_text(host: HostEvidence) -> str:
    """One host's evidence in words, e.g. ``1 open (22), 19 closed; 20/20 ports tested``."""
    if host.address is None:
        return "target not resolved; no port tested"
    parts = []
    if host.open_ports:
        shown = ", ".join(map(str, host.open_ports[:5]))
        more = ", ..." if len(host.open_ports) > 5 else ""
        parts.append(f"{len(host.open_ports)} open ({shown}{more})")
    for count, label in (
        (host.closed, "closed"),
        (host.filtered, "filtered"),
        (host.errors, "error"),
        (host.not_tested, "not tested"),
    ):
        if count:
            parts.append(f"{count} {label}")
    text = f"{', '.join(parts)}; {host.ports_tested}/{host.ports_planned} ports tested"
    if host.gaps:
        text += f"; incomplete: {', '.join(map(str, host.gaps))}"
    return text


def _discovery_lines(hosts: tuple[HostEvidence, ...]) -> list[str]:
    """The text report's host discovery section."""
    rows = [
        (
            sanitize_ascii(host.target),
            sanitize_ascii(host.address or "-"),
            str(host.classification),
            _evidence_text(host),
        )
        for host in hosts
    ]
    widths = [
        max([len(_DISCOVERY_HEADERS[column]), *(len(row[column]) for row in rows)])
        for column in range(len(_DISCOVERY_HEADERS) - 1)
    ]

    def render(cells: tuple[str, ...]) -> str:
        padded = [cell.ljust(width) for cell, width in zip(cells, widths, strict=False)]
        return "  ".join([*padded, cells[-1]]).rstrip()

    counts = dict.fromkeys(HostClassification, 0)
    for host in hosts:
        counts[host.classification] += 1
    lines = ["", DISCOVERY_HEADING, render(_DISCOVERY_HEADERS)]
    lines.extend(render(row) for row in rows)
    lines.append(
        "Hosts: "
        + ", ".join(f"{counts[kind]} {kind}" for kind in HostClassification)
        + f" ({len(hosts)} addresses)"
    )
    lines.extend(DISCOVERY_NOTES)
    return lines


def error_counts(summary: ScanSummary) -> dict[str, dict[ErrorCategory, int]]:
    """Count error categories by where the error happened.

    ``port`` counts ERROR results and ``resolution`` UNRESOLVED results, so
    their totals equal those status counts; ``banner`` counts banner errors,
    which only OPEN results can have. No error is counted twice.
    """
    counts = {key: dict.fromkeys(kinds, 0) for key, _label, kinds in ERROR_SOURCES}
    for result in summary.results:
        category = result.error_category
        if result.status is ScanStatus.ERROR and category is not None:
            counts["port"][category] += 1
        elif result.status is ScanStatus.UNRESOLVED and category is not None:
            counts["resolution"][category] += 1
        banner = result.banner
        if banner is not None and banner.error is not None:
            counts["banner"][socket_error_category(banner.error)] += 1
    return counts


def _error_lines(summary: ScanSummary) -> list[str]:
    """The text report's error section, or nothing if there were no errors."""
    counts = error_counts(summary)
    lines: list[str] = []
    seen: set[ErrorCategory] = set()
    for key, label, kinds in ERROR_SOURCES:
        present = [kind for kind in kinds if counts[key][kind]]
        if present:
            lines.append(
                f"  {label}: " + ", ".join(f"{counts[key][kind]} {kind}" for kind in present)
            )
            seen.update(present)
    if not lines:
        return []
    notes = [line for kind in ErrorCategory if kind in seen for line in ERROR_EXPLANATIONS[kind]]
    return ["", ERROR_HEADING, *lines, *notes]


def format_text(summary: ScanSummary, *, show_closed: bool = False) -> str:
    """Render a human-readable table. Closed ports are hidden unless requested."""
    profile = _profile(summary)
    hosts = _hosts(summary)
    shown = [
        result
        for result in summary.results
        if show_closed or result.status is not ScanStatus.CLOSED
    ]
    rows = [
        (
            sanitize_ascii(result.target),
            sanitize_ascii(result.address or "-"),
            "-" if result.port is None else str(result.port),
            str(result.status),
            sanitize_ascii(result.service or ""),
            _detail(result),
        )
        for result in shown
    ]
    lines = [
        f"NetSentinel {__version__} - TCP connect scan",
        f"Started:  {summary.started_at.isoformat()}",
        f"Finished: {summary.finished_at.isoformat()}",
    ]
    if profile is not None:
        lines.append(f"Profile:  {profile} ({len(PROFILES[profile].ports)} built-in ports)")
    if summary.interrupted:
        lines.append(BANNER_INTERRUPTED_LINE if summary.banner_interrupted else INTERRUPTED_LINE)
    lines.append("")
    if rows:
        widths = [
            max(len(_HEADERS[column]), *(len(row[column]) for row in rows))
            for column in range(len(_HEADERS) - 1)
        ]

        def render(cells: tuple[str, ...]) -> str:
            padded = [cell.ljust(width) for cell, width in zip(cells, widths, strict=False)]
            return "  ".join([*padded, cells[-1]]).rstrip()

        lines.append(render(_HEADERS))
        lines.extend(render(row) for row in rows)
    else:
        lines.append("No results to show.")

    counts = summary.counts()
    lines.append("")
    lines.append(
        "Summary: "
        + ", ".join(f"{counts[status]} {status}" for status in ScanStatus)
        + f" ({len(summary.results)} results)"
    )
    hidden = counts[ScanStatus.CLOSED] if not show_closed else 0
    if hidden:
        lines.append(f"Not shown: {hidden} closed (use --show-closed to list them)")
    if any(result.service is not None for result in shown):
        lines.append(SERVICE_NOTE)
    lines.extend(_banner_lines(shown))
    lines.extend(_error_lines(summary))
    if hosts is not None:
        lines.extend(_discovery_lines(hosts))
    return "\n".join(lines) + "\n"


def _endpoint(result: ScanResult) -> str:
    address = sanitize_ascii(result.address or "-")
    port = "-" if result.port is None else str(result.port)
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _banner_lines(shown: list[ScanResult]) -> list[str]:
    """The text report's banner section, or nothing if no result has one."""
    rows: list[tuple[str, str, str]] = []
    shortened = False
    for result in shown:
        banner = result.banner
        if banner is None:
            continue
        text = escape_bytes(banner.data[:TEXT_BANNER_LIMIT])
        if len(banner.data) > TEXT_BANNER_LIMIT:
            text += "..."
            shortened = True
        rows.append((_endpoint(result), banner.status.value, text))
    if not rows:
        return []
    widths = [max(len(row[column]) for row in rows) for column in range(2)]
    lines = ["", BANNER_HEADING]
    lines.extend(
        f"  {endpoint.ljust(widths[0])}  {status.ljust(widths[1])}  {text}".rstrip()
        for endpoint, status, text in rows
    )
    if shortened:
        lines.append(BANNER_CUT_NOTE)
    return lines


def to_json_obj(summary: ScanSummary) -> dict[str, object]:
    """Return the JSON-ready report structure."""
    profile = _profile(summary)
    hosts = _hosts(summary)
    report: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "tool": "netsentinel",
        "version": __version__,
        "started_at": summary.started_at.isoformat(),
        "finished_at": summary.finished_at.isoformat(),
        "interrupted": summary.interrupted,
        "counts": {str(status): count for status, count in summary.counts().items()},
        "results": [result.to_dict() for result in summary.results],
        "scan_profile": profile,
        "banner_interrupted": summary.banner_interrupted,
        "error_counts": {
            key: {str(kind): count for kind, count in kinds.items()}
            for key, kinds in error_counts(summary).items()
        },
    }
    if hosts is not None:
        counts = dict.fromkeys(map(str, HostClassification), 0)
        for host in hosts:
            counts[str(host.classification)] += 1
        report["host_discovery"] = {
            "counts": counts,
            "hosts": [host.to_dict() for host in hosts],
        }
    return report


def format_json(summary: ScanSummary) -> str:
    """Render the report as ASCII-only JSON."""
    return json.dumps(to_json_obj(summary), ensure_ascii=True, indent=2, allow_nan=False) + "\n"


def _csv_error(column: str, problem: str) -> ReportError:
    return ReportError(f"cannot write CSV report: {column} {problem}")


def _guard_formula(cell: str) -> str:
    """Prefix ``'`` if a spreadsheet could read ``cell`` as a formula."""
    if cell.lstrip(" ")[:1] in _FORMULA_TRIGGERS:
        return "'" + cell
    return cell


def _csv_text(value: object, column: str, *, optional: bool = False) -> str:
    """A text cell: exact ``str`` only, sanitized to ASCII, then guarded."""
    if value is None and optional:
        return ""
    if type(value) is not str:
        raise _csv_error(column, "is not text")
    return _guard_formula(sanitize_ascii(value))


def _csv_int(value: object, column: str, *, port: bool = False) -> str:
    """An integer cell: exact ``int`` only (never ``bool``); never guarded."""
    if value is None:
        return ""
    if type(value) is not int:
        raise _csv_error(column, "is not a whole number")
    if port and not _MIN_PORT <= value <= _MAX_PORT:
        raise _csv_error(column, f"is outside {_MIN_PORT}-{_MAX_PORT}")
    try:
        return str(value)
    except ValueError as exc:  # more digits than Python will convert
        raise _csv_error(column, "is too large") from exc


def _csv_elapsed(value: object) -> str:
    """The ``elapsed_ms`` cell: a finite number with exactly 3 decimals.

    Only exact ``int`` and ``float`` are accepted. The value is converted to
    ``float`` first, so whole numbers beyond 2**53 lose precision. The cell
    always matches ``-?[0-9]+\\.[0-9]{3}``, keeps a negative sign (including
    ``-0.000``) and is never prefixed with ``'``.
    """
    if value is None:
        return ""
    if type(value) is not int and type(value) is not float:
        raise _csv_error("elapsed_ms", "is not a number")
    try:
        number = float(value)
    except OverflowError as exc:
        raise _csv_error("elapsed_ms", "is too large") from exc
    if not math.isfinite(number):
        raise _csv_error("elapsed_ms", "is not finite")
    return f"{number:.3f}"


def _csv_banner(result: ScanResult) -> tuple[str, ...]:
    """The six banner cells of one row."""
    banner = result.banner
    if banner is None:
        status = result.banner_status  # "not_requested" for OPEN, else None
        return ("" if status is None else _csv_text(status, "banner_status"), "", "", "", "", "")
    if type(banner) is not BannerInfo:
        raise _csv_error("banner", "is not banner information")
    if type(banner.status) is not BannerStatus:
        raise _csv_error("banner_status", "is not a banner status")
    if type(banner.data) is not bytes:
        raise _csv_error("banner", "is not bytes")
    if type(banner.truncated) is not bool:
        raise _csv_error("banner_truncated", "is not true or false")
    error = banner.error
    if error is not None and type(error) is not ErrorInfo:
        raise _csv_error("banner_error", "is not error information")
    return (
        _csv_text(banner.status.value, "banner_status"),
        "" if not banner.data else _guard_formula(escape_bytes(banner.data)),
        _csv_int(len(banner.data), "banner_bytes"),
        "true" if banner.truncated else "false",
        "" if error is None else _csv_text(error.type_name, "banner_error_type"),
        "" if error is None else _csv_text(error.message, "banner_error_message"),
    )


def _csv_row(
    result: object, profile: str, classes: dict[tuple[str, str | None], str] | None = None
) -> tuple[str, ...]:
    if type(result) is not ScanResult:
        raise _csv_error("result", "is not a scan result")
    if type(result.status) is not ScanStatus:
        raise _csv_error("status", "is not a scan status")
    error = result.error
    if error is not None and type(error) is not ErrorInfo:
        raise _csv_error("error", "is not error information")
    return (
        _csv_text(result.target, "target"),
        _csv_text(result.address, "address", optional=True),
        _csv_int(result.port, "port", port=True),
        _csv_text(result.status.value, "status"),
        _csv_elapsed(result.elapsed_ms),
        "" if error is None else _csv_text(error.type_name, "error_type"),
        "" if error is None else _csv_text(error.message, "error_message"),
        "" if error is None else _csv_int(error.errno, "errno"),
        "" if error is None else _csv_int(error.winerror, "winerror"),
        _csv_text(result.service, "service", optional=True),
        "" if result.service is None else SERVICE_BASIS_PORT,
        *_csv_banner(result),
        profile,
        "" if error is None else _csv_text(str(result.error_category), "error_category"),
        _csv_banner_category(result.banner),
        *(() if classes is None else (_csv_class(result, classes),)),
    )


def _csv_banner_category(banner: BannerInfo | None) -> str:
    """The ``banner_error_category`` cell (the banner was checked already)."""
    if banner is None or banner.error is None:
        return ""
    return _csv_text(str(socket_error_category(banner.error)), "banner_error_category")


def _csv_class(result: ScanResult, classes: dict[tuple[str, str | None], str]) -> str:
    """The ``host_classification`` cell: the class of the row's target and address."""
    try:
        return classes[result.target, result.address]
    except KeyError:
        raise _csv_error("host_classification", "has no host for this row") from None


def format_csv(summary: ScanSummary) -> str:
    """Render every result as CSV: a header row, then one row per result.

    Closed results are included and there are no metadata rows. Lines end in
    ``\\n``. Every row is checked before any output is produced.

    Raises:
        ReportError: if any value cannot be written safely.
    """
    if type(summary.results) is not tuple:
        raise _csv_error("results", "are not a tuple")
    profile = _profile(summary) or ""
    hosts = _hosts(summary)
    if hosts is None:
        rows = [CSV_COLUMNS, *(_csv_row(result, profile) for result in summary.results)]
    else:
        classes = {(host.target, host.address): str(host.classification) for host in hosts}
        rows = [
            DISCOVERY_CSV_COLUMNS,
            *(_csv_row(result, profile, classes) for result in summary.results),
        ]
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="\n").writerows(rows)
    return buffer.getvalue()


def render(summary: ScanSummary, fmt: str, *, show_closed: bool = False) -> str:
    """Render ``summary`` in the named format (``text``, ``json`` or ``csv``).

    ``show_closed`` only affects text; JSON and CSV always list every result.
    """
    if fmt == "text":
        return format_text(summary, show_closed=show_closed)
    if fmt == "json":
        return format_json(summary)
    if fmt == "csv":
        return format_csv(summary)
    raise ReportError(f"unsupported report format: {sanitize_ascii(str(fmt))}")


def write_report(summary: ScanSummary, out: TextIO, fmt: str, *, show_closed: bool = False) -> None:
    """Write the rendered report to ``out``."""
    out.write(render(summary, fmt, show_closed=show_closed))
