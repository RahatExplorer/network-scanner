"""Pure report formatting.

Functions return strings or write to a stream supplied by the caller; nothing
here prints or opens files. All output is ASCII, so it cannot fail on a legacy
Windows code page or when redirected.

A CSV report is rendered completely, every value checked, before anything is
returned: a value that cannot be written safely raises ``ReportError`` and no
partial report exists.
"""

import csv
import io
import json
import math
from typing import TextIO

from netsentinel import __version__
from netsentinel.errors import ReportError
from netsentinel.models import (
    SERVICE_BASIS_PORT,
    ErrorInfo,
    ScanResult,
    ScanStatus,
    ScanSummary,
)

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
)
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


def format_text(summary: ScanSummary, *, show_closed: bool = False) -> str:
    """Render a human-readable table. Closed ports are hidden unless requested."""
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
    if summary.interrupted:
        lines.append("INTERRUPTED: partial results; the scan did not finish")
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
    return "\n".join(lines) + "\n"


def to_json_obj(summary: ScanSummary) -> dict[str, object]:
    """Return the JSON-ready report structure."""
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "netsentinel",
        "version": __version__,
        "started_at": summary.started_at.isoformat(),
        "finished_at": summary.finished_at.isoformat(),
        "interrupted": summary.interrupted,
        "counts": {str(status): count for status, count in summary.counts().items()},
        "results": [result.to_dict() for result in summary.results],
    }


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


def _csv_row(result: object) -> tuple[str, ...]:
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
    )


def format_csv(summary: ScanSummary) -> str:
    """Render every result as CSV: a header row, then one row per result.

    Closed results are included and there are no metadata rows. Lines end in
    ``\\n``. Every row is checked before any output is produced.

    Raises:
        ReportError: if any value cannot be written safely.
    """
    if type(summary.results) is not tuple:
        raise _csv_error("results", "are not a tuple")
    rows = [CSV_COLUMNS, *(_csv_row(result) for result in summary.results)]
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
