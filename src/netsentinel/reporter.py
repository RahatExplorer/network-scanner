"""Pure report formatting.

Functions return strings or write to a stream supplied by the caller; nothing
here prints or opens files. All output is ASCII, so it cannot fail on a legacy
Windows code page or when redirected.
"""

import json
from typing import TextIO

from netsentinel import __version__
from netsentinel.errors import ReportError
from netsentinel.models import ScanResult, ScanStatus, ScanSummary

SCHEMA_VERSION = 1
FORMATS = ("text", "json")

_HEADERS = ("TARGET", "ADDRESS", "PORT", "STATUS", "DETAIL")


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


def render(summary: ScanSummary, fmt: str, *, show_closed: bool = False) -> str:
    """Render ``summary`` in the named format (``text`` or ``json``)."""
    if fmt == "text":
        return format_text(summary, show_closed=show_closed)
    if fmt == "json":
        return format_json(summary)
    raise ReportError(f"unsupported report format: {sanitize_ascii(str(fmt))}")


def write_report(
    summary: ScanSummary, out: TextIO, fmt: str, *, show_closed: bool = False
) -> None:
    """Write the rendered report to ``out``."""
    out.write(render(summary, fmt, show_closed=show_closed))
