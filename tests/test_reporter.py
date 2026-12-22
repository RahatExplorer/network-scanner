import csv
import dataclasses
import io
import itertools
import json
import math
import re
from datetime import UTC, datetime
from decimal import Decimal
from fractions import Fraction
from typing import Any

import pytest

from netsentinel import __version__
from netsentinel.errors import ReportError
from netsentinel.models import (
    BannerInfo,
    BannerStatus,
    ErrorCategory,
    ErrorInfo,
    ScanResult,
    ScanStatus,
    ScanSummary,
)
from netsentinel.reporter import (
    BANNER_CUT_NOTE,
    BANNER_HEADING,
    BANNER_INTERRUPTED_LINE,
    CSV_COLUMNS,
    ERROR_EXPLANATIONS,
    ERROR_HEADING,
    FORMATS,
    INTERRUPTED_LINE,
    SCHEMA_VERSION,
    SERVICE_NOTE,
    TEXT_BANNER_LIMIT,
    format_csv,
    format_json,
    format_text,
    render,
    sanitize_ascii,
    to_json_obj,
    write_report,
)

START = datetime(2026, 1, 1, tzinfo=UTC)
END = datetime(2026, 1, 1, 0, 0, 3, tzinfo=UTC)


def _summary(*results: ScanResult) -> ScanSummary:
    return ScanSummary(START, END, results)


SAMPLE = _summary(
    ScanResult("localhost", "127.0.0.1", 22, ScanStatus.OPEN, 1.5, service="ssh"),
    ScanResult("localhost", "127.0.0.1", 23, ScanStatus.CLOSED, 0.4),
    ScanResult("localhost", "::1", 22, ScanStatus.FILTERED, 2000.0),
    ScanResult(
        "localhost",
        "::1",
        23,
        ScanStatus.ERROR,
        0.2,
        ErrorInfo("OSError", "No route to host", 113, 10065),
    ),
    ScanResult(
        "missing.test",
        None,
        None,
        ScanStatus.UNRESOLVED,
        error=ErrorInfo("ResolutionError", "could not resolve missing.test"),
    ),
)


def test_text_hides_closed_by_default() -> None:
    text = format_text(SAMPLE)
    lines = text.splitlines()
    assert lines[0] == f"NetSentinel {__version__} - TCP connect scan"
    header = next(i for i, line in enumerate(lines) if line.startswith("TARGET"))
    rows = [line.split()[:4] for line in lines[header + 1 : header + 5]]
    assert rows == [
        ["localhost", "127.0.0.1", "22", "open"],
        ["localhost", "::1", "22", "filtered"],
        ["localhost", "::1", "23", "error"],
        ["missing.test", "-", "-", "unresolved"],
    ]
    assert lines[header + 5] == ""
    assert "Not shown: 1 closed (use --show-closed to list them)" in lines
    assert "Summary: 1 open, 1 closed, 1 filtered, 1 error, 1 unresolved (5 results)" in lines


def test_text_show_closed() -> None:
    text = format_text(SAMPLE, show_closed=True)
    assert any("closed" in line and "23" in line for line in text.splitlines())
    assert "Not shown" not in text


def test_text_includes_error_codes_and_unresolved_rows() -> None:
    text = format_text(SAMPLE)
    assert "No route to host [errno 113, winerror 10065]" in text
    unresolved = next(line for line in text.splitlines() if line.startswith("missing.test"))
    assert "unresolved" in unresolved
    assert "could not resolve missing.test" in unresolved


def test_text_columns_are_aligned() -> None:
    lines = format_text(SAMPLE).splitlines()
    header_index = next(i for i, line in enumerate(lines) if line.startswith("TARGET"))
    status_column = lines[header_index].index("STATUS")
    for line in lines[header_index + 1 : header_index + 5]:
        assert line[status_column:].split()[0] in {"open", "filtered", "error", "unresolved"}


def test_text_with_no_visible_results() -> None:
    text = format_text(_summary(ScanResult("h", "127.0.0.1", 1, ScanStatus.CLOSED)))
    assert "No results to show." in text


def test_text_is_ascii_even_with_hostile_input() -> None:
    summary = _summary(
        ScanResult(
            "höst\nINJECTED",
            "127.0.0.1",
            80,
            ScanStatus.ERROR,
            error=ErrorInfo("OSError", "Zugriff verweigert – ü\r\x1b[31m"),  # noqa: RUF001 - test data
        )
    )
    text = format_text(summary)
    text.encode("ascii")
    assert "\x1b" not in text
    assert "\r" not in text
    assert not any(line.startswith("INJECTED") for line in text.splitlines())


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("plain text", "plain text"),
        ("tab\there", "tab\\there"),
        ("new\nline", "new\\nline"),
        ("é", "\\xe9"),
        ("–", "\\u2013"),  # noqa: RUF001 - en dash is the test data
        ("\x1b", "\\x1b"),
        ("\x7f", "\\x7f"),
        ("back\\slash", "back\\\\slash"),
        (" ", "\\u2028"),  # noqa: RUF001 - line separator is the test data
        ("\U0001f600", "\\U0001f600"),
        ("\ud800", "\\ud800"),
    ],
)
def test_sanitize_ascii(raw: str, expected: str) -> None:
    assert sanitize_ascii(raw) == expected


def test_sanitize_ascii_is_unambiguous() -> None:
    assert sanitize_ascii("\\n") != sanitize_ascii("\n")


def test_json_structure() -> None:
    data = json.loads(format_json(SAMPLE))
    assert data["schema_version"] == SCHEMA_VERSION
    assert data["tool"] == "netsentinel"
    assert data["version"] == __version__
    assert data["started_at"] == "2026-01-01T00:00:00+00:00"
    assert data["counts"] == {
        "open": 1,
        "closed": 1,
        "filtered": 1,
        "error": 1,
        "unresolved": 1,
    }
    assert [r["status"] for r in data["results"]] == [
        "open",
        "closed",
        "filtered",
        "error",
        "unresolved",
    ]
    assert data["results"][3]["error"]["winerror"] == 10065
    assert data["results"][4]["port"] is None


def test_json_includes_closed_and_is_ascii() -> None:
    summary = _summary(
        ScanResult("bücher.test", "127.0.0.1", 80, ScanStatus.CLOSED),
    )
    text = format_json(summary)
    text.encode("ascii")
    assert json.loads(text)["results"][0]["target"] == "bücher.test"


def test_to_json_obj_matches_format_json() -> None:
    assert json.loads(format_json(SAMPLE)) == to_json_obj(SAMPLE)


def test_render_dispatch_and_unknown_format() -> None:
    assert render(SAMPLE, "text") == format_text(SAMPLE)
    assert render(SAMPLE, "json") == format_json(SAMPLE)
    with pytest.raises(ReportError):
        render(SAMPLE, "xml")


def test_write_report_to_stream() -> None:
    stream = io.StringIO()
    write_report(SAMPLE, stream, "json")
    assert json.loads(stream.getvalue())["tool"] == "netsentinel"


# --- text and JSON snapshots ---------------------------------------------------------
# Taken from 719e25c, before CSV. Since then only additions were made: P4.4
# appended the text "Errors by cause" section (shown because SAMPLE has
# errors), the JSON error "category" keys and the top-level
# "banner_interrupted" and "error_counts" keys. Every earlier line, key and
# value is unchanged.

TEXT_SNAPSHOT = (
    f"NetSentinel {__version__} - TCP connect scan\n"
    "Started:  2026-01-01T00:00:00+00:00\n"
    "Finished: 2026-01-01T00:00:03+00:00\n"
    "\n"
    "TARGET        ADDRESS    PORT  STATUS      SERVICE  DETAIL\n"
    "localhost     127.0.0.1  22    open        ssh\n"
    "localhost     ::1        22    filtered\n"
    "localhost     ::1        23    error                "
    "No route to host [errno 113, winerror 10065]\n"
    "missing.test  -          -     unresolved           could not resolve missing.test\n"
    "\n"
    "Summary: 1 open, 1 closed, 1 filtered, 1 error, 1 unresolved (5 results)\n"
    "Not shown: 1 closed (use --show-closed to list them)\n"
    "Service names are inferred from the port number only; "
    "the application on the port was not verified.\n"
    "\n"
    "Errors by cause (from the error codes; JSON and CSV have the raw details):\n"
    "  Port probes: 1 host_unreachable\n"
    "  Name lookups: 1 resolution_failed\n"
    "resolution_failed: the target gave no usable address; no port was tested.\n"
    "host_unreachable: the host was reported unreachable, possibly by a router\n"
    "  or firewall on the way; this does not prove the host is down.\n"
)

JSON_SNAPSHOT_RESULTS = [
    ("localhost", "127.0.0.1", 22, "open", 1.5, None, "ssh"),
    ("localhost", "127.0.0.1", 23, "closed", 0.4, None, None),
    ("localhost", "::1", 22, "filtered", 2000.0, None, None),
    (
        "localhost",
        "::1",
        23,
        "error",
        0.2,
        ("OSError", "No route to host", 113, 10065, "host_unreachable"),
        None,
    ),
    (
        "missing.test",
        None,
        None,
        "unresolved",
        None,
        ("ResolutionError", "could not resolve missing.test", None, None, "resolution_failed"),
        None,
    ),
]


def _json_snapshot() -> str:
    def value(item: object) -> str:
        return json.dumps(item)

    parts = []
    for target, address, port, status, elapsed, error, service in JSON_SNAPSHOT_RESULTS:
        if error is None:
            error_text = "null"
        else:
            error_text = (
                "{\n"
                f'        "type": {value(error[0])},\n'
                f'        "message": {value(error[1])},\n'
                f'        "errno": {value(error[2])},\n'
                f'        "winerror": {value(error[3])},\n'
                f'        "category": {value(error[4])}\n'
                "      }"
            )
        parts.append(
            "    {\n"
            f'      "target": {value(target)},\n'
            f'      "address": {value(address)},\n'
            f'      "port": {value(port)},\n'
            f'      "status": {value(status)},\n'
            f'      "elapsed_ms": {value(elapsed)},\n'
            f'      "error": {error_text},\n'
            f'      "service": {value(service)},\n'
            f'      "service_basis": {value(None if service is None else "port")},\n'
            f'      "banner_status": {value("not_requested" if status == "open" else None)},\n'
            '      "banner": null,\n'
            '      "banner_bytes": null,\n'
            '      "banner_truncated": null,\n'
            '      "banner_error": null\n'
            "    }"
        )
    return (
        "{\n"
        '  "schema_version": 1,\n'
        '  "tool": "netsentinel",\n'
        f'  "version": "{__version__}",\n'
        '  "started_at": "2026-01-01T00:00:00+00:00",\n'
        '  "finished_at": "2026-01-01T00:00:03+00:00",\n'
        '  "interrupted": false,\n'
        '  "counts": {\n'
        '    "open": 1,\n'
        '    "closed": 1,\n'
        '    "filtered": 1,\n'
        '    "error": 1,\n'
        '    "unresolved": 1\n'
        "  },\n"
        '  "results": [\n' + ",\n".join(parts) + "\n  ],\n"
        '  "scan_profile": null,\n'
        '  "banner_interrupted": false,\n'
        '  "error_counts": {\n'
        '    "port": {\n'
        '      "permission_denied": 0,\n'
        '      "local_resources": 0,\n'
        '      "address_unavailable": 0,\n'
        '      "host_unreachable": 1,\n'
        '      "network_unreachable": 0,\n'
        '      "connection_refused": 0,\n'
        '      "connection_reset": 0,\n'
        '      "other": 0\n'
        "    },\n"
        '    "resolution": {\n'
        '      "resolution_failed": 1,\n'
        '      "resolution_timeout": 0,\n'
        '      "resolution_capacity": 0,\n'
        '      "other": 0\n'
        "    },\n"
        '    "banner": {\n'
        '      "permission_denied": 0,\n'
        '      "local_resources": 0,\n'
        '      "address_unavailable": 0,\n'
        '      "host_unreachable": 0,\n'
        '      "network_unreachable": 0,\n'
        '      "connection_refused": 0,\n'
        '      "connection_reset": 0,\n'
        '      "other": 0\n'
        "    }\n"
        "  }\n"
        "}\n"
    )


def test_text_output_is_unchanged() -> None:
    assert format_text(SAMPLE) == TEXT_SNAPSHOT
    assert render(SAMPLE, "text") == TEXT_SNAPSHOT
    shown = format_text(SAMPLE, show_closed=True)
    assert "localhost     127.0.0.1  23    closed\n" in shown
    assert "Not shown" not in shown


def test_json_output_is_unchanged() -> None:
    assert format_json(SAMPLE) == _json_snapshot()
    assert render(SAMPLE, "json", show_closed=True) == _json_snapshot()


# --- CSV: layout -----------------------------------------------------------------

HEADER = (
    "target,address,port,status,elapsed_ms,error_type,error_message,errno,winerror,"
    "service,service_basis,"
    "banner_status,banner,banner_bytes,banner_truncated,banner_error_type,banner_error_message,"
    "scan_profile,error_category,banner_error_category\n"
)
TEXT_COLUMNS = ("target", "address", "error_type", "error_message")
ELAPSED_RE = re.compile(r"\A-?[0-9]+\.[0-9]{3}\Z")
INT_RE = re.compile(r"\A-?(0|[1-9][0-9]*)\Z")


def _rows(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text, newline="")))


def test_csv_is_a_supported_format() -> None:
    assert FORMATS == ("text", "json", "csv")
    assert ",".join(CSV_COLUMNS) + "\n" == HEADER


def test_csv_sample_exact_output() -> None:
    assert format_csv(SAMPLE) == (
        HEADER
        + "localhost,127.0.0.1,22,open,1.500,,,,,ssh,port,not_requested,,,,,,,,\n"
        + "localhost,127.0.0.1,23,closed,0.400,,,,,,,,,,,,,,,\n"
        + "localhost,::1,22,filtered,2000.000,,,,,,,,,,,,,,,\n"
        + "localhost,::1,23,error,0.200,OSError,No route to host,113,10065,,,,,,,,,,"
        + "host_unreachable,\n"
        + "missing.test,,,unresolved,,ResolutionError,could not resolve missing.test,,,,"
        + ",,,,,,,,resolution_failed,\n"
    )


def test_csv_empty_report_has_only_the_header() -> None:
    assert format_csv(_summary()) == HEADER
    interrupted = ScanSummary(START, END, (), interrupted=True)
    assert format_csv(interrupted) == HEADER


def test_csv_has_no_metadata_and_ignores_show_closed() -> None:
    interrupted = ScanSummary(START, END, SAMPLE.results, interrupted=True)
    assert format_csv(interrupted) == format_csv(SAMPLE)
    assert render(SAMPLE, "csv") == format_csv(SAMPLE)
    assert render(SAMPLE, "csv", show_closed=True) == format_csv(SAMPLE)
    assert render(SAMPLE, "csv", show_closed=False) == format_csv(SAMPLE)
    assert len(_rows(format_csv(SAMPLE))) == 1 + len(SAMPLE.results)  # closed rows included


def test_csv_round_trips_a_benign_summary() -> None:
    rows = _rows(format_csv(SAMPLE))
    assert rows[0] == list(CSV_COLUMNS)
    for row, result in zip(rows[1:], SAMPLE.results, strict=True):
        record = dict(zip(CSV_COLUMNS, row, strict=True))
        assert record["target"] == result.target
        assert record["address"] == (result.address or "")
        assert record["port"] == ("" if result.port is None else str(result.port))
        assert record["status"] == str(result.status)
        expected = to_json_obj(SAMPLE)["results"][SAMPLE.results.index(result)]  # type: ignore[index]
        if result.elapsed_ms is None:
            assert record["elapsed_ms"] == ""
        else:
            assert float(record["elapsed_ms"]) == expected["elapsed_ms"]


def test_csv_quotes_commas_quotes_and_escapes_newlines() -> None:
    error = ErrorInfo("OSError", 'bad, "quoted"\r\nsecond line', 5)
    text = format_csv(_summary(ScanResult("a,b", "::1", 1, ScanStatus.ERROR, 1.0, error)))
    assert text.count("\n") == 2  # header and one row: no raw line break inside a cell
    assert "\r" not in text
    rows = _rows(text)
    assert rows[1][0] == "a,b"
    assert rows[1][6] == 'bad, "quoted"\\r\\nsecond line'


def test_csv_output_is_ascii_with_lf_line_endings() -> None:
    results = [
        ScanResult("h\u00e9\u2028te", "::1", 1, ScanStatus.OPEN, 1.0),
        ScanResult("\x00\x1b[31m", None, None, ScanStatus.UNRESOLVED),
    ]
    text = format_csv(_summary(*results))
    assert text.isascii()
    assert "\r" not in text
    assert text.endswith("\n")
    assert all(" " <= c <= "~" for c in text.replace("\n", ""))


# --- CSV: text columns, sanitizing and the formula guard ----------------------------

TRIGGERS = ("=", "+", "-", "@")
LEADS = (
    *("", " ", "   "),
    *("\t", "\r", "\n", "\r\n", "\x00", "\x0b", "\x0c", "\x1f", "\x7f", "\x85"),
    *("\u00a0", "\u2007", "\u2028", "\u2029", "\u3000", "\u200b", "\ufeff", "\u202e"),
    *(" \t", "\u00a0 ", " \ufeff ", "\t\r\n", "\u200b\u00a0"),
)


def _expected_cell(raw: str) -> str:
    """The guard written out independently: sanitize, then prefix a trigger."""
    cell = sanitize_ascii(raw)
    stripped = cell.lstrip(" ")
    return "'" + cell if stripped[:1] in {"=", "+", "-", "@"} else cell


def _row_with(column: str, value: str) -> ScanResult:
    error = ErrorInfo("OSError", "message", 1, 2)
    fields: dict[str, Any] = {"target": "t", "address": "::1"}
    if column in {"target", "address"}:
        fields[column] = value
    else:
        error = ErrorInfo(
            value if column == "error_type" else "OSError",
            value if column == "error_message" else "message",
            1,
            2,
        )
    return ScanResult(fields["target"], fields["address"], 80, ScanStatus.ERROR, 1.0, error)


def _assert_safe_text_cell(cell: str) -> None:
    assert all(" " <= c <= "~" for c in cell), cell
    first = cell.lstrip(" ")[:1]
    assert first not in {"=", "+", "-", "@", "\t", "\r", "\n"}, cell


def _cells(values: list[str], column: str) -> list[str]:
    text = format_csv(_summary(*(_row_with(column, value) for value in values)))
    rows = _rows(text)
    assert len(rows) == 1 + len(values)  # exactly one row per result
    index = CSV_COLUMNS.index(column)
    return [row[index] for row in rows[1:]]


@pytest.mark.parametrize("column", TEXT_COLUMNS)
def test_csv_formula_grid(column: str) -> None:
    values = [lead + trigger + "1+1" for lead in LEADS for trigger in TRIGGERS]
    for raw, cell in zip(values, _cells(values, column), strict=True):
        _assert_safe_text_cell(cell)
        assert cell == _expected_cell(raw)
        sanitized_lead = sanitize_ascii(raw)[: len(sanitize_ascii(raw)) - 4]
        if sanitized_lead.strip(" ") == "":
            assert cell.startswith("'"), (raw, cell)  # a raw trigger led the cell
            assert cell.count("'") == 1
        else:
            assert cell.startswith(" " * (len(cell) - len(cell.lstrip(" "))) + "\\")
            assert not cell.startswith("'")  # an escape led the cell


@pytest.mark.parametrize("column", TEXT_COLUMNS)
def test_csv_known_attacks_are_neutralised(column: str) -> None:
    attacks = [
        "=cmd|' /C calc'!A0",
        '=HYPERLINK("http://x","y")',
        "@SUM(1+1)",
        "+1+1",
        "-2+3",
        " =1+1",
        "\uff1d1+1",
    ]
    cells = _cells(attacks, column)
    assert cells == [
        "'=cmd|' /C calc'!A0",
        '\'=HYPERLINK("http://x","y")',
        "'@SUM(1+1)",
        "'+1+1",
        "'-2+3",
        "' =1+1",
        "\\uff1d1+1",
    ]
    for cell in cells:
        _assert_safe_text_cell(cell)


def test_csv_every_short_string_is_guarded() -> None:
    alphabet = [*"=+-@", " ", "\t", "\r", "\n", "\x00", "\u00a0", "\u2028", "\ufeff"]
    alphabet += [",", '"', "'", "a"]
    values = [
        "".join(chars)
        for length in range(1, 4)
        for chars in itertools.product(alphabet, repeat=length)
    ]
    assert len(values) == 16 + 16**2 + 16**3
    for column in ("target", "error_message"):
        for raw, cell in zip(values, _cells(values, column), strict=True):
            _assert_safe_text_cell(cell)
            assert cell == _expected_cell(raw)


@pytest.mark.parametrize(
    "value", ["127.0.0.1", "::1", "10.0.0.0/30", "closed", "ConnectionRefusedError", "a-b"]
)
def test_csv_does_not_over_escape(value: str) -> None:
    for column in TEXT_COLUMNS:
        assert _cells([value], column) == [value]


def test_csv_status_column_is_plain() -> None:
    results = [ScanResult("t", "::1", 1, status, 1.0) for status in ScanStatus]
    rows = _rows(format_csv(_summary(*results)))
    assert [row[3] for row in rows[1:]] == [str(status) for status in ScanStatus]


def test_csv_empty_text_and_missing_values_are_empty_cells() -> None:
    result = ScanResult("", None, None, ScanStatus.UNRESOLVED)
    assert format_csv(_summary(result)) == HEADER + ",,,unresolved,,,,,,,,,,,,,,,,\n"
    error = ErrorInfo("", "")
    result = ScanResult("t", None, None, ScanStatus.UNRESOLVED, None, error)
    # An empty error type is not a lookup error class NetSentinel knows: other.
    assert format_csv(_summary(result)) == HEADER + "t,,,unresolved,,,,,,,,,,,,,,,other,\n"


# --- CSV: numeric columns ------------------------------------------------------------


def _elapsed_cell(value: Any) -> str:
    result = ScanResult("t", "::1", 80, ScanStatus.OPEN, value)
    return _rows(format_csv(_summary(result)))[1][4]


@pytest.mark.parametrize(
    ("value", "cell"),
    [
        (None, ""),
        (0, "0.000"),
        (5, "5.000"),
        (-5, "-5.000"),
        (1.5, "1.500"),
        (2.675, "2.675"),
        (0.0005, "0.001"),
        (-250.0, "-250.000"),
        (-0.0004, "-0.000"),
        (-1e-9, "-0.000"),
        (-0.0, "-0.000"),
        (1e-7, "0.000"),
        (1e16, "10000000000000000.000"),
        (2**53 + 1, "9007199254740992.000"),  # documented float precision limit
    ],
)
def test_csv_elapsed_ms_format(value: Any, cell: str) -> None:
    assert _elapsed_cell(value) == cell
    if value is not None:
        assert ELAPSED_RE.match(cell)
        assert not cell.startswith("'")


def test_csv_elapsed_matches_json_value_for_floats() -> None:
    values = [1.5, 0.4, 2000.0, -250.0, -0.0004, 1e16, 1e-7, 123.4565, 1e300, 5]
    for value in values:
        cell = _elapsed_cell(value)
        assert ELAPSED_RE.match(cell)
        json_value = ScanResult("t", None, 1, ScanStatus.OPEN, value).to_dict()["elapsed_ms"]
        assert float(cell) == json_value


@pytest.mark.parametrize(
    "value",
    [
        math.inf,
        -math.inf,
        math.nan,
        True,
        False,
        "1.0",
        "=1+1",
        Decimal("1.5"),
        Fraction(1, 2),
        10**400,
        -(10**400),
        type("FloatSub", (float,), {})(1.5),
        type("IntSub", (int,), {})(2),
        complex(1, 0),
        [1.0],
    ],
    ids=repr,
)
def test_csv_rejects_bad_elapsed_ms(value: Any) -> None:
    result = ScanResult("t", "::1", 80, ScanStatus.OPEN, value)
    with pytest.raises(ReportError, match="cannot write CSV report: elapsed_ms"):
        format_csv(_summary(result))


@pytest.mark.parametrize(
    ("port", "errno", "winerror", "cells"),
    [
        (1, None, None, ["1", "", ""]),
        (65535, -5, 10061, ["65535", "-5", "10061"]),
        (80, 0, 0, ["80", "0", "0"]),
    ],
)
def test_csv_integer_columns(port: int, errno: Any, winerror: Any, cells: list[str]) -> None:
    error = ErrorInfo("OSError", "m", errno, winerror)
    row = _rows(format_csv(_summary(ScanResult("t", "::1", port, ScanStatus.ERROR, 1.0, error))))
    assert [row[1][2], row[1][7], row[1][8]] == cells
    assert all(cell == "" or INT_RE.match(cell) for cell in cells)


@pytest.mark.parametrize(
    ("result", "column"),
    [
        (ScanResult("t", "::1", "=1+1", ScanStatus.OPEN), "port"),  # type: ignore[arg-type]
        (ScanResult("t", "::1", True, ScanStatus.OPEN), "port"),
        (ScanResult("t", "::1", 0, ScanStatus.OPEN), "port"),
        (ScanResult("t", "::1", 70000, ScanStatus.OPEN), "port"),
        (ScanResult("t", "::1", -1, ScanStatus.OPEN), "port"),
        (ScanResult("t", "::1", 80.0, ScanStatus.OPEN), "port"),  # type: ignore[arg-type]
        (ScanResult("t", "::1", 80, ScanStatus.ERROR, 1.0, ErrorInfo("E", "m", "5")), "errno"),  # type: ignore[arg-type]
        (ScanResult("t", "::1", 80, ScanStatus.ERROR, 1.0, ErrorInfo("E", "m", True)), "errno"),
        (
            ScanResult("t", "::1", 80, ScanStatus.ERROR, 1.0, ErrorInfo("E", "m", None, 1.0)),
            "winerror",
        ),  # type: ignore[arg-type]
        (ScanResult("t", "::1", 80, ScanStatus.ERROR, 1.0, ErrorInfo("E", "m", 10**5000)), "errno"),
        (ScanResult(None, "::1", 80, ScanStatus.OPEN), "target"),  # type: ignore[arg-type]
        (ScanResult(b"t", "::1", 80, ScanStatus.OPEN), "target"),  # type: ignore[arg-type]
        (ScanResult(type("S", (str,), {})("t"), "::1", 80, ScanStatus.OPEN), "target"),
        (ScanResult("t", 1, 80, ScanStatus.OPEN), "address"),  # type: ignore[arg-type]
        (ScanResult("t", "::1", 80, "open"), "status"),  # type: ignore[arg-type]
        (ScanResult("t", "::1", 80, ScanStatus.ERROR, 1.0, ErrorInfo(None, "m")), "error_type"),  # type: ignore[arg-type]
        (ScanResult("t", "::1", 80, ScanStatus.ERROR, 1.0, ErrorInfo("E", 5)), "error_message"),  # type: ignore[arg-type]
        (ScanResult("t", "::1", 80, ScanStatus.ERROR, 1.0, "boom"), "error"),  # type: ignore[arg-type]
    ],
)
def test_csv_rejects_values_of_the_wrong_type(result: ScanResult, column: str) -> None:
    with pytest.raises(ReportError, match=f"cannot write CSV report: {column} "):
        format_csv(_summary(SAMPLE.results[0], result))


def test_csv_rejects_rows_that_are_not_results() -> None:
    with pytest.raises(ReportError, match="cannot write CSV report: result "):
        format_csv(ScanSummary(START, END, (SAMPLE.results[0], {"target": "t"})))  # type: ignore[arg-type]
    with pytest.raises(ReportError, match="cannot write CSV report: results "):
        format_csv(ScanSummary(START, END, list(SAMPLE.results)))  # type: ignore[arg-type]


def test_csv_error_messages_never_echo_the_value() -> None:
    hostile = ScanResult("t", "::1", "=cmd|' /C calc'!A0\n", ScanStatus.OPEN)  # type: ignore[arg-type]
    with pytest.raises(ReportError) as info:
        format_csv(_summary(hostile))
    assert str(info.value) == "cannot write CSV report: port is not a whole number"


def test_csv_numeric_cells_across_a_generated_scan() -> None:
    results = [
        ScanResult(
            f"h{i}",
            "::1",
            port,
            ScanStatus.ERROR,
            elapsed,
            ErrorInfo("OSError", "m", errno, winerror),
        )
        for i, (port, elapsed, errno, winerror) in enumerate(
            itertools.product(
                (1, 80, 65535),
                (0.0, -0.0, 1.2345, -7.5, 1e9),
                (None, 0, -5, 113),
                (None, 10061),
            )
        )
    ]
    rows = _rows(format_csv(_summary(*results)))
    for row in rows[1:]:
        assert INT_RE.match(row[2])
        assert ELAPSED_RE.match(row[4])
        assert all(cell == "" or INT_RE.match(cell) for cell in (row[7], row[8]))
        assert all(set(row[i]) <= set("0123456789.-") for i in (2, 4, 7, 8))


def test_write_report_csv_to_stream() -> None:
    stream = io.StringIO()
    write_report(SAMPLE, stream, "csv", show_closed=True)
    assert stream.getvalue() == format_csv(SAMPLE)


# --- port-based service names (P4.1.1) ----------------------------------------------

ORIGINAL_CSV_COLUMNS = (
    "target",
    "address",
    "port",
    "status",
    "elapsed_ms",
    "error_type",
    "error_message",
    "errno",
    "winerror",
)
ORIGINAL_RESULT_KEYS = ["target", "address", "port", "status", "elapsed_ms", "error"]
ORIGINAL_TOP_LEVEL_KEYS = [
    "schema_version",
    "tool",
    "version",
    "started_at",
    "finished_at",
    "interrupted",
    "counts",
    "results",
]
# P4.2 appends exactly one top-level key, after every earlier one.
TOP_LEVEL_KEYS = [*ORIGINAL_TOP_LEVEL_KEYS, "scan_profile", "banner_interrupted", "error_counts"]
UNNAMED = _summary(*(dataclasses.replace(result, service=None) for result in SAMPLE.results))
BANNER_KEYS = ["banner_status", "banner", "banner_bytes", "banner_truncated", "banner_error"]


def test_csv_keeps_the_original_nine_columns_and_appends_service_columns() -> None:
    assert CSV_COLUMNS[:9] == ORIGINAL_CSV_COLUMNS
    assert CSV_COLUMNS[9:11] == ("service", "service_basis")


def test_csv_original_cells_do_not_depend_on_the_service() -> None:
    named, unnamed = _rows(format_csv(SAMPLE)), _rows(format_csv(UNNAMED))
    assert [row[:9] for row in named] == [row[:9] for row in unnamed]
    assert [row[9:11] for row in named[1:]] == [["ssh", "port"]] + [["", ""]] * 4
    assert [row[9:11] for row in unnamed[1:]] == [["", ""]] * 5


def test_json_keeps_original_keys_in_order_and_appends_service_keys() -> None:
    data = to_json_obj(SAMPLE)
    assert list(data) == TOP_LEVEL_KEYS
    assert data["schema_version"] == 1
    for result in data["results"]:  # type: ignore[attr-defined]
        assert list(result) == [*ORIGINAL_RESULT_KEYS, "service", "service_basis", *BANNER_KEYS]
    first = data["results"][0]  # type: ignore[index]
    assert (first["service"], first["service_basis"]) == ("ssh", "port")
    for result in data["results"][1:]:  # type: ignore[index]
        assert (result["service"], result["service_basis"]) == (None, None)


def test_json_original_values_do_not_depend_on_the_service() -> None:
    def without_service(summary: ScanSummary) -> list[dict[str, object]]:
        return [
            {key: value for key, value in item.items() if not key.startswith("service")}
            for item in to_json_obj(summary)["results"]  # type: ignore[attr-defined]
        ]

    assert without_service(SAMPLE) == without_service(UNNAMED)
    assert to_json_obj(SAMPLE)["counts"] == to_json_obj(UNNAMED)["counts"]


def test_text_note_explains_port_inference_only_when_a_name_is_shown() -> None:
    assert SERVICE_NOTE in format_text(SAMPLE)
    assert "inferred from the port number only" in SERVICE_NOTE
    assert "not verified" in SERVICE_NOTE
    assert SERVICE_NOTE not in format_text(UNNAMED)
    # A name on a hidden closed row does not bring the note.
    hidden = _summary(
        ScanResult("t", "10.0.0.5", 22, ScanStatus.CLOSED, 1.0, service="ssh"),
        ScanResult("t", "10.0.0.5", 23, ScanStatus.OPEN, 1.0),
    )
    assert SERVICE_NOTE not in format_text(hidden)
    assert SERVICE_NOTE in format_text(hidden, show_closed=True)


def test_text_service_column_is_empty_without_a_name() -> None:
    lines = format_text(UNNAMED).splitlines()
    assert lines[4] == "TARGET        ADDRESS    PORT  STATUS      SERVICE  DETAIL"
    assert lines[5] == "localhost     127.0.0.1  22    open"


def test_text_service_names_from_library_callers_are_sanitized() -> None:
    hostile = "ssh\x1b[2J\r\nFAKE  row \u202e\\"
    text = format_text(_summary(ScanResult("t", "::1", 22, ScanStatus.OPEN, 1.0, service=hostile)))
    assert text.isascii()
    assert "\x1b" not in text
    assert "ssh\\x1b[2J\\r\\nFAKE  row \\u202e\\\\" in text
    plain = format_text(_summary(ScanResult("t", "::1", 22, ScanStatus.OPEN, 1.0, service="ssh")))
    assert len(text.splitlines()) == len(plain.splitlines())  # no line was injected


@pytest.mark.parametrize(
    ("service", "cell"),
    [
        ("ssh", "ssh"),
        ("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"),
        ("  +1", "'  +1"),
        ("caf\u00e9\n", "caf\\xe9\\n"),
    ],
)
def test_csv_service_cell_is_sanitized_and_guarded(service: str, cell: str) -> None:
    rows = _rows(format_csv(_summary(ScanResult("t", "::1", 22, ScanStatus.OPEN, service=service))))
    assert rows[1][9:11] == [cell, "port"]


@pytest.mark.parametrize("service", [b"ssh", 22, ["ssh"]])
def test_csv_service_must_be_text(service: Any) -> None:
    result = ScanResult("t", "::1", 22, ScanStatus.OPEN, service=service)
    with pytest.raises(ReportError, match="cannot write CSV report: service is not text"):
        format_csv(_summary(result))


def test_reports_with_service_names_are_ascii() -> None:
    for fmt in FORMATS:
        assert render(SAMPLE, fmt, show_closed=True).isascii()


# --- banners (P4.1.2) ----------------------------------------------------------------

BANNER_CSV_COLUMNS = (
    "banner_status",
    "banner",
    "banner_bytes",
    "banner_truncated",
    "banner_error_type",
    "banner_error_message",
)
REFUSED = ErrorInfo("ConnectionRefusedError", "Connection refused", 111, 10061)


def _open(port: int, banner: BannerInfo | None, address: str = "127.0.0.1") -> ScanResult:
    return ScanResult("localhost", address, port, ScanStatus.OPEN, 1.0, banner=banner)


BANNERS = _summary(
    _open(21, BannerInfo(BannerStatus.RECEIVED, b"220 ready\r\n")),
    _open(22, BannerInfo(BannerStatus.RECEIVED, b"x" * 1024, truncated=True), "::1"),
    _open(25, BannerInfo(BannerStatus.NO_DATA)),
    _open(80, BannerInfo(BannerStatus.TIMEOUT)),
    _open(110, BannerInfo(BannerStatus.ERROR, error=REFUSED)),
    _open(143, BannerInfo(BannerStatus.SKIPPED)),
    _open(993, BannerInfo(BannerStatus.INTERRUPTED)),
    ScanResult("localhost", "127.0.0.1", 23, ScanStatus.CLOSED, 1.0),
)


def test_csv_keeps_service_columns_and_appends_banner_columns() -> None:
    assert CSV_COLUMNS[:9] == ORIGINAL_CSV_COLUMNS
    assert CSV_COLUMNS[9:11] == ("service", "service_basis")
    assert CSV_COLUMNS[11:17] == BANNER_CSV_COLUMNS
    assert CSV_COLUMNS[17:] == ("scan_profile", "error_category", "banner_error_category")


def test_csv_banner_cells_for_each_status() -> None:
    rows = _rows(format_csv(BANNERS))
    assert [row[11:17] for row in rows[1:]] == [
        ["received", "220 ready\\r\\n", "11", "false", "", ""],
        ["received", "x" * 1024, "1024", "true", "", ""],
        ["no_data", "", "0", "false", "", ""],
        ["timeout", "", "0", "false", "", ""],
        ["error", "", "0", "false", "ConnectionRefusedError", "Connection refused"],
        ["skipped", "", "0", "false", "", ""],
        ["interrupted", "", "0", "false", "", ""],
        ["", "", "", "", "", ""],
    ]
    # errno and winerror of a banner error are JSON-only.
    assert all("111" not in row[11:] and "10061" not in row[11:] for row in rows)


def test_csv_original_and_service_cells_do_not_depend_on_banners() -> None:
    plain = _summary(*(dataclasses.replace(r, banner=None) for r in BANNERS.results))
    assert [row[:11] for row in _rows(format_csv(BANNERS))] == [
        row[:11] for row in _rows(format_csv(plain))
    ]
    assert [row[11] for row in _rows(format_csv(plain))[1:]] == ["not_requested"] * 7 + [""]


@pytest.mark.parametrize(
    ("data", "cell"),
    [
        (b"=cmd|' /C calc'!A0\n", "'=cmd|' /C calc'!A0\\n"),
        (b"+1\n", "'+1\\n"),
        (b"-1\n", "'-1\\n"),
        (b"@SUM(A1)\n", "'@SUM(A1)\\n"),
        (b"  =1\n", "'  =1\\n"),
        (b"\t=1\n", "\\t=1\\n"),  # an escaped tab cannot start a formula
        (b"\x1b[2J\r\x00\xff\\\n", "\\x1b[2J\\r\\x00\\xff\\\\\\n"),
        (b'a,"b"\n', 'a,"b"\\n'),
    ],
)
def test_csv_banner_cell_is_escaped_and_guarded(data: bytes, cell: str) -> None:
    result = _open(80, BannerInfo(BannerStatus.RECEIVED, data))
    text = format_csv(_summary(result))
    assert text.isascii()
    assert _rows(text)[1][12] == cell
    assert len(_rows(text)) == 2


def _corrupt(banner: BannerInfo, field: str, value: object) -> BannerInfo:
    object.__setattr__(banner, field, value)
    return banner


@pytest.mark.parametrize(
    ("banner", "message"),
    [
        ("220 ready", "banner is not banner information"),
        (
            _corrupt(BannerInfo(BannerStatus.TIMEOUT), "status", "timeout"),
            "banner_status is not a banner status",
        ),
        (
            _corrupt(BannerInfo(BannerStatus.RECEIVED, b"x"), "data", "x"),
            "banner is not bytes",
        ),
        (
            _corrupt(BannerInfo(BannerStatus.TIMEOUT), "truncated", 0),
            "banner_truncated is not true or false",
        ),
        (
            _corrupt(BannerInfo(BannerStatus.ERROR, error=REFUSED), "error", "refused"),
            "banner_error is not error information",
        ),
    ],
)
def test_csv_refuses_malformed_banner_information(banner: Any, message: str) -> None:
    with pytest.raises(ReportError, match=f"cannot write CSV report: {message}"):
        format_csv(_summary(_open(80, banner)))


def test_json_banner_keys_follow_the_existing_keys() -> None:
    data = to_json_obj(BANNERS)
    assert list(data) == TOP_LEVEL_KEYS
    results = data["results"]
    assert isinstance(results, list)
    for result in results:
        assert list(result) == [*ORIGINAL_RESULT_KEYS, "service", "service_basis", *BANNER_KEYS]
    assert [r["banner_status"] for r in results] == [
        "received",
        "received",
        "no_data",
        "timeout",
        "error",
        "skipped",
        "interrupted",
        None,
    ]
    assert results[0]["banner"] == "220 ready\\r\\n"
    assert (results[1]["banner_bytes"], results[1]["banner_truncated"]) == (1024, True)
    assert results[4]["banner_error"] == {
        "type": "ConnectionRefusedError",
        "message": "Connection refused",
        "errno": 111,
        "winerror": 10061,
        "category": "connection_refused",
    }


def test_json_banner_text_is_escaped_ascii_and_recovers_the_exact_bytes() -> None:
    data = b"\x1b]0;owned\x07\r\x00\xe9\\\n"
    text = format_json(_summary(_open(80, BannerInfo(BannerStatus.RECEIVED, data))))
    assert text.isascii()
    assert "\\u001b" not in text  # no raw control character even after JSON decoding
    banner = json.loads(text)["results"][0]["banner"]
    assert all(" " <= char <= "~" for char in banner)
    assert banner.encode("ascii").decode("unicode_escape").encode("latin-1") == data


def test_json_original_values_do_not_depend_on_banners() -> None:
    plain = _summary(*(dataclasses.replace(r, banner=None) for r in BANNERS.results))

    def without_banner(summary: ScanSummary) -> list[dict[str, object]]:
        return [
            {key: value for key, value in item.items() if not key.startswith("banner")}
            for item in to_json_obj(summary)["results"]  # type: ignore[attr-defined]
        ]

    assert without_banner(BANNERS) == without_banner(plain)


def test_json_banner_interrupted_tells_the_two_interruptions_apart() -> None:
    # P4.4 added the key: before it, JSON could not show that the port
    # results were complete after Ctrl+C during banner collection.
    banner = ScanSummary(START, END, BANNERS.results, interrupted=True, banner_interrupted=True)
    scan = ScanSummary(START, END, BANNERS.results, interrupted=True)
    for summary, expected in ((banner, True), (scan, False), (BANNERS, False)):
        data = to_json_obj(summary)
        assert list(data) == TOP_LEVEL_KEYS
        assert data["interrupted"] is summary.interrupted
        assert data["banner_interrupted"] is expected


def test_text_banner_section() -> None:
    lines = format_text(BANNERS).splitlines()
    start = lines.index(BANNER_HEADING)
    assert lines[start - 1] == ""
    assert lines[start + 1 : start + 9] == [
        "  127.0.0.1:21   received     220 ready\\r\\n",
        "  [::1]:22       received     " + "x" * TEXT_BANNER_LIMIT + "...",
        "  127.0.0.1:25   no_data",
        "  127.0.0.1:80   timeout",
        "  127.0.0.1:110  error",
        "  127.0.0.1:143  skipped",
        "  127.0.0.1:993  interrupted",
        BANNER_CUT_NOTE,
    ]
    # The banner error is explained after the banner section.
    assert lines[start + 9 :] == [
        "",
        ERROR_HEADING,
        "  Banner reads: 1 connection_refused",
        *ERROR_EXPLANATIONS[ErrorCategory.CONNECTION_REFUSED],
    ]
    assert "not verified" in BANNER_HEADING
    assert "JSON and CSV" in BANNER_CUT_NOTE


def test_text_without_banners_has_no_banner_section() -> None:
    plain = _summary(*(dataclasses.replace(r, banner=None) for r in BANNERS.results))
    text = format_text(plain)
    assert BANNER_HEADING not in text
    assert format_text(SAMPLE) == TEXT_SNAPSHOT
    # The table itself is the same with or without banners.
    assert format_text(BANNERS).startswith(text.rstrip("\n"))


def test_text_banner_cut_never_splits_an_escape() -> None:
    data = b"a" * (TEXT_BANNER_LIMIT - 1) + b"\x1b[31m\n"
    lines = format_text(_summary(_open(80, BannerInfo(BannerStatus.RECEIVED, data)))).splitlines()
    assert lines[-2].endswith("a\\x1b...")
    assert lines[-1] == BANNER_CUT_NOTE
    exact = b"b" * TEXT_BANNER_LIMIT
    text = format_text(_summary(_open(80, BannerInfo(BannerStatus.RECEIVED, exact))))
    assert text.splitlines()[-1].endswith("b" * TEXT_BANNER_LIMIT)
    assert BANNER_CUT_NOTE not in text


def test_text_hostile_banner_cannot_reach_the_terminal() -> None:
    data = b"\x1b[2J\x1b]0;title\x07\rFAKE row\x08\x7f\x9b\xe2\x80\xae\n"
    text = format_text(_summary(_open(80, BannerInfo(BannerStatus.RECEIVED, data))))
    assert text.isascii()
    assert all(" " <= char <= "~" for line in text.splitlines() for char in line)
    assert "\\x1b[2J\\x1b]0;title\\x07\\rFAKE row\\x08\\x7f\\x9b\\xe2\\x80\\xae\\n" in text


def test_text_banner_section_shows_only_rows_with_banner_information() -> None:
    summary = _summary(
        _open(21, None),
        _open(22, BannerInfo(BannerStatus.TIMEOUT)),
        ScanResult("missing.test", None, None, ScanStatus.UNRESOLVED),
    )
    lines = format_text(summary).splitlines()
    assert lines[lines.index(BANNER_HEADING) + 1 :] == [
        "  127.0.0.1:22  timeout",
        "",
        ERROR_HEADING,
        "  Name lookups: 1 other",  # an unresolved result without error information
        *ERROR_EXPLANATIONS[ErrorCategory.OTHER],
    ]


def test_text_interruption_lines() -> None:
    scan = ScanSummary(START, END, SAMPLE.results, interrupted=True)
    banner = ScanSummary(START, END, BANNERS.results, interrupted=True, banner_interrupted=True)
    assert INTERRUPTED_LINE in format_text(scan).splitlines()
    assert BANNER_INTERRUPTED_LINE in format_text(banner).splitlines()
    assert INTERRUPTED_LINE not in format_text(banner)
    assert INTERRUPTED_LINE == "INTERRUPTED: partial results; the scan did not finish"
    assert "port results are complete" in BANNER_INTERRUPTED_LINE


def test_reports_with_banners_are_ascii() -> None:
    hostile = _summary(_open(80, BannerInfo(BannerStatus.RECEIVED, bytes(range(256)))))
    for summary in (BANNERS, hostile):
        for fmt in FORMATS:
            assert render(summary, fmt, show_closed=True).isascii()
