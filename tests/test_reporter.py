import io
import json
from datetime import UTC, datetime

import pytest

from netsentinel import __version__
from netsentinel.errors import ReportError
from netsentinel.models import ErrorInfo, ScanResult, ScanStatus, ScanSummary
from netsentinel.reporter import (
    SCHEMA_VERSION,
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
    ScanResult("localhost", "127.0.0.1", 22, ScanStatus.OPEN, 1.5),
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
        render(SAMPLE, "csv")


def test_write_report_to_stream() -> None:
    stream = io.StringIO()
    write_report(SAMPLE, stream, "json")
    assert json.loads(stream.getvalue())["tool"] == "netsentinel"
