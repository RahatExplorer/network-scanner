"""Structured error categories (P4.4): derivation, counts and every report format.

Categories are derived from error information already recorded; nothing
here may add a probe or a lookup. Every scan runs on the fake DNS and fake
sockets from conftest.py, whose autouse guard fails any test that tries to
contact a real address.
"""

import csv
import dataclasses
import errno
import io
import itertools
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from netsentinel import cli
from netsentinel.models import (
    RESOLUTION_ERROR_CATEGORIES,
    SOCKET_ERROR_CATEGORIES,
    BannerInfo,
    BannerStatus,
    ErrorCategory,
    ErrorInfo,
    ScanResult,
    ScanStatus,
    ScanSummary,
    resolution_error_category,
    socket_error_category,
)
from netsentinel.reporter import (
    CSV_COLUMNS,
    DISCOVERY_CSV_COLUMNS,
    ERROR_EXPLANATIONS,
    ERROR_HEADING,
    ERROR_SOURCES,
    error_counts,
    format_csv,
    format_json,
    format_text,
    render,
    to_json_obj,
)
from netsentinel.service import ScanDeps

C = ErrorCategory
START = datetime(2026, 1, 1, tzinfo=UTC)
END = datetime(2026, 1, 1, 0, 0, 3, tzinfo=UTC)

# errno numbers and names as each system defines them (Linux: asm-generic
# errno.h; macOS: sys/errno.h; Windows: the CRT and Winsock numbers that
# Python's errno module lists). They are written out so every system's
# mapping is tested on every system.
LINUX = {
    1: "EPERM",
    12: "ENOMEM",
    13: "EACCES",
    22: "EINVAL",
    23: "ENFILE",
    24: "EMFILE",
    97: "EAFNOSUPPORT",
    98: "EADDRINUSE",
    99: "EADDRNOTAVAIL",
    100: "ENETDOWN",
    101: "ENETUNREACH",
    103: "ECONNABORTED",
    104: "ECONNRESET",
    105: "ENOBUFS",
    110: "ETIMEDOUT",
    111: "ECONNREFUSED",
    112: "EHOSTDOWN",
    113: "EHOSTUNREACH",
}
MACOS = {
    1: "EPERM",
    12: "ENOMEM",
    13: "EACCES",
    22: "EINVAL",
    23: "ENFILE",
    24: "EMFILE",
    47: "EAFNOSUPPORT",
    48: "EADDRINUSE",
    49: "EADDRNOTAVAIL",
    50: "ENETDOWN",
    51: "ENETUNREACH",
    53: "ECONNABORTED",
    54: "ECONNRESET",
    55: "ENOBUFS",
    60: "ETIMEDOUT",
    61: "ECONNREFUSED",
    64: "EHOSTDOWN",
    65: "EHOSTUNREACH",
}
WINDOWS = {
    12: "ENOMEM",
    13: "EACCES",
    22: "EINVAL",
    24: "EMFILE",
    10013: "WSAEACCES",
    10024: "WSAEMFILE",
    10047: "WSAEAFNOSUPPORT",
    10048: "WSAEADDRINUSE",
    10049: "WSAEADDRNOTAVAIL",
    10050: "WSAENETDOWN",
    10051: "WSAENETUNREACH",
    10053: "WSAECONNABORTED",
    10054: "WSAECONNRESET",
    10055: "WSAENOBUFS",
    10060: "WSAETIMEDOUT",
    10061: "WSAECONNREFUSED",
    10064: "WSAEHOSTDOWN",
    10065: "WSAEHOSTUNREACH",
}
EXPECTED_BY_NAME = {
    "EPERM": C.PERMISSION_DENIED,
    "EACCES": C.PERMISSION_DENIED,
    "WSAEACCES": C.PERMISSION_DENIED,
    "ENOMEM": C.LOCAL_RESOURCES,
    "ENFILE": C.LOCAL_RESOURCES,
    "EMFILE": C.LOCAL_RESOURCES,
    "ENOBUFS": C.LOCAL_RESOURCES,
    "WSAEMFILE": C.LOCAL_RESOURCES,
    "WSAENOBUFS": C.LOCAL_RESOURCES,
    "EAFNOSUPPORT": C.ADDRESS_UNAVAILABLE,
    "EADDRNOTAVAIL": C.ADDRESS_UNAVAILABLE,
    "WSAEAFNOSUPPORT": C.ADDRESS_UNAVAILABLE,
    "WSAEADDRNOTAVAIL": C.ADDRESS_UNAVAILABLE,
    "EHOSTUNREACH": C.HOST_UNREACHABLE,
    "EHOSTDOWN": C.HOST_UNREACHABLE,
    "WSAEHOSTUNREACH": C.HOST_UNREACHABLE,
    "WSAEHOSTDOWN": C.HOST_UNREACHABLE,
    "ENETUNREACH": C.NETWORK_UNREACHABLE,
    "ENETDOWN": C.NETWORK_UNREACHABLE,
    "WSAENETUNREACH": C.NETWORK_UNREACHABLE,
    "WSAENETDOWN": C.NETWORK_UNREACHABLE,
    "ECONNREFUSED": C.CONNECTION_REFUSED,
    "WSAECONNREFUSED": C.CONNECTION_REFUSED,
    "ECONNRESET": C.CONNECTION_RESET,
    "ECONNABORTED": C.CONNECTION_RESET,
    "WSAECONNRESET": C.CONNECTION_RESET,
    "WSAECONNABORTED": C.CONNECTION_RESET,
    # Deliberately not categorised: they say nothing reliable about a cause.
    "EINVAL": C.OTHER,
    "EADDRINUSE": C.OTHER,
    "WSAEADDRINUSE": C.OTHER,
    "ETIMEDOUT": C.OTHER,
    "WSAETIMEDOUT": C.OTHER,
}


def _err(errno_value: object = None, winerror: object = None, **fields: Any) -> ErrorInfo:
    base: dict[str, Any] = {"type_name": "OSError", "message": "m"}
    base.update(fields)
    return ErrorInfo(errno=errno_value, winerror=winerror, **base)  # type: ignore[arg-type]


# --- the categories -------------------------------------------------------------------


def test_category_values_are_stable() -> None:
    assert [str(kind) for kind in ErrorCategory] == [
        "resolution_failed",
        "resolution_timeout",
        "resolution_capacity",
        "permission_denied",
        "local_resources",
        "address_unavailable",
        "host_unreachable",
        "network_unreachable",
        "connection_refused",
        "connection_reset",
        "other",
    ]
    assert RESOLUTION_ERROR_CATEGORIES == (
        C.RESOLUTION_FAILED,
        C.RESOLUTION_TIMEOUT,
        C.RESOLUTION_CAPACITY,
        C.OTHER,
    )
    assert set(SOCKET_ERROR_CATEGORIES) == set(ErrorCategory) - set(RESOLUTION_ERROR_CATEGORIES) | {
        C.OTHER
    }
    assert SOCKET_ERROR_CATEGORIES[-1] is C.OTHER


@pytest.mark.parametrize(
    ("table", "code"),
    [(table, code) for table in (LINUX, MACOS, WINDOWS) for code in table],
    ids=lambda value: str(value) if isinstance(value, int) else None,
)
def test_errno_mapping_for_linux_macos_and_windows(table: dict[int, str], code: int) -> None:
    expected = EXPECTED_BY_NAME[table[code]]
    assert socket_error_category(_err(code), table) is expected
    # Windows sets winerror to the same Winsock number as errno.
    if code >= 10000:
        assert socket_error_category(_err(code, code), table) is expected
        assert socket_error_category(_err(None, code), {}) is expected


def test_the_same_number_means_different_errors_on_different_systems() -> None:
    # 65 is EHOSTUNREACH on macOS but not an error number Linux knows here,
    # and 113 is EHOSTUNREACH on Linux but nothing on macOS.
    assert socket_error_category(_err(65), MACOS) is C.HOST_UNREACHABLE
    assert socket_error_category(_err(65), LINUX) is C.OTHER
    assert socket_error_category(_err(113), LINUX) is C.HOST_UNREACHABLE
    assert socket_error_category(_err(113), MACOS) is C.OTHER
    # 111 is ECONNREFUSED on Linux, ECONNRESET is 54 on macOS.
    assert socket_error_category(_err(111), LINUX) is C.CONNECTION_REFUSED
    assert socket_error_category(_err(54), MACOS) is C.CONNECTION_RESET


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("EACCES", C.PERMISSION_DENIED),
        ("EMFILE", C.LOCAL_RESOURCES),
        ("ENOBUFS", C.LOCAL_RESOURCES),
        ("EADDRNOTAVAIL", C.ADDRESS_UNAVAILABLE),
        ("EAFNOSUPPORT", C.ADDRESS_UNAVAILABLE),
        ("EHOSTUNREACH", C.HOST_UNREACHABLE),
        ("ENETUNREACH", C.NETWORK_UNREACHABLE),
        ("ECONNREFUSED", C.CONNECTION_REFUSED),
        ("ECONNRESET", C.CONNECTION_RESET),
        ("ECONNABORTED", C.CONNECTION_RESET),
        ("ETIMEDOUT", C.OTHER),
    ],
)
def test_the_running_system_uses_its_own_error_numbers(name: str, expected: ErrorCategory) -> None:
    # The default table is this system's errno.errorcode, so the errno
    # module's own constant always maps, whatever its number is here.
    code = getattr(errno, name)
    assert socket_error_category(_err(code)) is expected
    exc = OSError(code, "any text")
    assert socket_error_category(ErrorInfo.from_exception(exc)) is expected


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="winerror is populated only on Windows")
@pytest.mark.parametrize(
    ("winerror", "expected"),
    [
        (10065, C.HOST_UNREACHABLE),
        (10051, C.NETWORK_UNREACHABLE),
        (10013, C.PERMISSION_DENIED),  # Python sets errno 13 (EACCES) for this one
        (10055, C.LOCAL_RESOURCES),
        (10054, C.CONNECTION_RESET),
        (10061, C.CONNECTION_REFUSED),
        (10060, C.OTHER),
    ],
)
def test_real_windows_exceptions(winerror: int, expected: ErrorCategory) -> None:
    info = ErrorInfo.from_exception(OSError(0, "localized text", None, winerror))
    assert info.winerror == winerror
    assert socket_error_category(info) is expected


@pytest.mark.parametrize(
    "error",
    [
        _err(),  # no codes at all
        _err(0),
        _err(-113),
        _err(99999),
        _err(10**40),
        _err(None, 12345),  # not a Winsock error NetSentinel lists
        _err(True),  # a bool is not an error number
        _err("113"),
        _err(113.0),
        _err(None, "10065"),
        _err([113]),  # unhashable: must not raise
        _err(None, {10065: 1}),
    ],
)
def test_missing_unknown_or_malformed_codes_are_other(error: ErrorInfo) -> None:
    assert socket_error_category(error, LINUX) is C.OTHER


def test_contradictory_codes_are_other_and_one_unknown_code_is_ignored() -> None:
    assert socket_error_category(_err(10065, 10054), WINDOWS) is C.OTHER
    assert socket_error_category(_err(13, 10065), WINDOWS) is C.OTHER
    assert socket_error_category(_err(13, 10013), WINDOWS) is C.PERMISSION_DENIED
    assert socket_error_category(_err(5, 10065), WINDOWS) is C.HOST_UNREACHABLE
    assert socket_error_category(_err(113, 99999), LINUX) is C.HOST_UNREACHABLE


def test_message_and_type_name_never_decide_a_socket_category() -> None:
    for message in ("No route to host", "Keine Route zum Zielrechner", "", "\x1b[31m"):
        assert socket_error_category(_err(113, message=message), LINUX) is C.HOST_UNREACHABLE
        assert socket_error_category(_err(message=message), LINUX) is C.OTHER
    for type_name in ("ConnectionRefusedError", "ResolutionError", "PermissionError", ""):
        assert socket_error_category(_err(type_name=type_name), LINUX) is C.OTHER


@pytest.mark.parametrize(
    ("type_name", "expected"),
    [
        ("ResolutionError", C.RESOLUTION_FAILED),
        ("ResolutionTimeout", C.RESOLUTION_TIMEOUT),
        ("ResolutionCapacityError", C.RESOLUTION_CAPACITY),
        ("NoResolvableTargets", C.OTHER),
        ("gaierror", C.OTHER),
        ("resolutionerror", C.OTHER),
        ("", C.OTHER),
        (None, C.OTHER),
        (["ResolutionError"], C.OTHER),
    ],
)
def test_resolution_categories_come_from_the_error_class(
    type_name: object, expected: ErrorCategory
) -> None:
    error = ErrorInfo(type_name, "could not resolve", 10065, 10065)  # type: ignore[arg-type]
    assert resolution_error_category(error) is expected


def test_resolution_class_names_match_the_real_classes() -> None:
    from netsentinel import errors

    assert errors.ResolutionError.__name__ == "ResolutionError"
    assert errors.ResolutionTimeout.__name__ == "ResolutionTimeout"
    assert errors.ResolutionCapacityError.__name__ == "ResolutionCapacityError"


# --- categories on results and banners ------------------------------------------------


def test_result_category_depends_on_status_and_is_never_stored() -> None:
    names = {field.name for field in dataclasses.fields(ScanResult)}
    assert "error_category" not in names
    assert "category" not in names
    assert "error_category" not in {field.name for field in dataclasses.fields(BannerInfo)}
    unresolved = ScanResult("t", None, None, ScanStatus.UNRESOLVED, error=_err(113, 10065))
    assert unresolved.error_category is C.OTHER  # an OSError type is not a lookup error
    named = dataclasses.replace(unresolved, error=ErrorInfo("ResolutionTimeout", "slow"))
    assert named.error_category is C.RESOLUTION_TIMEOUT
    assert dataclasses.replace(unresolved, error=None).error_category is C.OTHER
    failed = ScanResult("t", "10.0.0.1", 80, ScanStatus.ERROR, 1.0, _err(None, 10065))
    assert failed.error_category is C.HOST_UNREACHABLE
    assert dataclasses.replace(failed, error=None).error_category is C.OTHER
    for status in (ScanStatus.OPEN, ScanStatus.CLOSED, ScanStatus.FILTERED):
        plain = ScanResult("t", "10.0.0.1", 80, status, 1.0)
        assert plain.error_category is None
        assert dataclasses.replace(plain, error=_err(None, 10054)).error_category is (
            C.CONNECTION_RESET
        )


def test_banner_category() -> None:
    assert BannerInfo(BannerStatus.TIMEOUT).error_category is None
    failed = BannerInfo(BannerStatus.ERROR, error=_err(None, 10061))
    assert failed.error_category is C.CONNECTION_REFUSED


def test_json_keeps_the_raw_error_and_appends_the_category() -> None:
    error = ErrorInfo("OSError", "Zugriff verweigert", 13, 10013)
    result = ScanResult("t", "10.0.0.1", 80, ScanStatus.ERROR, 1.0, error)
    assert result.to_dict()["error"] == {
        "type": "OSError",
        "message": "Zugriff verweigert",
        "errno": 13,
        "winerror": 10013,
        "category": "permission_denied",
    }
    assert error.to_dict() == {
        "type": "OSError",
        "message": "Zugriff verweigert",
        "errno": 13,
        "winerror": 10013,
    }
    banner = BannerInfo(
        BannerStatus.ERROR, error=ErrorInfo("ConnectionResetError", "x", None, 10054)
    )
    opened = ScanResult("t", "10.0.0.1", 80, ScanStatus.OPEN, 1.0, banner=banner)
    assert opened.to_dict()["banner_error"] == {
        "type": "ConnectionResetError",
        "message": "x",
        "errno": None,
        "winerror": 10054,
        "category": "connection_reset",
    }
    assert opened.to_dict()["error"] is None


# --- counts ---------------------------------------------------------------------------


def _summary(*results: ScanResult, **fields: Any) -> ScanSummary:
    return ScanSummary(START, END, results, **fields)


def _open(port: int, banner: BannerInfo | None = None) -> ScanResult:
    return ScanResult("h", "10.0.0.1", port, ScanStatus.OPEN, 1.0, service=None, banner=banner)


MIXED = _summary(
    _open(21, BannerInfo(BannerStatus.ERROR, error=_err(None, 10054))),
    _open(22, BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-x\n")),
    _open(25, BannerInfo(BannerStatus.ERROR, error=_err())),
    ScanResult("h", "10.0.0.1", 23, ScanStatus.CLOSED, 1.0),
    ScanResult("h", "10.0.0.1", 24, ScanStatus.FILTERED, 1.0),
    ScanResult("h", "10.0.0.1", 80, ScanStatus.ERROR, 1.0, _err(None, 10065)),
    ScanResult("h", "10.0.0.1", 81, ScanStatus.ERROR, 1.0, _err(None, 10065)),
    ScanResult("h", "10.0.0.1", 82, ScanStatus.ERROR, 1.0, _err(None, 10013)),
    ScanResult("h", "10.0.0.1", 83, ScanStatus.ERROR, 1.0, _err()),
    ScanResult(
        "gone.test", None, None, ScanStatus.UNRESOLVED, error=ErrorInfo("ResolutionError", "x")
    ),
    ScanResult(
        "slow.test", None, None, ScanStatus.UNRESOLVED, error=ErrorInfo("ResolutionTimeout", "y")
    ),
)


def test_counts_are_separated_by_source_and_match_the_status_counts() -> None:
    counts = error_counts(MIXED)
    assert list(counts) == ["port", "resolution", "banner"]
    assert list(counts["port"]) == list(SOCKET_ERROR_CATEGORIES)
    assert list(counts["resolution"]) == list(RESOLUTION_ERROR_CATEGORIES)
    assert list(counts["banner"]) == list(SOCKET_ERROR_CATEGORIES)
    nonzero = {key: {k: v for k, v in kinds.items() if v} for key, kinds in counts.items()}
    assert nonzero == {
        "port": {C.PERMISSION_DENIED: 1, C.HOST_UNREACHABLE: 2, C.OTHER: 1},
        "resolution": {C.RESOLUTION_FAILED: 1, C.RESOLUTION_TIMEOUT: 1},
        "banner": {C.CONNECTION_RESET: 1, C.OTHER: 1},
    }
    status = MIXED.counts()
    assert sum(counts["port"].values()) == status[ScanStatus.ERROR]
    assert sum(counts["resolution"].values()) == status[ScanStatus.UNRESOLVED]
    banner_errors = sum(r.banner_status == "error" for r in MIXED.results)
    assert sum(counts["banner"].values()) == banner_errors


def test_an_open_port_with_a_banner_error_is_counted_once_and_only_as_a_banner_error() -> None:
    counts = error_counts(
        _summary(_open(80, BannerInfo(BannerStatus.ERROR, error=_err(None, 10054))))
    )
    assert sum(counts["port"].values()) == sum(counts["resolution"].values()) == 0
    assert counts["banner"][C.CONNECTION_RESET] == 1


def test_an_error_on_a_status_that_never_has_one_is_not_counted() -> None:
    odd = ScanResult("h", "10.0.0.1", 80, ScanStatus.FILTERED, 1.0, _err(None, 10065))
    counts = error_counts(_summary(odd))
    assert all(count == 0 for kinds in counts.values() for count in kinds.values())


def test_json_counts_are_the_same_numbers_as_strings() -> None:
    data = to_json_obj(MIXED)
    assert data["error_counts"] == {
        key: {str(kind): count for kind, count in kinds.items()}
        for key, kinds in error_counts(MIXED).items()
    }
    assert list(data)[-3:] == ["scan_profile", "banner_interrupted", "error_counts"]


# --- text -----------------------------------------------------------------------------


def test_text_section_for_mixed_errors() -> None:
    lines = format_text(MIXED).splitlines()
    start = lines.index(ERROR_HEADING)
    assert lines[start - 1] == ""
    assert lines[start:] == [
        ERROR_HEADING,
        "  Port probes: 1 permission_denied, 2 host_unreachable, 1 other",
        "  Name lookups: 1 resolution_failed, 1 resolution_timeout",
        "  Banner reads: 1 connection_reset, 1 other",
        *ERROR_EXPLANATIONS[C.RESOLUTION_FAILED],
        *ERROR_EXPLANATIONS[C.RESOLUTION_TIMEOUT],
        *ERROR_EXPLANATIONS[C.PERMISSION_DENIED],
        *ERROR_EXPLANATIONS[C.HOST_UNREACHABLE],
        *ERROR_EXPLANATIONS[C.CONNECTION_RESET],
        *ERROR_EXPLANATIONS[C.OTHER],  # once, although two sources had it
    ]


@pytest.mark.parametrize(
    "summary",
    [
        _summary(),
        _summary(_open(22), _open(80)),
        _summary(ScanResult("h", "10.0.0.1", 23, ScanStatus.CLOSED, 1.0)),
        _summary(ScanResult("h", "10.0.0.1", 23, ScanStatus.FILTERED, 1.0), interrupted=True),
        _summary(_open(22, BannerInfo(BannerStatus.TIMEOUT))),
    ],
    ids=["empty", "all-open", "all-closed", "interrupted", "banner-timeout"],
)
def test_text_without_errors_has_no_section(summary: ScanSummary) -> None:
    text = format_text(summary)
    assert ERROR_HEADING not in text
    assert all(note not in text for lines in ERROR_EXPLANATIONS.values() for note in lines)
    assert all(count == 0 for kinds in error_counts(summary).values() for count in kinds.values())


def test_explanations_are_complete_cautious_ascii_and_short() -> None:
    assert set(ERROR_EXPLANATIONS) == set(ErrorCategory)
    assert [source[0] for source in ERROR_SOURCES] == ["port", "resolution", "banner"]
    for kind, lines in ERROR_EXPLANATIONS.items():
        assert lines[0].startswith(f"{kind}: ")
        assert all(line.startswith("  ") for line in lines[1:])
        for line in lines:
            assert line.isascii()
            assert len(line) <= 79
        text = " ".join(lines).lower()
        assert "offline" not in text
        assert "is down" not in text or "does not prove the host is down" in text
    assert ERROR_HEADING.isascii()
    assert len(ERROR_HEADING) <= 79


def test_text_section_is_after_banners_and_before_host_discovery() -> None:
    import ipaddress

    from netsentinel.discovery import build_host_evidence
    from netsentinel.models import Target
    from netsentinel.resolver import resolve_literal

    target = Target("10.0.0.1", (resolve_literal(ipaddress.ip_address("10.0.0.1")),))
    banner = BannerInfo(BannerStatus.ERROR, error=_err(None, 10054))
    results = (
        ScanResult("10.0.0.1", "10.0.0.1", 21, ScanStatus.OPEN, 1.0, banner=banner),
        ScanResult("10.0.0.1", "10.0.0.1", 80, ScanStatus.ERROR, 1.0, _err(None, 10065)),
    )
    hosts = build_host_evidence([target], (21, 80), results, complete=True)
    lines = format_text(_summary(*results, hosts=hosts)).splitlines()
    banners = next(i for i, line in enumerate(lines) if line.startswith("Banners"))
    errors = lines.index(ERROR_HEADING)
    discovery = next(i for i, line in enumerate(lines) if line.startswith("Host discovery"))
    assert banners < errors < discovery


# --- CSV ------------------------------------------------------------------------------


def _rows(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text, newline="")))


def test_csv_columns_are_appended_and_host_classification_stays_last() -> None:
    assert CSV_COLUMNS[-3:] == ("scan_profile", "error_category", "banner_error_category")
    assert (*CSV_COLUMNS, "host_classification") == DISCOVERY_CSV_COLUMNS


def test_csv_category_cells() -> None:
    rows = _rows(format_csv(MIXED))
    assert [(r["error_category"], r["banner_error_category"]) for r in rows] == [
        ("", "connection_reset"),
        ("", ""),
        ("", "other"),
        ("", ""),
        ("", ""),
        ("host_unreachable", ""),
        ("host_unreachable", ""),
        ("permission_denied", ""),
        ("other", ""),
        ("resolution_failed", ""),
        ("resolution_timeout", ""),
    ]


@pytest.mark.parametrize(
    "message",
    ["=cmd|' /C calc'!A0", "+1", "-1", "@SUM(A1)", "\x1b[2J\r\nFAKE", "caf\u00e9", 'a,"b"'],
)
def test_hostile_messages_do_not_change_categories_and_stay_safe(message: str) -> None:
    summary = _summary(
        ScanResult("h", "10.0.0.1", 80, ScanStatus.ERROR, 1.0, _err(None, 10065, message=message)),
        _open(21, BannerInfo(BannerStatus.ERROR, error=_err(None, 10054, message=message))),
        ScanResult(
            "x.test", None, None, ScanStatus.UNRESOLVED, error=ErrorInfo("ResolutionError", message)
        ),
    )
    for fmt in ("text", "json", "csv"):
        text = render(summary, fmt, show_closed=True)
        assert text.isascii()
        assert "\x1b" not in text
    rows = _rows(format_csv(summary))
    assert [r["error_category"] for r in rows] == ["host_unreachable", "", "resolution_failed"]
    assert [r["banner_error_category"] for r in rows] == ["", "connection_reset", ""]
    # Category values are fixed words, so they never need the formula guard.
    for kind in ErrorCategory:
        assert str(kind)[0].isalpha()
        assert str(kind).isascii()
    data = json.loads(format_json(summary))
    assert [r["error"]["category"] for r in data["results"] if r["error"]] == [
        "host_unreachable",
        "resolution_failed",
    ]


def test_all_formats_agree() -> None:
    data = to_json_obj(MIXED)
    results = data["results"]
    assert isinstance(results, list)
    rows = _rows(format_csv(MIXED))
    for result, item, row in zip(MIXED.results, results, rows, strict=True):
        category = "" if result.error is None else str(result.error_category)
        assert row["error_category"] == category
        assert (item["error"] or {}).get("category", "") == category
        banner = result.banner
        banner_category = (
            "" if banner is None or banner.error is None else str(banner.error_category)
        )
        assert row["banner_error_category"] == banner_category
        assert (item["banner_error"] or {}).get("category", "") == banner_category
    counts = data["error_counts"]
    assert isinstance(counts, dict)
    text = format_text(MIXED)
    for key, label, _kinds in ERROR_SOURCES:
        shown = ", ".join(f"{n} {kind}" for kind, n in counts[key].items() if n)
        assert f"  {label}: {shown}" in text


def test_reports_are_deterministic() -> None:
    for fmt in ("text", "json", "csv"):
        assert render(MIXED, fmt) == render(MIXED, fmt)


# --- the command line on fake sockets -------------------------------------------------


class Run:
    def __init__(self, code: int, out: str, err: str) -> None:
        self.code, self.out, self.err = code, out, err


@pytest.fixture(autouse=True)
def work_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _deps(net: Any, dns: Any) -> ScanDeps:
    seconds = itertools.count()
    return ScanDeps(
        getaddrinfo=dns,
        socket_factory=net,
        now=lambda: START + timedelta(seconds=next(seconds)),
        clock=itertools.count(100, 0.25).__next__,
    )


@pytest.fixture
def run(fake_dns: Callable[..., Any], fake_network: Callable[..., Any]) -> Callable[..., Run]:
    def _run(argv: list[str], *, dns: Any = None, net: Any = None) -> Run:
        out, err = io.StringIO(), io.StringIO()
        deps = _deps(net if net is not None else fake_network(), dns or fake_dns())
        code = cli.main(argv, stdout=out, stderr=err, deps=deps)
        return Run(code, out.getvalue(), err.getvalue())

    return _run


def test_scan_errors_are_categorised_without_extra_activity(
    run: Callable[..., Run], fake_network: Callable[..., Any], fake_dns: Callable[..., Any]
) -> None:
    outcomes = {
        ("127.0.0.1", 22): None,
        ("127.0.0.1", 80): OSError(errno.EHOSTUNREACH, "No route to host"),
        ("127.0.0.1", 81): OSError(errno.ENETUNREACH, "Network is unreachable"),
        ("127.0.0.1", 82): OSError(errno.EACCES, "Permission denied"),
        ("127.0.0.1", 83): OSError(errno.EINVAL, "Invalid argument"),
    }
    argv = ["-p", "22,23,80-83", "--banner", "127.0.0.1", "missing.test"]
    later = {("127.0.0.1", 22): OSError(errno.ECONNRESET, "reset")}
    logs = []
    outputs = {}
    for fmt in ("text", "json", "csv"):
        net, dns = fake_network(outcomes, later=later), fake_dns()
        result = run([*argv, "--format", fmt], net=net, dns=dns)
        assert result.code == 0, result.err
        logs.append((net.connects, dns.calls))
        outputs[fmt] = result.out
    # Six probes and one banner connection, the same in every format.
    assert all(log == logs[0] for log in logs)
    assert len(logs[0][0]) == 7
    data = json.loads(outputs["json"])
    assert data["error_counts"]["port"] == {
        "permission_denied": 1,
        "local_resources": 0,
        "address_unavailable": 0,
        "host_unreachable": 1,
        "network_unreachable": 1,
        "connection_refused": 0,
        "connection_reset": 0,
        "other": 1,
    }
    assert data["error_counts"]["resolution"]["resolution_failed"] == 1
    assert data["error_counts"]["banner"]["connection_reset"] == 1
    assert data["banner_interrupted"] is False
    rows = _rows(outputs["csv"])
    assert [r["error_category"] for r in rows] == [
        "",
        "",
        "host_unreachable",
        "network_unreachable",
        "permission_denied",
        "other",
        "resolution_failed",
    ]
    assert rows[0]["banner_error_category"] == "connection_reset"
    assert (
        "  Port probes: 1 permission_denied, 1 host_unreachable, 1 network_unreachable, 1 other"
        in (outputs["text"].splitlines())
    )


def test_local_socket_failures_are_local_categories(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    for code, expected in (
        (errno.EMFILE, "local_resources"),
        (errno.EAFNOSUPPORT, "address_unavailable"),
    ):
        net = fake_network(create_error=OSError(code, "local"))
        result = run(["-p", "80,81", "--format", "csv", "127.0.0.1"], net=net)
        assert result.code == 0, result.err
        assert [r["error_category"] for r in _rows(result.out)] == [expected, expected]
        assert net.connects == []


def test_a_refusal_without_an_error_number_is_other_not_guessed(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network({("127.0.0.1", 22): None}, later={("127.0.0.1", 22): ConnectionRefusedError})
    result = run(["-p", "22", "--banner", "--format", "csv", "127.0.0.1"], net=net)
    assert _rows(result.out)[0]["banner_error_category"] == "other"
    net = fake_network(
        {("127.0.0.1", 22): None},
        later={("127.0.0.1", 22): OSError(errno.ECONNREFUSED, "refused")},
    )
    result = run(["-p", "22", "--banner", "--format", "csv", "127.0.0.1"], net=net)
    assert _rows(result.out)[0]["banner_error_category"] == "connection_refused"


def test_json_tells_a_banner_interruption_from_a_scan_interruption(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    # Ctrl+C while reading a banner: every port was scanned.
    net = fake_network({("127.0.0.1", 22): None}, replies={("127.0.0.1", 22): [KeyboardInterrupt]})
    banner = run(["-p", "22,23", "--banner", "--format", "json", "127.0.0.1"], net=net)
    # Ctrl+C during the port scan, also with --banner.
    net = fake_network({("127.0.0.1", 22): None, ("127.0.0.1", 23): KeyboardInterrupt})
    scan = run(["-p", "22,23", "--banner", "--format", "json", "127.0.0.1"], net=net)
    assert banner.code == scan.code == cli.EXIT_INTERRUPTED
    banner_data, scan_data = json.loads(banner.out), json.loads(scan.out)
    assert (banner_data["interrupted"], banner_data["banner_interrupted"]) == (True, True)
    assert (scan_data["interrupted"], scan_data["banner_interrupted"]) == (True, False)
    # The per-result banner status alone could not tell them apart.
    assert banner_data["results"][0]["banner_status"] == "interrupted"
    assert scan_data["results"][0]["banner_status"] == "interrupted"


def test_discovery_and_profile_reports_keep_their_layout(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    outcomes = {("127.0.0.1", 22): None, ("127.0.0.1", 80): OSError(errno.EHOSTUNREACH, "x")}
    argv = ["--profile", "quick", "--discover", "127.0.0.1"]
    data = json.loads(run([*argv, "--format", "json"], net=fake_network(outcomes)).out)
    assert list(data)[-4:] == [
        "scan_profile",
        "banner_interrupted",
        "error_counts",
        "host_discovery",
    ]
    assert data["scan_profile"] == "quick"
    assert data["error_counts"]["port"]["host_unreachable"] == 1
    assert data["host_discovery"]["hosts"][0]["classification"] == "tcp_responsive"
    text = run([*argv, "--format", "csv"], net=fake_network(outcomes)).out
    header = text.splitlines()[0].split(",")
    assert header == list(DISCOVERY_CSV_COLUMNS)
    assert header[-3:] == ["error_category", "banner_error_category", "host_classification"]
    row = next(r for r in _rows(text) if r["port"] == "80")
    assert (row["error_category"], row["host_classification"]) == (
        "host_unreachable",
        "tcp_responsive",
    )
