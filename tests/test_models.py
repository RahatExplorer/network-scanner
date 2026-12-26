import dataclasses
import enum
import errno
import ipaddress
import json
import socket
import sys
from datetime import UTC, datetime

import pytest

from netsentinel.models import (
    BANNER_NOT_REQUESTED,
    SERVICE_BASIS_PORT,
    BannerInfo,
    BannerStatus,
    ErrorCategory,
    ErrorInfo,
    HostName,
    ResolvedAddress,
    ScanResult,
    ScanStatus,
    ScanSummary,
    Target,
    escape_bytes,
    socket_error_category,
)


def test_status_values_are_stable_strings() -> None:
    assert [str(status) for status in ScanStatus] == [
        "open",
        "closed",
        "filtered",
        "error",
        "unresolved",
    ]
    assert json.dumps(ScanStatus.OPEN) == '"open"'


def test_hostname_str() -> None:
    assert str(HostName("example.test")) == "example.test"


def test_ipv4_resolved_address_replaces_only_port() -> None:
    address = ResolvedAddress(socket.AF_INET, ipaddress.ip_address("10.0.0.1"), ("10.0.0.1", 0))
    assert address.sockaddr_for_port(443) == ("10.0.0.1", 443)
    assert address.ip_text == "10.0.0.1"


def test_ipv6_resolved_address_keeps_flowinfo_and_scope() -> None:
    address = ResolvedAddress(
        socket.AF_INET6, ipaddress.ip_address("fd00::1"), ("fd00::1", 0, 7, 3)
    )
    assert address.sockaddr_for_port(22) == ("fd00::1", 22, 7, 3)


@pytest.mark.parametrize(
    ("family", "ip", "sockaddr"),
    [
        (socket.AF_INET, "::1", ("::1", 0, 0, 0)),
        (socket.AF_INET6, "127.0.0.1", ("127.0.0.1", 0)),
        (socket.AF_INET, "127.0.0.1", ("127.0.0.1", 0, 0, 0)),
        (socket.AF_INET6, "::1", ("::1", 0)),
        (12345, "127.0.0.1", ("127.0.0.1", 0)),
    ],
)
def test_resolved_address_rejects_inconsistent_values(
    family: int, ip: str, sockaddr: tuple[object, ...]
) -> None:
    with pytest.raises(ValueError, match=r"requires an IPv[46] address|unsupported address family"):
        ResolvedAddress(family, ipaddress.ip_address(ip), sockaddr)  # type: ignore[arg-type]


def test_models_are_frozen() -> None:
    result = ScanResult("t", "127.0.0.1", 80, ScanStatus.OPEN)
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.port = 81  # type: ignore[misc]
    target = Target("t", ())
    with pytest.raises(dataclasses.FrozenInstanceError):
        target.label = "u"  # type: ignore[misc]


def test_error_info_from_oserror_keeps_errno_and_strerror() -> None:
    info = ErrorInfo.from_exception(OSError(13, "Permission denied"))
    assert info.type_name == "PermissionError"
    assert info.message == "Permission denied"
    assert info.errno == 13


def test_error_info_from_plain_exception() -> None:
    info = ErrorInfo.from_exception(RuntimeError("bad"))
    assert info == ErrorInfo("RuntimeError", "bad", None, None)


def test_error_info_falls_back_to_type_name_when_message_empty() -> None:
    assert ErrorInfo.from_exception(OSError()).message == "OSError"


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="winerror is populated only on Windows")
def test_error_info_keeps_winerror_on_windows() -> None:
    info = ErrorInfo.from_exception(OSError(None, "No route to host", None, 10065))
    assert info.winerror == 10065


def test_scan_result_to_dict() -> None:
    result = ScanResult(
        "host.test",
        "10.0.0.1",
        80,
        ScanStatus.ERROR,
        elapsed_ms=1.23456,
        error=ErrorInfo("OSError", "unreachable", errno.EHOSTUNREACH, None),
    )
    assert result.to_dict() == {
        "target": "host.test",
        "address": "10.0.0.1",
        "port": 80,
        "status": "error",
        "elapsed_ms": 1.235,
        # P4.4: the derived category follows the recorded fields.
        "error": {
            "type": "OSError",
            "message": "unreachable",
            "errno": errno.EHOSTUNREACH,
            "winerror": None,
            "category": "host_unreachable",
        },
        "service": None,
        "service_basis": None,
        "banner_status": None,
        "banner": None,
        "banner_bytes": None,
        "banner_truncated": None,
        "banner_error": None,
    }


def test_summary_counts_include_every_status() -> None:
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    summary = ScanSummary(
        moment,
        moment,
        (
            ScanResult("a", "10.0.0.1", 1, ScanStatus.OPEN),
            ScanResult("a", "10.0.0.1", 2, ScanStatus.CLOSED),
            ScanResult("a", "10.0.0.1", 3, ScanStatus.CLOSED),
            ScanResult("b", None, None, ScanStatus.UNRESOLVED),
        ),
    )
    assert summary.counts() == {
        ScanStatus.OPEN: 1,
        ScanStatus.CLOSED: 2,
        ScanStatus.FILTERED: 0,
        ScanStatus.ERROR: 0,
        ScanStatus.UNRESOLVED: 1,
    }


def test_scan_result_service_defaults_to_none_and_keeps_positional_fields() -> None:
    result = ScanResult("t", "10.0.0.1", 22, ScanStatus.OPEN, 1.0, None)
    assert result.service is None
    assert (result.target, result.address, result.port, result.status) == (
        "t",
        "10.0.0.1",
        22,
        ScanStatus.OPEN,
    )
    assert (result.elapsed_ms, result.error) == (1.0, None)
    assert ScanResult("t", None, None, ScanStatus.UNRESOLVED).service is None


def test_scan_result_to_dict_with_service_names_its_basis() -> None:
    result = ScanResult("t", "10.0.0.1", 22, ScanStatus.OPEN, 1.0, service="ssh")
    data = result.to_dict()
    assert list(data) == [
        "target",
        "address",
        "port",
        "status",
        "elapsed_ms",
        "error",
        "service",
        "service_basis",
        "banner_status",
        "banner",
        "banner_bytes",
        "banner_truncated",
        "banner_error",
    ]
    assert (data["service"], data["service_basis"]) == ("ssh", "port")
    assert SERVICE_BASIS_PORT == "port"


# --- banner information (P4.1.2) ---------------------------------------------------


def test_banner_statuses_are_exactly_the_documented_values() -> None:
    assert [str(status) for status in BannerStatus] == [
        "received",
        "no_data",
        "timeout",
        "error",
        "skipped",
        "interrupted",
    ]
    assert BANNER_NOT_REQUESTED == "not_requested"
    assert BANNER_NOT_REQUESTED not in {str(status) for status in BannerStatus}


@pytest.mark.parametrize(
    "info",
    [
        BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-x\r\n"),
        BannerInfo(BannerStatus.RECEIVED, b"x" * 1024, truncated=True),
        BannerInfo(BannerStatus.NO_DATA),
        BannerInfo(BannerStatus.TIMEOUT),
        BannerInfo(BannerStatus.ERROR, error=ErrorInfo("ConnectionRefusedError", "refused")),
        BannerInfo(BannerStatus.SKIPPED),
        BannerInfo(BannerStatus.INTERRUPTED),
    ],
    ids=lambda info: info.status.value,
)
def test_valid_banner_information(info: BannerInfo) -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        info.data = b"changed"  # type: ignore[misc]
    assert dataclasses.replace(info) == info


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"status": "received", "data": b"x"}, TypeError),
        ({"status": BannerStatus.RECEIVED, "data": bytearray(b"x")}, TypeError),
        ({"status": BannerStatus.RECEIVED, "data": "x"}, TypeError),
        ({"status": BannerStatus.RECEIVED, "data": b"x", "truncated": 1}, TypeError),
        ({"status": BannerStatus.ERROR, "error": "refused"}, TypeError),
        ({"status": BannerStatus.RECEIVED}, ValueError),
        ({"status": BannerStatus.TIMEOUT, "data": b"x"}, ValueError),
        ({"status": BannerStatus.NO_DATA, "truncated": True}, ValueError),
        ({"status": BannerStatus.ERROR}, ValueError),
        (
            {"status": BannerStatus.RECEIVED, "data": b"x", "error": ErrorInfo("E", "m")},
            ValueError,
        ),
        ({"status": BannerStatus.SKIPPED, "error": ErrorInfo("E", "m")}, ValueError),
    ],
)
def test_invalid_banner_information_is_refused(kwargs: dict[str, object], error: type) -> None:
    with pytest.raises(error):
        BannerInfo(**kwargs)  # type: ignore[arg-type]


def test_escape_bytes_is_printable_ascii_for_every_byte_and_reversible() -> None:
    data = bytes(range(256)) + b"\\x41"
    text = escape_bytes(data)
    assert text.isascii()
    assert all(" " <= char <= "~" for char in text)
    assert text.encode("ascii").decode("unicode_escape").encode("latin-1") == data
    assert escape_bytes(b"\x1b[2J\r\n\x00\xff\\") == "\\x1b[2J\\r\\n\\x00\\xff\\\\"
    assert escape_bytes(b"") == ""


def test_escape_bytes_matches_the_reporter_escaping() -> None:
    from netsentinel.reporter import sanitize_ascii

    data = bytes(range(256))
    assert escape_bytes(data) == sanitize_ascii(data.decode("latin-1"))


def test_scan_result_banner_defaults_to_none_and_keeps_positional_fields() -> None:
    result = ScanResult("t", "10.0.0.1", 22, ScanStatus.OPEN, 1.0, None, "ssh")
    assert result.banner is None
    assert result.service == "ssh"
    assert [field.name for field in dataclasses.fields(ScanResult)][-2:] == ["service", "banner"]


def test_banner_status_of_results_without_banner_information() -> None:
    assert ScanResult("t", "10.0.0.1", 22, ScanStatus.OPEN).banner_status == "not_requested"
    for status in (ScanStatus.CLOSED, ScanStatus.FILTERED, ScanStatus.ERROR):
        assert ScanResult("t", "10.0.0.1", 22, status).banner_status is None
    assert ScanResult("t", None, None, ScanStatus.UNRESOLVED).banner_status is None


def test_to_dict_banner_keys_for_each_case() -> None:
    open_row = ScanResult("t", "10.0.0.1", 22, ScanStatus.OPEN)

    def banner_keys(result: ScanResult) -> list[object]:
        data = result.to_dict()
        return [data[key] for key in list(data)[8:]]

    assert banner_keys(open_row) == ["not_requested", None, None, None, None]
    received = dataclasses.replace(
        open_row, banner=BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-x\x1b\r\n")
    )
    assert banner_keys(received) == ["received", "SSH-2.0-x\\x1b\\r\\n", 12, False, None]
    full = dataclasses.replace(
        open_row, banner=BannerInfo(BannerStatus.RECEIVED, b"a" * 1024, truncated=True)
    )
    assert banner_keys(full) == ["received", "a" * 1024, 1024, True, None]
    timeout = dataclasses.replace(open_row, banner=BannerInfo(BannerStatus.TIMEOUT))
    assert banner_keys(timeout) == ["timeout", None, 0, False, None]
    failed = dataclasses.replace(
        open_row,
        banner=BannerInfo(
            BannerStatus.ERROR,
            error=ErrorInfo("ConnectionRefusedError", "refused", errno.ECONNREFUSED),
        ),
    )
    # P4.4: the derived category follows the recorded fields.
    assert banner_keys(failed) == [
        "error",
        None,
        0,
        False,
        {
            "type": "ConnectionRefusedError",
            "message": "refused",
            "errno": errno.ECONNREFUSED,
            "winerror": None,
            "category": "connection_refused",
        },
    ]
    closed = ScanResult("t", "10.0.0.1", 23, ScanStatus.CLOSED)
    assert banner_keys(closed) == [None, None, None, None, None]
    json.dumps(failed.to_dict(), ensure_ascii=True, allow_nan=False)


def test_summary_banner_interrupted_defaults_to_false() -> None:
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    summary = ScanSummary(moment, moment, ())
    assert summary.banner_interrupted is False
    names = [field.name for field in dataclasses.fields(ScanSummary)]
    assert names[-3:] == ["banner_interrupted", "profile", "hosts"]


def test_summary_profile_defaults_to_none() -> None:
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    assert ScanSummary(moment, moment, ()).profile is None
    assert ScanSummary(moment, moment, (), profile="web").profile == "web"


# --- error codes are exact integers or None (F-07) ------------------------------


class _Code(enum.IntEnum):
    UNREACHABLE = 10065


class _MyInt(int):
    pass


def _coded_error(errno_value: object = None, winerror_value: object = None) -> OSError:
    """An exception carrying arbitrary ``errno`` and ``winerror`` values,
    as a custom or unusual exception might."""
    exc = OSError("odd failure")
    # By name: OSError has no winerror attribute outside Windows.
    for name, value in (("errno", errno_value), ("winerror", winerror_value)):
        setattr(exc, name, value)
    return exc


NOT_EXACT_INTEGERS = [True, False, _Code.UNREACHABLE, _MyInt(13)]
NOT_EXACT_IDS = ["True", "False", "IntEnum", "int-subclass"]


@pytest.mark.parametrize("value", NOT_EXACT_INTEGERS, ids=NOT_EXACT_IDS)
@pytest.mark.parametrize("code", ["errno", "winerror"])
def test_error_codes_that_are_not_exact_integers_become_none(code: str, value: object) -> None:
    exc = _coded_error(**{f"{code}_value": value})
    info = ErrorInfo.from_exception(exc)
    assert getattr(info, code) is None
    assert info.to_dict()[code] is None
    assert info.message == "odd failure"  # the rest of the error is kept


@pytest.mark.parametrize("value", [1, 13, 10065, -1, -2147467259], ids=repr)
@pytest.mark.parametrize("code", ["errno", "winerror"])
def test_exact_integer_error_codes_are_kept(code: str, value: int) -> None:
    info = ErrorInfo.from_exception(_coded_error(**{f"{code}_value": value}))
    kept = getattr(info, code)
    assert type(kept) is int
    assert kept == value


@pytest.mark.parametrize("value", NOT_EXACT_INTEGERS, ids=NOT_EXACT_IDS)
def test_a_dropped_error_code_leaves_the_category_to_the_other_code(value: object) -> None:
    alone = ErrorInfo.from_exception(_coded_error(errno_value=value))
    assert socket_error_category(alone) is ErrorCategory.OTHER
    beside = ErrorInfo.from_exception(_coded_error(errno_value=value, winerror_value=10065))
    assert socket_error_category(beside) is ErrorCategory.HOST_UNREACHABLE
