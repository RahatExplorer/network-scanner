import dataclasses
import ipaddress
import json
import socket
import sys
from datetime import UTC, datetime

import pytest

from netsentinel.models import (
    SERVICE_BASIS_PORT,
    ErrorInfo,
    HostName,
    ResolvedAddress,
    ScanResult,
    ScanStatus,
    ScanSummary,
    Target,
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
        error=ErrorInfo("OSError", "unreachable", 113, None),
    )
    assert result.to_dict() == {
        "target": "host.test",
        "address": "10.0.0.1",
        "port": 80,
        "status": "error",
        "elapsed_ms": 1.235,
        "error": {"type": "OSError", "message": "unreachable", "errno": 113, "winerror": None},
        "service": None,
        "service_basis": None,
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
    ]
    assert (data["service"], data["service_basis"]) == ("ssh", "port")
    assert SERVICE_BASIS_PORT == "port"
