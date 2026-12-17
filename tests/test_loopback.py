"""Integration tests against real sockets on the loopback interface only.

Every socket in this module binds to 127.0.0.1 or ::1, and every connection
goes to one of those addresses. Nothing contacts a LAN or public address
(the autouse guard in conftest.py would fail the test if anything tried).

Windows note, recorded by ``test_closed_port_with_default_timeout``: Windows
retries the SYN after a reset, so refusing a closed loopback port takes about
2 seconds. The 3.0 s default leaves room for that, so a closed port is
reported as ``closed``; a timeout under about 2 s would report ``filtered``.

macOS note: a closed port here is a port with no socket at all (see
``_closed_port``). A socket that is bound but not listening does not work as
a closed port on macOS: its BSD TCP stack silently drops a SYN that matches a
socket in the CLOSED state (no reset), so the connect times out and is
correctly reported as ``filtered``. With no socket on the port, every
platform answers with a reset, which is ``closed``.
"""

import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from netsentinel import cli
from netsentinel.config import DEFAULT_TIMEOUT
from netsentinel.models import ResolvedAddress, ScanStatus
from netsentinel.resolver import resolve_literal
from netsentinel.scanner import probe_port

pytestmark = pytest.mark.loopback

LOOPBACKS = {socket.AF_INET: "127.0.0.1", socket.AF_INET6: "::1"}


def _ipv6_loopback_available() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
    except OSError:
        return False
    return True


FAMILIES = [socket.AF_INET, socket.AF_INET6]
FAMILY_IDS = ["ipv4", "ipv6"]


def _require(family: int) -> None:
    if family == socket.AF_INET6 and not _ipv6_loopback_available():
        pytest.skip("IPv6 loopback (::1) is not available")


def _bound_socket(family: int, *, listen: bool) -> socket.socket:
    """Bind to the loopback address of ``family``; listening only if asked.

    A bound but non-listening socket is not a portable closed port: Linux and
    Windows refuse connections to it, but macOS silently drops them. Use
    ``_closed_port`` for a closed port.
    """
    _require(family)
    host = LOOPBACKS[family]
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.bind((host, 0))
        if listen:
            sock.listen(8)
    except BaseException:
        sock.close()
        raise
    assert sock.getsockname()[0] == host  # never anything but loopback
    return sock


@contextlib.contextmanager
def _port(family: int, *, listen: bool) -> Iterator[int]:
    sock = _bound_socket(family, listen=listen)
    try:
        yield sock.getsockname()[1]
    finally:
        sock.close()


@contextlib.contextmanager
def _closed_port(family: int) -> Iterator[int]:
    """A free loopback port with no socket at all, refused on every platform.

    The port comes from binding a socket, which is closed before the port is
    used. Keeping it bound without listening would not do: on macOS the BSD
    TCP stack silently drops a SYN that matches a socket in the CLOSED state
    (it answers with a reset only when no socket matches), so the probe
    would time out and report ``filtered`` instead of ``closed``.

    Between the close and the probe another program could in theory take the
    port; that would show up as a loud ``open`` failure, never a silent pass.
    """
    sock = _bound_socket(family, listen=False)
    port: int = sock.getsockname()[1]
    sock.close()
    yield port


def _address(family: int) -> ResolvedAddress:
    import ipaddress

    return resolve_literal(ipaddress.ip_address(LOOPBACKS[family]))


P = pytest.mark.parametrize("family", FAMILIES, ids=FAMILY_IDS)


@P
def test_open_port(family: int) -> None:
    with _port(family, listen=True) as port:
        result = probe_port("loopback", _address(family), port, timeout=DEFAULT_TIMEOUT)
    assert result.status is ScanStatus.OPEN
    assert result.address == LOOPBACKS[family]
    assert result.elapsed_ms is not None
    assert result.elapsed_ms < DEFAULT_TIMEOUT * 1000


@P
def test_closed_port_reported_closed_with_enough_time(family: int) -> None:
    with _closed_port(family) as port:
        result = probe_port("loopback", _address(family), port, timeout=5.0)
    assert result.status is ScanStatus.CLOSED
    assert result.error is None


@P
def test_closed_port_with_default_timeout(family: int) -> None:
    """The 3.0 s default reports a real closed port as ``closed``.

    On Windows, refusal takes about 2 s (SYN retries); the default must leave
    enough room for it, on every platform.
    """
    assert DEFAULT_TIMEOUT == 3.0
    with _closed_port(family) as port:
        started = time.perf_counter()
        result = probe_port("loopback", _address(family), port, timeout=DEFAULT_TIMEOUT)
        elapsed = time.perf_counter() - started
    assert elapsed < DEFAULT_TIMEOUT + 1.0
    assert result.status is ScanStatus.CLOSED


@P
def test_short_timeout_never_reports_open(family: int) -> None:
    with _closed_port(family) as port:
        result = probe_port("loopback", _address(family), port, timeout=0.05)
    assert result.status in (ScanStatus.CLOSED, ScanStatus.FILTERED)


@P
def test_cli_end_to_end_over_loopback(
    family: int, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    with _port(family, listen=True) as open_port, _closed_port(family) as closed:
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(
            [
                "-p",
                f"{open_port},{closed}",
                "--timeout",
                "5",
                "--format",
                "json",
                "-o",
                "loopback.json",
                LOOPBACKS[family],
            ],
            stdout=out,
            stderr=err,
        )
    assert code == 0, err.getvalue()
    data = json.loads((tmp_path / "reports" / "loopback.json").read_text(encoding="utf-8"))
    statuses = {r["port"]: r["status"] for r in data["results"]}
    assert statuses == {open_port: "open", closed: "closed"}
    assert data["interrupted"] is False


CIDR_PREFIXES = {socket.AF_INET: 32, socket.AF_INET6: 128}


@P
def test_single_host_cidr_range_over_loopback(
    family: int, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A one-address range (127.0.0.1/32 or ::1/128) scans just that address.

    Only single-host ranges are used: other 127.0.0.0/8 addresses are not
    configured by default on macOS.
    """
    monkeypatch.chdir(tmp_path)
    target = f"{LOOPBACKS[family]}/{CIDR_PREFIXES[family]}"
    with _port(family, listen=True) as open_port, _closed_port(family) as closed:
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(
            ["-p", f"{open_port},{closed}", "--timeout", "5", "--format", "json", target],
            stdout=out,
            stderr=err,
        )
    assert code == 0, err.getvalue()
    assert err.getvalue() == ""  # nothing skipped in a single-host range
    data = json.loads(out.getvalue())
    assert {(r["target"], r["address"]) for r in data["results"]} == {(target, LOOPBACKS[family])}
    assert {r["port"]: r["status"] for r in data["results"]} == {
        open_port: "open",
        closed: "closed",
    }


def test_localhost_with_ipv4_flag_scans_only_127_0_0_1() -> None:
    with _port(socket.AF_INET, listen=True) as port:
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["-4", "-p", str(port), "localhost"], stdout=out, stderr=err)
    assert code == 0, err.getvalue()
    lines = [line for line in out.getvalue().splitlines() if line.startswith("localhost")]
    assert len(lines) == 1
    assert "127.0.0.1" in lines[0]
    assert "open" in lines[0]


@P
def test_concurrent_scan_over_loopback_matches_one_worker(
    family: int, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Four workers with the real threaded pacer give the one-worker rows."""
    monkeypatch.chdir(tmp_path)
    target = LOOPBACKS[family]
    with contextlib.ExitStack() as stack:
        listening = [stack.enter_context(_port(family, listen=True)) for _ in range(3)]
        closed = [stack.enter_context(_closed_port(family)) for _ in range(3)]
        ports = ",".join(str(port) for port in [*listening, *closed])
        options = ["--rate", "100", "--timeout", "5", "--format", "json"]

        def scan(workers: str) -> list[tuple[str, int, str]]:
            out, err = io.StringIO(), io.StringIO()
            code = cli.main(
                ["-p", ports, "--workers", workers, *options, target],
                stdout=out,
                stderr=err,
            )
            assert code == 0, err.getvalue()
            assert err.getvalue() == ""
            rows = json.loads(out.getvalue())["results"]
            return [(r["address"], r["port"], r["status"]) for r in rows]

        many, one = scan("4"), scan("1")
    assert many == one
    expected = sorted([*listening, *closed])
    assert [port for _address, port, _status in many] == expected
    assert {port: status for _address, port, status in many} == {
        **dict.fromkeys(listening, "open"),
        **dict.fromkeys(closed, "closed"),
    }
    assert not [t for t in threading.enumerate() if t.name.startswith("netsentinel-probe")]


@pytest.mark.subprocess
def test_csv_on_stdout_uses_the_platform_line_ending_once() -> None:
    """A real ``python -m netsentinel`` child process writes CSV to a pipe.

    The report itself uses LF; stdout's text layer may translate that to the
    platform line ending, but never into a doubled CR (``\\r\\r\\n``).
    """
    src = Path(__file__).resolve().parents[1] / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(src) + (os.pathsep + env["PYTHONPATH"] if "PYTHONPATH" in env else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for name in ("PYTHONIOENCODING", "PYTHONUTF8"):
        env.pop(name, None)
    with _closed_port(socket.AF_INET) as closed:
        options = ["-p", str(closed), "--timeout", "5", "--format", "csv", "127.0.0.1"]
        result = subprocess.run(
            [sys.executable, "-m", "netsentinel", *options],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
            env=env,
            check=False,
        )
    assert result.returncode == 0, result.stderr
    assert result.stderr == b""
    data = result.stdout
    assert b"\r\r\n" not in data
    lines = data.split(os.linesep.encode("ascii"))
    assert lines[-1] == b""
    assert lines[0] == (
        b"target,address,port,status,elapsed_ms,error_type,error_message,errno,winerror,"
        b"service,service_basis"
    )
    assert lines[1].startswith(f"127.0.0.1,127.0.0.1,{closed},closed,".encode("ascii"))
    assert len(lines) == 3
