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
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from netsentinel import cli
from netsentinel.config import BANNER_MAX_BYTES, BANNER_READ_SECONDS, DEFAULT_TIMEOUT, ScanConfig
from netsentinel.models import BannerInfo, BannerStatus, ResolvedAddress, ScanStatus
from netsentinel.profiles import describe_profiles, profile_ports
from netsentinel.resolver import resolve_literal
from netsentinel.scanner import probe_port
from netsentinel.service import ScanRequest, run_scan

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
        b"service,service_basis,banner_status,banner,banner_bytes,banner_truncated,"
        b"banner_error_type,banner_error_message,scan_profile,error_category,banner_error_category"
    )
    assert lines[1].startswith(f"127.0.0.1,127.0.0.1,{closed},closed,".encode("ascii"))
    assert len(lines) == 3


# --- banner collection (P4.1.2) -------------------------------------------------------

type _Behaviour = Callable[[socket.socket], bool]


class _BannerServer:
    """A loopback server; every connection runs ``behaviour`` in its own thread.

    If ``behaviour`` returns True, the server then reads everything the client
    sends until the client closes, and records it in ``received``: proof of
    what the client transmitted. The scan's own probe connects too, so each
    port sees two connections (the probe, then the banner read).
    """

    def __init__(self, family: int, behaviour: _Behaviour) -> None:
        self.listener = _bound_socket(family, listen=True)
        self.port: int = self.listener.getsockname()[1]
        self.behaviour = behaviour
        self.received: list[bytes] = []
        self.lock = threading.Lock()
        self.threads: list[threading.Thread] = []
        self.acceptor = threading.Thread(target=self._accept, daemon=True)
        self.acceptor.start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return  # the listener was closed
            thread = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            self.threads.append(thread)
            thread.start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(15)
            try:
                if not self.behaviour(conn):
                    return
            except OSError:
                return
            data = b""
            # A client that closes with unread data resets the connection;
            # whatever arrived before the reset is still recorded.
            with contextlib.suppress(OSError):
                while chunk := conn.recv(4096):
                    data += chunk
            with self.lock:
                self.received.append(data)

    def close(self) -> None:
        self.listener.close()
        self.acceptor.join(10)
        for thread in self.threads:
            thread.join(15)


@contextlib.contextmanager
def _banner_server(family: int, behaviour: _Behaviour) -> Iterator[_BannerServer]:
    server = _BannerServer(family, behaviour)
    try:
        yield server
    finally:
        server.close()


def _scan_banner(family: int, port: int) -> BannerInfo | None:
    request = ScanRequest((LOOPBACKS[family],), (port,), ScanConfig(timeout=5, banner=True))
    (result,) = run_scan(request).results
    assert result.status is ScanStatus.OPEN
    return result.banner


def _send(data: bytes) -> _Behaviour:
    def behaviour(conn: socket.socket) -> bool:
        with contextlib.suppress(OSError):  # the probe may already have closed
            conn.sendall(data)
        return True

    return behaviour


@P
def test_banner_line_is_read_exactly_and_nothing_is_sent(family: int) -> None:
    with _banner_server(family, _send(b"SSH-2.0-NetSentinelTest\r\nextra line\r\n")) as server:
        banner = _scan_banner(family, server.port)
    assert banner == BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-NetSentinelTest\r\n")
    assert server.received  # at least the banner connection was read to its end
    assert set(server.received) == {b""}  # the client never sent a single byte


def test_silent_service_times_out_after_the_read_window() -> None:
    with _banner_server(socket.AF_INET, lambda _conn: True) as server:
        started = time.monotonic()
        banner = _scan_banner(socket.AF_INET, server.port)
        elapsed = time.monotonic() - started
    assert banner == BannerInfo(BannerStatus.TIMEOUT)
    assert BANNER_READ_SECONDS - 0.2 <= elapsed < BANNER_READ_SECONDS + 3.0
    assert set(server.received) == {b""}


def test_service_closing_at_once_is_no_data() -> None:
    with _banner_server(socket.AF_INET, lambda _conn: False) as server:
        banner = _scan_banner(socket.AF_INET, server.port)
    assert banner == BannerInfo(BannerStatus.NO_DATA)


def test_endless_service_is_cut_at_the_byte_limit() -> None:
    with _banner_server(socket.AF_INET, _send(b"z" * 5000)) as server:
        banner = _scan_banner(socket.AF_INET, server.port)
    assert banner == BannerInfo(BannerStatus.RECEIVED, b"z" * BANNER_MAX_BYTES, truncated=True)
    assert set(server.received) == {b""}


def test_slow_drip_service_is_stopped_by_the_total_deadline() -> None:
    def drip(conn: socket.socket) -> bool:
        for _ in range(12):
            try:
                conn.sendall(b"d")
            except OSError:
                return False
            time.sleep(0.5)
        return True

    with _banner_server(socket.AF_INET, drip) as server:
        started = time.monotonic()
        banner = _scan_banner(socket.AF_INET, server.port)
        elapsed = time.monotonic() - started
    assert banner is not None
    assert banner.status is BannerStatus.RECEIVED
    assert 1 <= len(banner.data) <= 6
    assert set(banner.data) == {ord("d")}
    assert banner.truncated is False
    assert elapsed < BANNER_READ_SECONDS + 3.0


def test_cli_banner_end_to_end_over_loopback() -> None:
    with _banner_server(socket.AF_INET, _send(b"220 loopback ready\r\n")) as server:
        out, err = io.StringIO(), io.StringIO()
        argv = ["-p", str(server.port), "--banner", "--format", "json", "127.0.0.1"]
        code = cli.main(argv, stdout=out, stderr=err)
    assert code == 0
    assert err.getvalue() == "netsentinel: collecting banners from 1 open port(s), one at a time\n"
    (result,) = json.loads(out.getvalue())["results"]
    assert (result["status"], result["banner_status"], result["banner"]) == (
        "open",
        "received",
        "220 loopback ready\\r\\n",
    )
    assert set(server.received) == {b""}


# --- scan profiles (P4.2) ------------------------------------------------------------


@pytest.mark.subprocess
def test_list_profiles_in_a_real_child_process_needs_no_target() -> None:
    src = Path(__file__).resolve().parents[1] / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(src) + (os.pathsep + env["PYTHONPATH"] if "PYTHONPATH" in env else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-m", "netsentinel", "--list-profiles"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=60,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == b""
    expected = describe_profiles().replace("\n", os.linesep).encode("ascii")
    assert result.stdout == expected


def test_profile_scan_of_loopback_probes_exactly_the_profile_ports() -> None:
    """A real ``--profile quick`` scan of 127.0.0.1 only.

    Which of these ports are open depends on the machine, so only the shape
    of the report is checked: every port of the profile, on 127.0.0.1, once.
    """
    out, err = io.StringIO(), io.StringIO()
    argv = ["--profile", "quick", "--rate", "100", "--workers", "20", "--timeout", "0.5"]
    code = cli.main([*argv, "--format", "json", "127.0.0.1"], stdout=out, stderr=err)
    assert code == 0, err.getvalue()
    assert err.getvalue() == ""
    data = json.loads(out.getvalue())
    assert data["scan_profile"] == "quick"
    assert [r["port"] for r in data["results"]] == list(profile_ports("quick"))
    assert {r["address"] for r in data["results"]} == {"127.0.0.1"}
    assert {r["status"] for r in data["results"]} <= {"open", "closed", "filtered"}


# --- host discovery (P4.3) -------------------------------------------------------------


def _discover(family: int, ports: str) -> dict[str, object]:
    out, err = io.StringIO(), io.StringIO()
    # 5 s, as above: Windows takes about 2 s to refuse a closed loopback port.
    argv = ["-p", ports, "--discover", "--timeout", "5", "--format", "json", LOOPBACKS[family]]
    code = cli.main(argv, stdout=out, stderr=err)
    assert code == 0, err.getvalue()
    assert err.getvalue() == ""
    data: dict[str, object] = json.loads(out.getvalue())
    return data


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_discover_on_loopback_with_a_listening_port(family: int) -> None:
    with _port(family, listen=True) as open_port, _closed_port(family) as closed_port:
        data = _discover(family, f"{open_port},{closed_port}")
    block = data["host_discovery"]
    assert isinstance(block, dict)
    (host,) = block["hosts"]
    assert host["address"] == LOOPBACKS[family]
    assert host["classification"] == "tcp_responsive"
    assert host["open_ports"] == [open_port]
    assert (host["closed"], host["ports_tested"], host["gaps"]) == (1, 2, [])
    results = data["results"]
    assert isinstance(results, list)
    assert len(results) == 2  # the two probes of the scan, and nothing else


@pytest.mark.parametrize("family", [socket.AF_INET, socket.AF_INET6])
def test_discover_on_loopback_with_only_a_refused_port(family: int) -> None:
    with _closed_port(family) as closed_port:
        data = _discover(family, str(closed_port))
    block = data["host_discovery"]
    assert isinstance(block, dict)
    (host,) = block["hosts"]
    assert (host["classification"], host["closed"], host["gaps"]) == (
        "tcp_response_observed",
        1,
        [],
    )
