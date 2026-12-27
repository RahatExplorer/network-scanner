import argparse
import builtins
import csv
import io
import json
import logging
import math
import os
import re
import socket
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any

import pytest

from netsentinel import __version__, cli
from netsentinel._branding import Layout, logo_frames, static_logo
from netsentinel._terminal import ColourMode, TerminalDeps
from netsentinel.reporter import sanitize_ascii
from netsentinel.service import ScanDeps


@pytest.fixture(autouse=True)
def no_console_input(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: Any) -> str:
        raise AssertionError("the CLI must never prompt for input")

    monkeypatch.setattr(builtins, "input", forbidden)


@pytest.fixture(autouse=True)
def work_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Run every CLI test in an empty directory, so ./reports is per-test."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


class Run:
    def __init__(self, code: int, out: str, err: str) -> None:
        self.code = code
        self.out = out
        self.err = err


@pytest.fixture
def run(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fixed_now: Any
) -> Callable[..., Run]:
    def _run(argv: list[str], *, dns: Any = None, net: Any = None) -> Run:
        out, err = io.StringIO(), io.StringIO()
        deps = ScanDeps(
            getaddrinfo=dns if dns is not None else fake_dns(),
            socket_factory=net if net is not None else fake_network(),
            now=fixed_now,
        )
        code = cli.main(argv, stdout=out, stderr=err, deps=deps)
        return Run(code, out.getvalue(), err.getvalue())

    return _run


def test_exit_code_constants() -> None:
    assert (
        cli.EXIT_OK,
        cli.EXIT_INTERNAL_ERROR,
        cli.EXIT_USAGE,
        cli.EXIT_SAFETY_REFUSAL,
        cli.EXIT_UNRESOLVED,
        cli.EXIT_INTERRUPTED,
    ) == (0, 1, 2, 3, 4, 130)


def test_help(run: Callable[..., Run]) -> None:
    result = run(["--help"])
    assert result.code == 0
    assert result.out.startswith("usage: netsentinel")
    for option in ("--ports", "--timeout", "--dns-timeout", "--allow-public", "--format"):
        assert option in result.out
    result.out.encode("ascii")


def test_version(run: Callable[..., Run]) -> None:
    result = run(["--version"])
    assert result.code == 0
    assert result.out.strip() == f"netsentinel {__version__}"


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["127.0.0.1"],
        ["-p", "80"],
        ["-p", "80", "-4", "-6", "127.0.0.1"],
        ["-p", "80", "--format", "xml", "127.0.0.1"],
        ["-p", "80", "--allow", "127.0.0.1"],
        ["-p", "80", "--unknown", "127.0.0.1"],
    ],
)
def test_usage_errors(run: Callable[..., Run], argv: list[str]) -> None:
    result = run(argv)
    assert result.code == 2
    assert "usage: netsentinel" in result.err
    assert result.out == ""


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("\x1b[31m", "\\x1b[31m"),  # a terminal escape sequence
        ("\r", "\\r"),
        ("\n", "\\n"),
        # A forged second line. No spaces: argparse reads an argument with a
        # space as a target, which NetSentinel's own target checks refuse.
        ("\r\nnetsentinel:error:forged", "\\r\\nnetsentinel:error:forged"),
        ("\\", "\\\\"),  # doubled, so an escape in the output is never ambiguous
    ],
)
def test_unrecognized_arguments_are_escaped(
    run: Callable[..., Run], fake_network: Callable[..., Any], raw: str, shown: str
) -> None:
    net = fake_network()
    plain = run(["-p", "80", "127.0.0.1", "--bogusX"], net=net)
    assert plain.err.endswith("\nnetsentinel: error: unrecognized arguments: --bogusX\n")
    result = run(["-p", "80", "127.0.0.1", f"--bogus{raw}X"], net=net)
    assert result.code == plain.code == 2
    assert result.out == ""
    # The same usage text and the same error line, with only the argument escaped.
    assert result.err == plain.err.replace("--bogusX", f"--bogus{shown}X")
    assert result.err.isascii()
    assert "\x1b" not in result.err
    assert "\r" not in result.err
    assert result.err.count("\n") == plain.err.count("\n")
    assert net.connects == []


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["-p", "80"],
        ["-p", "80", "-4", "-6", "127.0.0.1"],
        ["-p", "80", "--format", "xml", "127.0.0.1"],
        ["-p", "80", "--profile", "web", "127.0.0.1"],
        ["--profile", "web", "--profile", "web", "127.0.0.1"],
        ["-p", "80", "--timeout", "127.0.0.1"],
        ["-p", "80", "--unknown", "127.0.0.1"],
    ],
)
def test_ordinary_usage_errors_read_exactly_as_argparse_writes_them(
    run: Callable[..., Run], monkeypatch: pytest.MonkeyPatch, argv: list[str]
) -> None:
    escaped = run(argv)
    monkeypatch.setattr(cli._Parser, "error", argparse.ArgumentParser.error)
    stock = run(argv)
    assert escaped.code == stock.code == 2
    assert escaped.err == stock.err
    assert escaped.err.count("netsentinel: error: ") == 1
    assert escaped.out == stock.out == ""


@pytest.mark.parametrize(
    "argv",
    [
        ["-p", "0", "127.0.0.1"],
        ["-p", "65536", "127.0.0.1"],
        ["-p", "90-80", "127.0.0.1"],
        ["-p", "abc", "127.0.0.1"],
        ["-p", "80", "--timeout", "0.01", "127.0.0.1"],
        ["-p", "80", "--timeout", "31", "127.0.0.1"],
        ["-p", "80", "--timeout", "nan", "127.0.0.1"],
        ["-p", "80", "--timeout", "inf", "127.0.0.1"],
        ["-p", "80", "--dns-timeout", "0", "127.0.0.1"],
        ["-p", "80", "127.1"],
        ["-p", "80", "fe80::1%1"],
        ["-p", "80", "10.0.0.0/8"],
        ["-p", "80", "-4", "::1"],
    ],
)
def test_validation_errors_exit_2_without_network(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    argv: list[str],
) -> None:
    dns, net = fake_dns(), fake_network()
    result = run(argv, dns=dns, net=net)
    assert result.code == 2
    assert result.err.startswith("netsentinel: error: ")
    assert dns.calls == []
    assert net.connects == []


@pytest.mark.parametrize("timeout", ["0.05", "30"])
def test_timeout_bounds_accepted(
    run: Callable[..., Run], fake_network: Callable[..., Any], timeout: str
) -> None:
    net = fake_network()
    result = run(["-p", "80", "--timeout", timeout, "127.0.0.1"], net=net)
    assert result.code == 0
    assert net.sockets[0].timeout == float(timeout)


def test_default_timeout_is_three_seconds(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    assert run(["-p", "80", "127.0.0.1"], net=net).code == 0
    assert net.sockets[0].timeout == 3.0


def test_help_states_three_second_default(run: Callable[..., Run]) -> None:
    result = run(["--help"])
    assert result.code == 0
    assert "(default 3)" in " ".join(result.out.split())


@pytest.mark.parametrize("timeout", ["0.5", "2", "10"])
def test_timeout_option_overrides_default(
    run: Callable[..., Run], fake_network: Callable[..., Any], timeout: str
) -> None:
    net = fake_network()
    assert run(["-p", "80", "--timeout", timeout, "127.0.0.1"], net=net).code == 0
    assert net.sockets[0].timeout == float(timeout)


def test_successful_text_scan(run: Callable[..., Run], fake_network: Callable[..., Any]) -> None:
    net = fake_network({("127.0.0.1", 22): None})
    result = run(["-p", "22,23", "127.0.0.1"], net=net)
    assert result.code == 0
    assert result.err == ""
    assert "open" in result.out
    assert "Not shown: 1 closed" in result.out
    result.out.encode("ascii")


def test_show_closed(run: Callable[..., Run]) -> None:
    result = run(["-p", "23", "--show-closed", "127.0.0.1"])
    assert result.code == 0
    assert "closed" in result.out.split("Summary:")[0]


def test_json_output(run: Callable[..., Run], fake_network: Callable[..., Any]) -> None:
    net = fake_network({("::1", 443): None})
    result = run(["-p", "443", "--format", "json", "::1"], net=net)
    assert result.code == 0
    data = json.loads(result.out)
    assert data["results"][0]["status"] == "open"
    assert data["results"][0]["address"] == "::1"


def test_public_target_refused_exit_3(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    result = run(["-p", "80", "8.8.8.8"], net=net)
    assert result.code == 3
    assert "--allow-public" in result.err
    assert net.connects == []
    assert result.out == ""


def test_public_target_allowed_with_flag(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    result = run(["-p", "80", "--allow-public", "8.8.8.8"], net=net)
    assert result.code == 0
    assert net.endpoints == [("8.8.8.8", 80)]


@pytest.mark.parametrize("allow_public", [False, True])
@pytest.mark.parametrize(
    "target",
    [
        "0.0.0.0",  # noqa: S104 - address under test; nothing binds to it
        "::",
        "255.255.255.255",
        "224.0.0.1",
        "ff02::1",
        "240.0.0.1",
        "198.18.0.1",
        "169.254.169.254",
        "fe80::1",
        "100.64.0.1",
        "192.0.2.1",
        "2001:db8::1",
        "64:ff9b::808:808",
        "2002:808:808::1",
        "::ffff:169.254.169.254",
    ],
)
def test_never_scanned_categories_exit_3(  # noqa: PLR0917 - pytest passes by name
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    tmp_path: Path,
    target: str,
    allow_public: bool,
) -> None:
    dns, net = fake_dns(), fake_network()
    report = tmp_path / "reports" / "report.txt"
    argv = ["-p", "80", "-o", "report.txt", target]
    if allow_public:
        argv.insert(0, "--allow-public")
    result = run(argv, dns=dns, net=net)
    assert result.code == 3
    assert "refusing to scan" in result.err
    assert dns.calls == []
    assert net.connects == []
    assert not report.exists()
    assert not report.parent.exists()  # ./reports is not created for a refused run
    assert result.out == ""


def test_ipv4_mapped_public_literal_needs_flag(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    assert run(["-p", "80", "::ffff:8.8.8.8"], net=net).code == 3
    assert net.connects == []
    assert run(["-p", "80", "--allow-public", "::ffff:8.8.8.8"], net=net).code == 0
    assert net.connects == [(socket.AF_INET, ("8.8.8.8", 80))]


def test_zone_identifier_from_dns_refused(
    run: Callable[..., Run], fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    raw = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", 0, 0, 5))]
    dns, net = fake_dns({"ll.test": raw}, raw=True), fake_network()
    result = run(["-p", "80", "ll.test"], dns=dns, net=net)
    assert result.code == 3
    assert "zone" in result.err
    assert net.connects == []


def test_system_exit_from_probe_is_not_swallowed(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network({("127.0.0.1", 80): SystemExit})
    with pytest.raises(SystemExit):
        run(["-p", "80", "127.0.0.1"], net=net)


def test_ipv4_flag(
    run: Callable[..., Run], fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"localhost": ["127.0.0.1", "::1"]})
    net = fake_network()
    assert run(["-p", "80", "-4", "localhost"], dns=dns, net=net).code == 0
    assert dns.calls[0][2] == socket.AF_UNSPEC
    assert net.endpoints == [("127.0.0.1", 80)]


def test_verbose_output_is_ascii_for_localized_dns_errors(
    run: Callable[..., Run], fake_dns: Callable[..., Any]
) -> None:
    dns = fake_dns(
        {
            "ok.test": ["10.0.0.5"],
            "bad.test": socket.gaierror(11001, "Der Host ist unbekannt – ü"),  # noqa: RUF001 - test data
        }
    )
    result = run(["-v", "-p", "80", "bad.test", "ok.test"], dns=dns)
    assert result.code == 0
    result.err.encode("ascii")
    result.out.encode("ascii")
    assert "\\u2013" in result.err


@pytest.mark.parametrize(
    "message",
    [
        "line one\nnetsentinel: INFO: forged entry",
        "carriage\rnetsentinel: INFO: forged entry",
        "crlf\r\nnetsentinel: INFO: forged entry",
        "unicode separator\u2028netsentinel: INFO: forged entry",
        "caf\u00e9 \u2013 \U0001f600 \x1b[31mred",
    ],
)
def test_log_formatter_emits_one_ascii_line(message: str) -> None:
    formatter = cli._AsciiFormatter("netsentinel: %(levelname)s: %(message)s")
    record = logging.LogRecord("netsentinel", logging.DEBUG, __file__, 1, "%s", (message,), None)
    line = formatter.format(record)
    line.encode("ascii")
    assert "\n" not in line
    assert "\r" not in line
    assert line.isprintable()
    assert line.splitlines() == [line]  # one line, under every line-break rule
    assert line.startswith("netsentinel: DEBUG: ")


def test_log_formatter_escapes_controls_and_non_ascii() -> None:
    formatter = cli._AsciiFormatter("%(message)s")
    message = "a\nb\rc\u00e9\\"
    record = logging.LogRecord("netsentinel", logging.DEBUG, __file__, 1, message, None, None)
    assert formatter.format(record) == "a\\nb\\rc\\xe9\\\\"


def test_verbose_dns_error_cannot_forge_log_lines(
    run: Callable[..., Run], fake_dns: Callable[..., Any]
) -> None:
    dns = fake_dns(
        {
            "ok.test": ["10.0.0.5"],
            "bad.test": socket.gaierror(11001, "unknown\r\nnetsentinel: INFO: forged \u00fc"),
        }
    )
    result = run(["-v", "-p", "80", "bad.test", "ok.test"], dns=dns)
    assert result.code == 0
    result.err.encode("ascii")
    lines = result.err.splitlines()
    assert not any(line.startswith("netsentinel: INFO: forged") for line in lines)
    (logged,) = [line for line in lines if "bad.test" in line and "forged" in line]
    assert "\\r\\nnetsentinel: INFO: forged \\xfc" in logged


def test_reserved_target_refused_even_with_flag(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    result = run(["-p", "80", "--allow-public", "169.254.169.254"], net=net)
    assert result.code == 3
    assert net.connects == []


def test_mixed_dns_answer_refused(
    run: Callable[..., Run], fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"split.test": ["10.0.0.5", "8.8.8.8"]})
    net = fake_network()
    result = run(["-p", "80", "--allow-public", "split.test"], dns=dns, net=net)
    assert result.code == 3
    assert "public and" in result.err
    assert net.connects == []


def test_no_target_resolved_exit_4(run: Callable[..., Run]) -> None:
    result = run(["-p", "80", "missing.test"])
    assert result.code == 4
    assert "missing.test" in result.err
    assert result.out == ""


def test_partly_resolved_exit_0(run: Callable[..., Run], fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"good.test": ["10.0.0.5"]})
    result = run(["-p", "80", "missing.test", "good.test"], dns=dns)
    assert result.code == 0
    assert "unresolved" in result.out


def test_family_flags(
    run: Callable[..., Run], fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"localhost": ["127.0.0.1", "::1"]})
    net = fake_network()
    assert run(["-p", "80", "-6", "localhost"], dns=dns, net=net).code == 0
    assert dns.calls[0][2] == socket.AF_UNSPEC
    assert net.endpoints == [("::1", 80)]


@pytest.mark.parametrize("flag", ["-4", "-6"])
def test_mixed_answers_refused_with_family_flag(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    flag: str,
) -> None:
    dns = fake_dns({"split.test": ["10.0.0.5", "fd00::5", "8.8.8.8", "2606:4700::1"]})
    net = fake_network()
    result = run(["-p", "80", flag, "--allow-public", "split.test"], dns=dns, net=net)
    assert result.code == 3
    assert "public and" in result.err
    assert net.connects == []


def test_keyboard_interrupt_reports_partial_results_on_stdout(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network({("127.0.0.1", 22): None, ("127.0.0.1", 80): KeyboardInterrupt})
    result = run(["-p", "22,23,80,443", "--show-closed", "127.0.0.1"], net=net)
    assert result.code == 130
    assert result.err == "netsentinel: interrupted; reporting partial results\n"
    assert "INTERRUPTED: partial results" in result.out
    table = result.out.split("Summary:")[0]
    assert "22" in table
    assert "open" in table
    assert "23" in table
    assert "closed" in table
    assert "443" not in table
    assert "1 open, 1 closed" in result.out


def test_keyboard_interrupt_partial_json_report_to_file(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    net = fake_network({("127.0.0.1", 22): None, ("127.0.0.1", 80): KeyboardInterrupt})
    result = run(["-p", "22,80", "--format", "json", "-o", "partial.json", "127.0.0.1"], net=net)
    assert result.code == 130
    assert result.out == ""
    data = json.loads((work_dir / "reports" / "partial.json").read_text(encoding="utf-8"))
    assert data["interrupted"] is True
    assert [(r["port"], r["status"]) for r in data["results"]] == [(22, "open")]


def test_keyboard_interrupt_before_scanning_exit_130(
    run: Callable[..., Run], fake_dns: Callable[..., Any]
) -> None:
    dns = fake_dns({"host.test": KeyboardInterrupt()})
    result = run(["-p", "80", "host.test"], dns=dns)
    assert result.code == 130
    assert result.err == "netsentinel: interrupted\n"
    assert result.out == ""


def test_unexpected_error_exit_1_without_traceback(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network({("127.0.0.1", 80): RuntimeError("kaboom")})
    result = run(["-p", "80", "127.0.0.1"], net=net)
    assert result.code == 1
    assert "internal error: RuntimeError: kaboom" in result.err
    assert "Traceback" not in result.err


def test_verbose_shows_traceback_and_cleans_up_logging(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    logger = logging.getLogger("netsentinel")
    handlers_before = list(logger.handlers)
    level_before = logger.level
    net = fake_network({("127.0.0.1", 80): RuntimeError("kaboom")})
    result = run(["-v", "-p", "80", "127.0.0.1"], net=net)
    assert result.code == 1
    assert "Traceback" in result.err
    assert logger.handlers == handlers_before
    assert logger.level == level_before


def test_verbose_logs_resolution(run: Callable[..., Run], fake_dns: Callable[..., Any]) -> None:
    dns = fake_dns({"host.test": ["10.0.0.5"]})
    result = run(["-v", "-p", "80", "host.test"], dns=dns)
    assert result.code == 0
    assert "resolved host.test to 10.0.0.5" in result.err


def _assert_reported_destination(err: str, target: Path) -> None:
    """stderr names the real destination (escaped like all output), never None."""
    prefix = "netsentinel: report written to "
    assert err == f"{prefix}{sanitize_ascii(str(target))}\n"
    shown = err[len(prefix) : -1].replace("\\\\", "\\")  # undo backslash escaping
    assert Path(shown) == target
    assert Path(shown).is_file()
    assert "None" not in err


def test_output_file_written_inside_reports_dir(run: Callable[..., Run], work_dir: Path) -> None:
    assert not (work_dir / "reports").exists()
    result = run(["-p", "80", "--format", "json", "-o", "report.json", "127.0.0.1"])
    assert result.code == 0
    assert result.out == ""
    target = work_dir / "reports" / "report.json"
    assert json.loads(target.read_text(encoding="utf-8"))["tool"] == "netsentinel"
    _assert_reported_destination(result.err, target)


def test_forced_report_names_its_destination(run: Callable[..., Run], work_dir: Path) -> None:
    target = work_dir / "reports" / "forced.txt"
    target.parent.mkdir()
    target.write_text("old\n", encoding="utf-8")
    result = run(["-p", "80", "--force", "-o", "forced.txt", "127.0.0.1"])
    assert result.code == 0
    _assert_reported_destination(result.err, target)


def test_forced_write_failure_keeps_original_and_removes_temp_file(
    run: Callable[..., Run], monkeypatch: pytest.MonkeyPatch, work_dir: Path
) -> None:
    reports = work_dir / "reports"
    reports.mkdir()
    original = reports / "scan.txt"
    original.write_text("original report\n", encoding="utf-8")
    replaced: list[tuple[str, str]] = []

    def failing_replace(src: Any, dst: Any) -> None:
        replaced.append((str(src), str(dst)))
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(cli.os, "replace", failing_replace)
    rendered = _record_render(monkeypatch)
    result = run(["-p", "80", "--force", "-o", "scan.txt", "127.0.0.1"])
    assert result.code == 1
    assert rendered == [result.out]  # P5.1 F-06: the report follows on stdout
    assert "could not write report" in result.err
    assert "Access is denied" in result.err
    assert "report written to" not in result.err
    assert len(replaced) == 1  # the atomic replace really was attempted
    assert Path(replaced[0][0]).name.startswith(".netsentinel-")
    assert original.read_text(encoding="utf-8") == "original report\n"
    assert list(reports.glob(".netsentinel-*.tmp")) == []
    assert sorted(p.name for p in reports.iterdir()) == ["scan.txt"]


def test_exclusive_create_does_not_overwrite_a_file_that_appears(
    run: Callable[..., Run], monkeypatch: pytest.MonkeyPatch, work_dir: Path
) -> None:
    """Exercises the open(..., "x") FileExistsError branch directly.

    The pre-write checks pass; the file appears just before the exclusive
    open, which is exactly the interval those checks cannot cover.
    """
    reports = work_dir / "reports"
    reports.mkdir()
    target = reports / "late.txt"
    real_open = open
    modes: list[str] = []

    def open_after_racer(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if Path(file) == target and mode == "x":
            modes.append(mode)
            target.write_text("someone else's file\n", encoding="utf-8")
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", open_after_racer)
    result = run(["-p", "80", "-o", "late.txt", "127.0.0.1"])
    assert modes == ["x"]
    assert result.code == 1
    assert "already exists; use --force to overwrite" in result.err
    assert "report not written" not in result.err  # not caught by the earlier checks
    assert target.read_text(encoding="utf-8") == "someone else's file\n"


def test_output_file_in_existing_subdirectory_and_absolute_inside(
    run: Callable[..., Run], work_dir: Path
) -> None:
    (work_dir / "reports" / "2026").mkdir(parents=True)
    assert run(["-p", "80", "-o", "2026/a.txt", "127.0.0.1"]).code == 0
    assert (work_dir / "reports" / "2026" / "a.txt").is_file()
    absolute = work_dir / "reports" / "b.txt"
    assert run(["-p", "80", "-o", str(absolute), "127.0.0.1"]).code == 0
    assert absolute.is_file()


def test_existing_report_requires_force(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    reports = work_dir / "reports"
    reports.mkdir()
    existing = reports / "scan.txt"
    existing.write_text("previous report\n", encoding="utf-8")

    net = fake_network()
    result = run(["-p", "80", "-o", "scan.txt", "127.0.0.1"], net=net)
    assert result.code == 2
    assert "already exists; use --force" in result.err
    assert net.connects == []
    assert existing.read_text(encoding="utf-8") == "previous report\n"

    result = run(["-p", "80", "--force", "-o", "scan.txt", "127.0.0.1"])
    assert result.code == 0
    assert "NetSentinel" in existing.read_text(encoding="utf-8")
    assert sorted(p.name for p in reports.iterdir()) == ["scan.txt"]  # no temp files left


def test_report_created_between_check_and_write_is_not_overwritten(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    work_dir: Path,
) -> None:
    (work_dir / "reports").mkdir()
    target = work_dir / "reports" / "race.txt"

    class RacingNetwork:
        def __init__(self) -> None:
            self.inner = fake_network()

        def __call__(self, family: int, type_: int) -> Any:
            target.write_text("created by someone else\n", encoding="utf-8")
            return self.inner(family, type_)

    result = run(["-p", "80", "-o", "race.txt", "127.0.0.1"], net=RacingNetwork())
    assert result.code == 1
    assert "already exists" in result.err
    assert target.read_text(encoding="utf-8") == "created by someone else\n"


@pytest.mark.parametrize(
    "path",
    [
        "",
        "missing-dir/report.txt",
        "../escape.txt",
        "sub/../../escape.txt",
        "..\\escape.txt",
        "a/../b.txt",
        "\\\\server\\share\\report.txt",
        "//server/share/report.txt",
        "\\\\?\\C:\\report.txt",
        "\\\\.\\NUL",
        "NUL",
        "con.txt",
        "Aux.json",
        "COM1",
        "lpt9.txt",
        "report.txt:hidden",
        "C:report.txt",
        "rep\x00ort.txt",
    ],
)
def test_unsafe_report_paths_rejected_before_scanning(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path, path: str
) -> None:
    net = fake_network()
    result = run(["-p", "80", "-o", path, "127.0.0.1"], net=net)
    assert result.code == 2
    assert result.err.startswith("netsentinel: error: ")
    assert net.connects == []
    assert not (work_dir / "escape.txt").exists()


def test_absolute_path_outside_reports_rejected(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    net = fake_network()
    outside = work_dir / "outside.txt"
    result = run(["-p", "80", "-o", str(outside), "127.0.0.1"], net=net)
    assert result.code == 2
    assert "inside" in result.err
    assert not outside.exists()
    assert net.connects == []


def test_reports_dir_itself_cannot_be_the_target(run: Callable[..., Run], work_dir: Path) -> None:
    (work_dir / "reports").mkdir()
    assert run(["-p", "80", "-o", str(work_dir / "reports"), "127.0.0.1"]).code == 2
    assert run(["-p", "80", "-o", ".", "127.0.0.1"]).code == 2


def test_directory_as_report_rejected(run: Callable[..., Run], work_dir: Path) -> None:
    (work_dir / "reports" / "sub").mkdir(parents=True)
    result = run(["-p", "80", "--force", "-o", "sub", "127.0.0.1"])
    assert result.code == 2
    assert "not a regular file" in result.err


def _make_symlink(link: Path, target: Path, *, directory: bool) -> None:
    """Create a real symlink, or skip the test where that is not permitted.

    With NETSENTINEL_REQUIRE_SYMLINKS=1 (set by CI on Linux and macOS) the test
    fails instead, so the symlink tests can never be skipped unnoticed there.
    """
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        if os.environ.get("NETSENTINEL_REQUIRE_SYMLINKS") == "1":
            pytest.fail(f"NETSENTINEL_REQUIRE_SYMLINKS=1 but a symlink could not be created: {exc}")
        pytest.skip(f"cannot create symlinks here: {exc}")


def _refuse_symlinks(*_args: Any, **_kwargs: Any) -> None:
    raise OSError(1314, "A required privilege is not held by the client")


@pytest.mark.parametrize("value", [None, "", "0", "true", "yes"])
def test_symlink_helper_skips_unless_symlinks_are_required(
    monkeypatch: pytest.MonkeyPatch, work_dir: Path, value: str | None
) -> None:
    if value is None:
        monkeypatch.delenv("NETSENTINEL_REQUIRE_SYMLINKS", raising=False)
    else:
        monkeypatch.setenv("NETSENTINEL_REQUIRE_SYMLINKS", value)
    monkeypatch.setattr(Path, "symlink_to", _refuse_symlinks)
    with pytest.raises(pytest.skip.Exception, match="cannot create symlinks here"):
        _make_symlink(work_dir / "link", work_dir, directory=True)


def test_symlink_helper_fails_when_symlinks_are_required(
    monkeypatch: pytest.MonkeyPatch, work_dir: Path
) -> None:
    monkeypatch.setenv("NETSENTINEL_REQUIRE_SYMLINKS", "1")
    monkeypatch.setattr(Path, "symlink_to", _refuse_symlinks)
    with pytest.raises(pytest.fail.Exception, match="NETSENTINEL_REQUIRE_SYMLINKS=1"):
        _make_symlink(work_dir / "link", work_dir, directory=True)


def test_symlink_helper_creates_the_link_when_permitted(
    monkeypatch: pytest.MonkeyPatch, work_dir: Path
) -> None:
    calls: list[tuple[Path, Path, bool]] = []

    def record(self: Path, target: Path, target_is_directory: bool = False) -> None:
        calls.append((self, target, target_is_directory))

    monkeypatch.setenv("NETSENTINEL_REQUIRE_SYMLINKS", "1")
    monkeypatch.setattr(Path, "symlink_to", record)
    _make_symlink(work_dir / "link", work_dir, directory=True)
    assert calls == [(work_dir / "link", work_dir, True)]


def test_symlinked_directory_escape_rejected(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    outside = work_dir / "outside"
    outside.mkdir()
    (work_dir / "reports").mkdir()
    _make_symlink(work_dir / "reports" / "link", outside, directory=True)
    net = fake_network()
    result = run(["-p", "80", "-o", "link/report.txt", "127.0.0.1"], net=net)
    assert result.code == 2
    assert "link" in result.err
    assert list(outside.iterdir()) == []
    assert net.connects == []


def test_symlinked_file_escape_rejected_even_with_force(
    run: Callable[..., Run], work_dir: Path
) -> None:
    victim = work_dir / "victim.txt"
    victim.write_text("do not touch\n", encoding="utf-8")
    (work_dir / "reports").mkdir()
    _make_symlink(work_dir / "reports" / "report.txt", victim, directory=False)
    result = run(["-p", "80", "--force", "-o", "report.txt", "127.0.0.1"])
    assert result.code == 2
    assert victim.read_text(encoding="utf-8") == "do not touch\n"


def test_symlink_pointing_inside_is_still_rejected(run: Callable[..., Run], work_dir: Path) -> None:
    real = work_dir / "reports" / "real"
    real.mkdir(parents=True)
    _make_symlink(work_dir / "reports" / "alias", real, directory=True)
    assert run(["-p", "80", "-o", "alias/r.txt", "127.0.0.1"]).code == 2


def test_symlinked_reports_directory_rejected(run: Callable[..., Run], work_dir: Path) -> None:
    elsewhere = work_dir / "elsewhere"
    elsewhere.mkdir()
    _make_symlink(work_dir / "reports", elsewhere, directory=True)
    result = run(["-p", "80", "-o", "r.txt", "127.0.0.1"])
    assert result.code == 2
    assert list(elsewhere.iterdir()) == []


@pytest.mark.parametrize("link_name", ["reports", "reports/sub", "reports/sub/r.txt"])
def test_link_detection_without_symlink_privilege(
    run: Callable[..., Run],
    monkeypatch: pytest.MonkeyPatch,
    fake_network: Callable[..., Any],
    work_dir: Path,
    link_name: str,
) -> None:
    """Exercises the link checks where creating real symlinks is not permitted."""
    (work_dir / "reports" / "sub").mkdir(parents=True)
    pretend = (work_dir / link_name).absolute()
    real_is_symlink = Path.is_symlink

    def is_symlink(self: Path) -> bool:
        return self.absolute() == pretend or real_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", is_symlink)
    net = fake_network()
    result = run(["-p", "80", "--force", "-o", "sub/r.txt", "127.0.0.1"], net=net)
    assert result.code == 2
    assert "link" in result.err
    assert net.connects == []
    assert not (work_dir / "reports" / "sub" / "r.txt").exists()


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows-only")
def test_junction_escape_rejected(run: Callable[..., Run], work_dir: Path) -> None:
    import _winapi  # type: ignore[import-not-found]

    outside = work_dir / "outside"
    outside.mkdir()
    (work_dir / "reports").mkdir()
    _winapi.CreateJunction(str(outside), str(work_dir / "reports" / "junction"))
    result = run(["-p", "80", "-o", "junction/report.txt", "127.0.0.1"])
    assert result.code == 2
    assert list(outside.iterdir()) == []


# Names Windows treats specially: device names (any case, any extension,
# trailing spaces, superscript digits), names it would strip (trailing dot or
# space) and characters it does not allow in file names.
WINDOWS_RESERVED_NAME_CASES = (
    "CON",
    "con",
    "Con.txt",
    "PRN",
    "AUX.log",
    "NUL",
    "NUL.tar.gz",
    "NUL .txt",
    "COM1",
    "com9.csv",
    "LPT1",
    "LPT9.txt",
    "COM\u00b9",
    "LPT\u00b3.txt",
    "CONIN$",
    "CONOUT$.txt",
    "report.",
    "report ",
    "a:b",
    "a<b",
    "a>b",
    'a"b',
    "a|b",
    "a?b",
    "a*b",
    "a\tb",
)


@pytest.mark.windows
@pytest.mark.skipif(
    sys.platform != "win32" or not hasattr(os.path, "isreserved"),
    reason="os.path.isreserved exists only on Windows, from Python 3.13",
)
def test_every_name_windows_reserves_is_refused(work_dir: Path) -> None:
    # Python's own judgement of each name, on the running Windows: whatever it
    # reserves must be refused as a report name. Names it does not reserve
    # are not asserted either way, so a later Python cannot break this test.
    isreserved: Callable[[str], bool] = getattr(os.path, "isreserved")  # noqa: B009
    reserved = [name for name in WINDOWS_RESERVED_NAME_CASES if isreserved(name)]
    assert "CON" in reserved  # the comparison means something
    for name in reserved:
        with pytest.raises(cli.ValidationError):
            cli.resolve_report_path(name, reports_dir=work_dir / "reports", force=False)
    assert not (work_dir / "reports").exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["-p", "0", "127.0.0.1"],  # bad port
        ["-p", "80", "--timeout", "99", "127.0.0.1"],  # bad timeout
        ["-p", "80", "printer"],  # bad target
        ["-p", "80", "8.8.8.8"],  # safety refusal
        ["-p", "80", "missing.test"],  # nothing resolved
        ["-p", "1-1024", "127.0.0.1", "10.0.0.5"],  # probe cap
    ],
)
def test_reports_dir_not_created_unless_a_report_is_written(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path, argv: list[str]
) -> None:
    net = fake_network()
    result = run(["-o", "r.txt", *argv], net=net)
    assert result.code in (2, 3, 4)
    assert not (work_dir / "reports").exists()
    assert net.connects == []


def test_reports_dir_not_created_for_missing_subdirectory(
    run: Callable[..., Run], work_dir: Path
) -> None:
    result = run(["-p", "80", "-o", "sub/r.txt", "127.0.0.1"])
    assert result.code == 2
    assert "does not exist" in result.err
    assert not (work_dir / "reports").exists()


class _ChangeDuringScan:
    """Socket factory that changes the filesystem once, while the scan runs."""

    def __init__(self, inner: Any, action: Callable[[], None]) -> None:
        self.inner = inner
        self.action: Callable[[], None] | None = action

    def __call__(self, family: int, type_: int) -> Any:
        if self.action is not None:
            action, self.action = self.action, None
            action()
        return self.inner(family, type_)


@pytest.mark.parametrize("force", [False, True])
def test_link_appearing_during_scan_is_caught_before_writing(
    run: Callable[..., Run],
    monkeypatch: pytest.MonkeyPatch,
    fake_network: Callable[..., Any],
    work_dir: Path,
    force: bool,
) -> None:
    sub = work_dir / "reports" / "sub"
    sub.mkdir(parents=True)
    links: set[Path] = set()
    real_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path, "is_symlink", lambda self: self.absolute() in links or real_is_symlink(self)
    )
    net = _ChangeDuringScan(fake_network(), lambda: links.add(sub.absolute()))
    argv = ["-p", "80", "-o", "sub/r.txt", "127.0.0.1"]
    result = run(["--force", *argv] if force else argv, net=net)
    assert result.code == 1
    assert "report not written" in result.err
    assert "link" in result.err
    assert list(sub.iterdir()) == []


def test_reports_root_replaced_during_scan_is_caught(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    monkeypatch: pytest.MonkeyPatch,
    work_dir: Path,
) -> None:
    reports = work_dir / "reports"
    reports.mkdir()

    def replace_with_file() -> None:
        reports.rmdir()
        reports.write_text("not a directory\n", encoding="utf-8")

    net = _ChangeDuringScan(fake_network(), replace_with_file)
    rendered = _record_render(monkeypatch)
    result = run(["-p", "80", "-o", "r.txt", "127.0.0.1"], net=net)
    assert result.code == 1
    assert "not a directory" in result.err
    assert rendered == [result.out]  # P5.1 F-06: the report follows on stdout
    assert reports.read_text(encoding="utf-8") == "not a directory\n"


def test_partial_report_is_revalidated_too(
    run: Callable[..., Run],
    monkeypatch: pytest.MonkeyPatch,
    fake_network: Callable[..., Any],
    work_dir: Path,
) -> None:
    sub = work_dir / "reports" / "sub"
    sub.mkdir(parents=True)
    links: set[Path] = set()
    real_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path, "is_symlink", lambda self: self.absolute() in links or real_is_symlink(self)
    )
    inner = fake_network({("127.0.0.1", 81): KeyboardInterrupt})
    net = _ChangeDuringScan(inner, lambda: links.add(sub.absolute()))
    rendered = _record_render(monkeypatch)
    result = run(["-p", "80,81", "-o", "sub/r.txt", "127.0.0.1"], net=net)
    assert result.code == 130  # P5.1 F-06: an interrupted run keeps 130
    assert result.err.splitlines() == [
        "netsentinel: interrupted; reporting partial results",
        "netsentinel: error: report not written: report path must not pass through a link: "
        f"{sanitize_ascii(str(sub))}",
        "netsentinel: writing the report to standard output instead",
    ]
    assert list(sub.iterdir()) == []
    # The partial report is not lost: stdout holds exactly the rendered report, nothing else.
    assert rendered == [result.out]
    assert "INTERRUPTED: partial results" in result.out


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="junctions are Windows-only")
def test_junction_swapped_in_during_scan_is_caught(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    import _winapi  # type: ignore[import-not-found]

    outside = work_dir / "outside"
    outside.mkdir()
    sub = work_dir / "reports" / "sub"
    sub.mkdir(parents=True)

    def swap() -> None:
        sub.rmdir()
        _winapi.CreateJunction(str(outside), str(sub))

    net = _ChangeDuringScan(fake_network(), swap)
    result = run(["-p", "80", "-o", "sub/r.txt", "127.0.0.1"], net=net)
    assert result.code == 1
    assert "report not written" in result.err
    assert list(outside.iterdir()) == []


def test_write_failure_after_scan_exit_1(
    run: Callable[..., Run], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_open(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(builtins, "open", failing_open)
    rendered = _record_render(monkeypatch)
    result = run(["-p", "80", "-o", "report.txt", "127.0.0.1"])
    assert result.code == 1
    assert "could not write report" in result.err
    assert "Permission denied" in result.err
    # P5.1 F-06: the results are not lost; the report follows on stdout.
    assert rendered == [result.out]
    assert "NetSentinel" in result.out


def _record_render(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record every report ``cli.render`` returns, exactly as returned."""
    rendered: list[str] = []
    real_render = cli.render

    def recording_render(*args: Any, **kwargs: Any) -> str:
        text = real_render(*args, **kwargs)
        rendered.append(text)
        return text

    monkeypatch.setattr(cli, "render", recording_render)
    return rendered


def test_single_label_hostname_rejected_by_cli(
    run: Callable[..., Run], fake_dns: Callable[..., Any]
) -> None:
    dns = fake_dns({"printer": ["10.0.0.5"]})
    result = run(["-p", "80", "printer"], dns=dns)
    assert result.code == 2
    assert "single-label" in result.err
    assert dns.calls == []


def test_duplicate_targets_scanned_once_via_cli(
    run: Callable[..., Run], fake_dns: Callable[..., Any], fake_network: Callable[..., Any]
) -> None:
    dns = fake_dns({"host.example": ["10.0.0.5"]})
    net = fake_network()
    result = run(["-p", "80", "Host.Example", "host.example.", "HOST.EXAMPLE"], dns=dns, net=net)
    assert result.code == 0
    assert dns.hosts == ["host.example"]
    assert net.endpoints == [("10.0.0.5", 80)]


def test_port_cap_enforced_by_cli(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    result = run(["-p", "1-1025", "127.0.0.1"], net=net)
    assert result.code == 2
    assert "1024" in result.err
    assert net.connects == []


def test_argv_defaults_to_sys_argv(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["netsentinel", "--version"])
    assert cli.main() == 0
    assert capsys.readouterr().out.strip() == f"netsentinel {__version__}"


def test_main_never_raises_system_exit(run: Callable[..., Run]) -> None:
    for argv in (["--help"], ["--version"], [], ["-p"]):
        assert isinstance(run(argv).code, int)


def test_build_parser_has_no_side_effects(capsys: pytest.CaptureFixture[str]) -> None:
    parser = cli.build_parser()
    assert parser.prog == "netsentinel"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


@pytest.mark.parametrize("flag", [[], ["-4"], ["-6"]])
def test_scoped_ipv4_mapped_dns_answer_exits_3(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    flag: list[str],
) -> None:
    raw = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.9", 0, 0, 2))]
    dns, net = fake_dns({"mapped.test": raw}, raw=True), fake_network()
    result = run(["-p", "80", *flag, "mapped.test"], dns=dns, net=net)
    assert result.code == 3
    assert "zone" in result.err
    assert net.connects == []


@pytest.mark.parametrize(
    "path",
    [
        "report.txt.",
        "report.txt ",
        "report.txt. .",
        "report.",
        "sub./report.txt",
        "sub /report.txt",
        "sub\\. \\report.txt",
        "...",
    ],
)
def test_report_path_components_ending_in_space_or_dot_rejected(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path, path: str
) -> None:
    (work_dir / "reports").mkdir()
    (work_dir / "reports" / "sub").mkdir()
    net = fake_network()
    result = run(["-p", "80", "-o", path, "127.0.0.1"], net=net)
    assert result.code == 2
    assert "must not end with a space or a dot" in result.err
    assert net.connects == []
    assert sorted(p.name for p in (work_dir / "reports").rglob("*")) == ["sub"]


@pytest.mark.parametrize("path", ["report.txt", ".hidden.txt", "sub/r.v2.json", "a b.txt"])
def test_ordinary_dotted_and_spaced_report_names_still_accepted(
    run: Callable[..., Run], work_dir: Path, path: str
) -> None:
    (work_dir / "reports" / "sub").mkdir(parents=True)
    result = run(["-p", "80", "-o", path, "127.0.0.1"])
    assert result.code == 0
    assert (work_dir / "reports" / path).is_file()


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["-p", "080", "127.0.0.1"], "leading zeros"),
        (["-p", "80\t", "127.0.0.1"], "invalid character"),
        (["-p", "80\x1c", "127.0.0.1"], "invalid character"),
        (["-p", "80", "--timeout", "1_0", "127.0.0.1"], "timeout"),
        (["-p", "80", "--dns-timeout", "1_5", "127.0.0.1"], "dns timeout"),
    ],
)
def test_stricter_input_rules_exit_2_without_network(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    argv: list[str],
    message: str,
) -> None:
    dns, net = fake_dns(), fake_network()
    result = run(argv, dns=dns, net=net)
    assert result.code == 2
    assert message in result.err
    assert dns.calls == []
    assert net.connects == []


def test_only_target_over_dns_entry_ceiling_exits_4(
    monkeypatch: pytest.MonkeyPatch,
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
) -> None:
    from netsentinel import resolver

    monkeypatch.setattr(resolver, "MAX_DNS_ENTRIES", 2)
    dns = fake_dns({"many.test": ["10.0.0.1", "10.0.0.2", "10.0.0.3"]})
    net = fake_network()
    result = run(["-p", "80", "many.test"], dns=dns, net=net)
    assert result.code == 4
    assert net.connects == []


# --- Phase 2 audit: report path characters, separators and OS errors -------


_BAD_REPORT_NAMES = [
    "rep\x01ort.txt",
    "report\x1f.txt",
    "report\x7f.txt",
    "rep\nort.txt",
    "rep\tort.txt",
    "report\x85.txt",
    "rep\u200bort.txt",  # zero-width space
    "rep\u202eort.txt",  # right-to-left override
    "a<b.txt",
    "a>b.txt",
    'a"b.txt',
    "a|b.txt",
    "a?b.txt",
    "a*b.txt",
    "sub/a?b.txt",
    "sub\\a*b.txt",
    "bad\x01dir/report.txt",
    "bad|dir/report.txt",
]
_DIRECTORY_LIKE_NAMES = ["sub/", "sub\\", "sub/.", "sub\\.", ".", "./", "sub//", "sub/./"]


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("path", _BAD_REPORT_NAMES)
def test_control_and_windows_illegal_characters_rejected(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    work_dir: Path,
    path: str,
    force: bool,
) -> None:
    (work_dir / "reports" / "sub").mkdir(parents=True)
    net = fake_network()
    result = run(["-p", "80", "-o", path, *(["--force"] if force else []), "127.0.0.1"], net=net)
    assert result.code == 2
    assert "character" in result.err
    assert net.connects == []
    assert sorted(p.name for p in (work_dir / "reports").rglob("*")) == ["sub"]


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("path", _DIRECTORY_LIKE_NAMES)
def test_paths_naming_a_directory_rejected(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    work_dir: Path,
    path: str,
    force: bool,
) -> None:
    (work_dir / "reports" / "sub").mkdir(parents=True)
    net = fake_network()
    result = run(["-p", "80", "-o", path, *(["--force"] if force else []), "127.0.0.1"], net=net)
    assert result.code == 2
    assert result.err.startswith("netsentinel: error: ")
    assert net.connects == []
    assert sorted(p.name for p in (work_dir / "reports").rglob("*")) == ["sub"]


def test_trailing_separator_no_longer_writes_a_file_named_like_the_directory(
    run: Callable[..., Run], work_dir: Path
) -> None:
    (work_dir / "reports").mkdir()
    result = run(["-p", "80", "-o", "sub/", "127.0.0.1"])
    assert result.code == 2
    assert "not a directory" in result.err
    assert not (work_dir / "reports" / "sub").exists()


@pytest.mark.parametrize("force", [False, True])
def test_absolute_path_with_bad_name_below_reports_rejected(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path, force: bool
) -> None:
    (work_dir / "reports").mkdir()
    net = fake_network()
    for name in ["a?b.txt", "report.txt.", "con.txt", "rep\x01ort.txt"]:
        path = str(work_dir / "reports" / name)
        argv = ["-p", "80", "-o", path, *(["--force"] if force else []), "127.0.0.1"]
        assert run(argv, net=net).code == 2, name
    for path in [str(work_dir / "reports") + "\\", str(work_dir / "reports" / "sub") + "\\."]:
        assert run(["-p", "80", "-o", path, "127.0.0.1"], net=net).code == 2, path
    assert net.connects == []


@pytest.mark.parametrize("ancestor", ["con.backup", "aux.data", "nul.d", "COM1.x"])
def test_absolute_path_under_device_like_ancestor_accepted(
    monkeypatch: pytest.MonkeyPatch, run: Callable[..., Run], work_dir: Path, ancestor: str
) -> None:
    """The name rules apply below the reports directory, not to its parents."""
    project = work_dir / ancestor
    try:
        (project / "reports").mkdir(parents=True)
    except OSError as exc:  # pragma: no cover - depends on the Windows version
        pytest.skip(f"cannot create a directory named {ancestor!r} here: {exc}")
    monkeypatch.chdir(project)
    target = project / "reports" / "scan.txt"
    result = run(["-p", "80", "-o", str(target), "127.0.0.1"])
    assert result.code == 0, result.err
    assert target.is_file()
    # Relative paths through such a name inside reports are still refused.
    (project / "reports" / "aux.d").mkdir()
    assert run(["-p", "80", "-o", "aux.d/x.txt", "127.0.0.1"]).code == 2


def _raise_os_error(*_args: Any, **_kwargs: Any) -> Any:
    raise PermissionError(13, "Access is denied")


@pytest.mark.parametrize("patched", ["resolve", "is_dir", "exists", "link-check"])
def test_filesystem_error_while_checking_report_path_exits_2(
    monkeypatch: pytest.MonkeyPatch,
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    work_dir: Path,
    patched: str,
) -> None:
    (work_dir / "reports").mkdir()
    if patched == "link-check":
        monkeypatch.setattr(cli, "_is_link", _raise_os_error)
    else:
        monkeypatch.setattr(cli.Path, patched, _raise_os_error)
    net = fake_network()
    result = run(["-p", "80", "-o", "scan.txt", "127.0.0.1"], net=net)
    assert result.code == 2
    assert "could not check report path" in result.err
    assert "Access is denied" in result.err
    assert "Traceback" not in result.err
    assert net.connects == []


def test_filesystem_error_while_rechecking_before_write_exits_1(
    monkeypatch: pytest.MonkeyPatch,
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    work_dir: Path,
) -> None:
    """At write time a failed re-check is a report error, as before."""
    (work_dir / "reports").mkdir()
    real_write = cli._write_report

    def write_with_failing_check(*args: Any, **kwargs: Any) -> Path:
        monkeypatch.setattr(cli, "_is_link", _raise_os_error)
        return real_write(*args, **kwargs)

    monkeypatch.setattr(cli, "_write_report", write_with_failing_check)
    result = run(["-p", "80", "-o", "scan.txt", "127.0.0.1"], net=fake_network())
    assert result.code == 1
    assert "report not written: could not check report path" in result.err
    assert not (work_dir / "reports" / "scan.txt").exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["-p", "80", "--timeout", "\t2", "127.0.0.1"],
        ["-p", "80", "--timeout", "2\n", "127.0.0.1"],
        ["-p", "80", "--timeout", "2\xa0", "127.0.0.1"],
        ["-p", "80", "--timeout", "1e1", "127.0.0.1"],
        ["-p", "80", "--timeout", "+2", "127.0.0.1"],
        ["-p", "80", "--dns-timeout", "\x1c5", "127.0.0.1"],
        ["-p", "80", "--dns-timeout", "5e0", "127.0.0.1"],
    ],
)
def test_timeout_syntax_errors_exit_2_without_network(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    argv: list[str],
) -> None:
    dns, net = fake_dns(), fake_network()
    result = run(argv, dns=dns, net=net)
    assert result.code == 2
    assert "number of seconds" in result.err
    assert dns.calls == []
    assert net.connects == []


@pytest.mark.parametrize("flag", [[], ["-4"], ["-6"]])
@pytest.mark.parametrize("address", ["fd00::1%eth0", "::ffff:10.0.0.1%eth0", "::1%lo"])
def test_string_zone_in_dns_answer_exits_3(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    flag: list[str],
    address: str,
) -> None:
    raw = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, 0, 0, 0)),
    ]
    dns, net = fake_dns({"zoned.test": raw}, raw=True), fake_network()
    result = run(["-p", "80", *flag, "zoned.test"], dns=dns, net=net)
    assert result.code == 3
    assert "zone" in result.err
    assert net.connects == []


# --- Phase 2 round 2: device names, drive paths, ":" and cwd errors ---------


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize(
    "path",
    [
        "COM\u00b9",
        "COM\u00b2.txt",
        "com\u00b3.json",
        "LPT\u00b9",
        "lpt\u00b2.txt",
        "LPT\u00b3 .log",
        "sub/COM\u00b9.txt",
        "sub/lpt\u00b3",
    ],
)
def test_superscript_com_and_lpt_device_names_rejected(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    work_dir: Path,
    path: str,
    force: bool,
) -> None:
    (work_dir / "reports" / "sub").mkdir(parents=True)
    net = fake_network()
    result = run(["-p", "80", "-o", path, *(["--force"] if force else []), "127.0.0.1"], net=net)
    assert result.code == 2
    assert "reserved device name" in result.err
    assert net.connects == []
    assert sorted(p.name for p in (work_dir / "reports").rglob("*")) == ["sub"]


@pytest.mark.parametrize(
    "name", ["COM\u00b9", "COM\u00b2", "COM\u00b3", "LPT\u00b9", "LPT\u00b2", "LPT\u00b3"]
)
def test_superscript_device_names_are_in_the_reserved_set(name: str) -> None:
    assert name in cli._WINDOWS_DEVICE_NAMES


@pytest.mark.parametrize(
    "name", ["COM\u00b9x.txt", "COMPORT\u00b9.txt", "LPT\u00b9\u00b9.txt", "COM4\u00b9.txt"]
)
def test_names_merely_containing_superscripts_still_accepted(
    run: Callable[..., Run], work_dir: Path, name: str
) -> None:
    (work_dir / "reports").mkdir()
    assert run(["-p", "80", "-o", name, "127.0.0.1"]).code == 0
    assert (work_dir / "reports" / name).is_file()


@pytest.mark.parametrize(
    "raw", ["C:/reports/r.txt", "C:\\reports\\r.txt", "c:r.txt", "C:", "Z:/x", "c:/"]
)
def test_windows_drive_paths_rejected_on_posix(raw: str) -> None:
    with pytest.raises(cli.ValidationError):
        cli._check_report_text(raw, windows=False)


@pytest.mark.parametrize("raw", ["C:/reports/r.txt", "C:\\reports\\r.txt", "D:\\a\\b.json"])
def test_absolute_windows_drive_paths_pass_the_text_check_on_windows(raw: str) -> None:
    cli._check_report_text(raw, windows=True)  # containment is checked later


@pytest.mark.parametrize("raw", ["c:r.txt", "C:"])
def test_drive_relative_paths_rejected_on_windows(raw: str) -> None:
    with pytest.raises(cli.ValidationError, match="drive-relative"):
        cli._check_report_text(raw, windows=True)


@pytest.mark.parametrize("windows", [False, True])
def test_colon_in_an_ancestor_directory_is_not_judged_by_the_text_check(windows: bool) -> None:
    """A POSIX parent directory may contain ":"; only names below reports may not."""
    cli._check_report_text("/home/user/my:project/reports/scan.txt", windows=windows)


@pytest.mark.parametrize("part", ["scan.txt:stream", "a:b", ":x", "x:", "sub:dir"])
def test_colon_in_a_name_below_reports_rejected(part: str) -> None:
    with pytest.raises(cli.ValidationError, match="alternate data streams"):
        cli._check_report_name(part, part)


@pytest.mark.parametrize("path", ["report.txt:hidden", "sub/a:b.txt", "sub\\x:$DATA"])
def test_alternate_data_streams_still_rejected_end_to_end(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path, path: str
) -> None:
    (work_dir / "reports" / "sub").mkdir(parents=True)
    net = fake_network()
    result = run(["-p", "80", "-o", path, "127.0.0.1"], net=net)
    assert result.code == 2
    assert net.connects == []


def test_absolute_path_with_stream_below_reports_rejected(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    (work_dir / "reports").mkdir()
    net = fake_network()
    path = str(work_dir / "reports" / "scan.txt") + ":hidden"
    result = run(["-p", "80", "-o", path, "127.0.0.1"], net=net)
    assert result.code == 2
    assert "alternate data streams" in result.err
    assert net.connects == []


def _missing_cwd(*_args: Any, **_kwargs: Any) -> Any:
    raise FileNotFoundError(2, "The current directory no longer exists")


def test_working_directory_error_while_checking_report_path_exits_2(
    monkeypatch: pytest.MonkeyPatch, run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    monkeypatch.setattr(cli.Path, "absolute", _missing_cwd)
    net = fake_network()
    result = run(["-p", "80", "-o", "scan.txt", "127.0.0.1"], net=net)
    assert result.code == 2
    assert "could not check report path" in result.err
    assert "no longer exists" in result.err
    assert "Traceback" not in result.err
    assert net.connects == []


def test_working_directory_error_while_writing_report_exits_1(
    monkeypatch: pytest.MonkeyPatch,
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    work_dir: Path,
) -> None:
    real_write = cli._write_report

    def write_after_cwd_vanished(*args: Any, **kwargs: Any) -> Path:
        monkeypatch.setattr(cli.Path, "absolute", _missing_cwd)
        return real_write(*args, **kwargs)

    monkeypatch.setattr(cli, "_write_report", write_after_cwd_vanished)
    result = run(["-p", "80", "-o", "scan.txt", "127.0.0.1"], net=fake_network())
    assert result.code == 1
    assert "could not create reports directory reports" in result.err
    assert "no longer exists" in result.err
    assert "Traceback" not in result.err
    assert not (work_dir / "reports").exists()


# --- Final audit: POSIX segments that start with a backslash or a drive -----


class _PosixPathOnWindows(PurePosixPath):
    """Stands in for ``pathlib.Path`` so POSIX splitting can be run anywhere.

    Only the pure operations the name checks need are available; anything
    that would touch the filesystem raises AttributeError.
    """

    def absolute(self) -> PurePosixPath:
        return PurePosixPath("/work") / self


def _simulate_posix(monkeypatch: pytest.MonkeyPatch) -> None:
    real_check_text = cli._check_report_text

    def posix_check_text(raw: str) -> None:
        real_check_text(raw, windows=False)

    monkeypatch.setattr(cli, "Path", _PosixPathOnWindows)
    monkeypatch.setattr(cli, "_check_report_text", posix_check_text)


_BACKSLASH_SEGMENT_CASES = [
    ("bad|dir/\\report.txt", "not allowed in file names"),
    ("CON/\\report.txt", "reserved device name"),
    ("a:b/\\report.txt", "Windows drive paths are not valid on this system"),
    ("sub/a:b/\\report.txt", "alternate data streams"),
    ("ok/\\report.txt", "must be plain names"),
    ("ok/\\\\server\\CON\\report.txt", "must be plain names"),
]


@pytest.mark.parametrize(("path", "message"), _BACKSLASH_SEGMENT_CASES)
def test_posix_backslash_segment_cannot_hide_an_earlier_component(
    monkeypatch: pytest.MonkeyPatch,
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    path: str,
    message: str,
) -> None:
    _simulate_posix(monkeypatch)
    net = fake_network()
    result = run(["-p", "80", "-o", path, "--force", "127.0.0.1"], net=net)
    assert result.code == 2
    assert message in result.err
    assert "Traceback" not in result.err
    assert net.connects == []


@pytest.mark.parametrize(
    ("segments", "message"),
    [
        (("bad|dir", "\\report.txt"), "not allowed in file names"),
        (("CON", "\\report.txt"), "reserved device name"),
        (("a:b", "\\report.txt"), "alternate data streams"),
        (("ok", "\\report.txt"), "must be plain names"),
        (("ok", "C:\\report.txt"), "alternate data streams"),
        (("ok", "\\\\server\\share\\report.txt"), "must be plain names"),
    ],
)
def test_each_segment_is_checked_on_its_own(segments: tuple[str, ...], message: str) -> None:
    with pytest.raises(cli.ValidationError, match=message):
        cli._check_report_names(segments, "/".join(segments))


@pytest.mark.parametrize(
    "segments", [("report.txt",), ("good", "report.txt"), ("a", "b", "scan.json")]
)
def test_plain_segments_still_accepted(segments: tuple[str, ...]) -> None:
    cli._check_report_names(segments, "/".join(segments))


def test_valid_posix_path_reaches_the_disk_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    _simulate_posix(monkeypatch)
    seen: list[tuple[Any, Any]] = []

    def record(root: Any, candidate: Any, *, force: bool) -> Any:
        seen.append((root, candidate))
        return candidate

    monkeypatch.setattr(cli, "_check_report_on_disk", record)
    result = cli.resolve_report_path(
        "good/report.txt", reports_dir=cli.Path("reports"), force=False
    )
    assert result == PurePosixPath("/work/reports/good/report.txt")
    assert seen == [(PurePosixPath("/work/reports"), result)]


# --- CSV reports -------------------------------------------------------------------

CSV_HEADER = (
    "target,address,port,status,elapsed_ms,error_type,error_message,errno,winerror,"
    "service,service_basis,"
    "banner_status,banner,banner_bytes,banner_truncated,banner_error_type,banner_error_message,"
    "scan_profile,error_category,banner_error_category\n"  # P4.4 appended the last two
)


def _csv_main(
    argv: list[str],
    *,
    net: Any,
    fake_dns: Callable[..., Any],
    fixed_now: Any,
    clock: Callable[[], float] | None = None,
) -> Run:
    """Run the CLI with fake DNS and network and a deterministic elapsed clock."""
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(
        getaddrinfo=fake_dns(),
        socket_factory=net,
        now=fixed_now,
        clock=clock if clock is not None else _StepClock(),
    )
    code = cli.main(argv, stdout=out, stderr=err, deps=deps)
    return Run(code, out.getvalue(), err.getvalue())


class _StepClock:
    """Elapsed-time clock advancing 0.25 s per read, so every probe takes 250 ms."""

    def __init__(self) -> None:
        self.value = 100.0

    def __call__(self) -> float:
        self.value += 0.25
        return self.value


class _ListClock:
    def __init__(self, *values: float) -> None:
        self.values = list(values)

    def __call__(self) -> float:
        return self.values.pop(0)


def test_usage_lists_csv(run: Callable[..., Run]) -> None:
    result = run(["--help"])
    assert "--format {text,json,csv}" in result.out


def test_csv_report_on_stdout_lists_closed_ports(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("127.0.0.1", 22): None, ("127.0.0.1", 81): TimeoutError})
    argv = ["-p", "22,23,81", "--format", "csv", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 0
    assert result.err == ""
    assert result.out == (
        CSV_HEADER
        + "127.0.0.1,127.0.0.1,22,open,250.000,,,,,ssh,port,not_requested,,,,,,,,\n"
        + "127.0.0.1,127.0.0.1,23,closed,250.000,,,,,,,,,,,,,,,\n"
        + "127.0.0.1,127.0.0.1,81,filtered,250.000,,,,,,,,,,,,,,,\n"
    )
    again = _csv_main(
        [*argv[:-1], "--show-closed", argv[-1]], net=net, fake_dns=fake_dns, fixed_now=fixed_now
    )
    assert again.out == result.out


def test_csv_report_with_unresolved_target_and_error(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("127.0.0.1", 80): OSError(5, "=cmd|' /C calc'!A0, \"x\"")})
    argv = ["-p", "80", "--format", "csv", "missing.test", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 0
    lines = result.out.splitlines()
    assert lines[0] + "\n" == CSV_HEADER
    assert lines[1].startswith("missing.test,,,unresolved,,")
    assert lines[1].endswith(",resolution_failed,")
    # errno 5 is EIO everywhere: not a category NetSentinel knows, so other.
    assert lines[2] == (
        '127.0.0.1,127.0.0.1,80,error,250.000,OSError,"\'=cmd|\' /C calc\'!A0, ""x""",5,,,,,,,,,,'
        ",other,"
    )


def test_csv_report_file_is_written_with_lf_and_reported(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any, work_dir: Path
) -> None:
    net = fake_network({("127.0.0.1", 22): None})
    argv = ["-p", "22,23", "--format", "csv", "127.0.0.1"]
    printed = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now).out
    argv[0:0] = ["-o", "scan.csv"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 0
    assert result.out == ""
    target = work_dir / "reports" / "scan.csv"
    data = target.read_bytes()
    assert data == printed.encode("ascii")
    assert b"\r" not in data
    _assert_reported_destination(result.err, target)


def test_csv_report_requires_force_and_replaces_atomically(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    reports = work_dir / "reports"
    reports.mkdir()
    existing = reports / "scan.csv"
    existing.write_text("previous\n", encoding="utf-8")
    net = fake_network()
    result = run(["-p", "80", "--format", "csv", "-o", "scan.csv", "127.0.0.1"], net=net)
    assert result.code == 2
    assert "already exists; use --force" in result.err
    assert net.connects == []
    assert existing.read_text(encoding="utf-8") == "previous\n"
    result = run(["-p", "80", "--format", "csv", "--force", "-o", "scan.csv", "127.0.0.1"])
    assert result.code == 0
    assert existing.read_bytes().startswith(CSV_HEADER.encode("ascii"))
    assert sorted(p.name for p in reports.iterdir()) == ["scan.csv"]  # no temp files left


def test_csv_report_path_outside_reports_rejected(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    net = fake_network()
    outside = work_dir / "elsewhere.csv"
    result = run(["-p", "80", "--format", "csv", "-o", str(outside), "127.0.0.1"], net=net)
    assert result.code == 2
    assert net.connects == []
    assert not outside.exists()
    assert not (work_dir / "reports").exists()


def test_csv_symlinked_directory_escape_rejected(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    outside = work_dir / "outside"
    outside.mkdir()
    (work_dir / "reports").mkdir()
    _make_symlink(work_dir / "reports" / "link", outside, directory=True)
    net = fake_network()
    result = run(["-p", "80", "--format", "csv", "-o", "link/r.csv", "127.0.0.1"], net=net)
    assert result.code == 2
    assert list(outside.iterdir()) == []
    assert net.connects == []


def test_csv_symlinked_file_rejected_even_with_force(
    run: Callable[..., Run], work_dir: Path
) -> None:
    victim = work_dir / "victim.csv"
    victim.write_text("do not touch\n", encoding="utf-8")
    (work_dir / "reports").mkdir()
    _make_symlink(work_dir / "reports" / "r.csv", victim, directory=False)
    result = run(["-p", "80", "--format", "csv", "--force", "-o", "r.csv", "127.0.0.1"])
    assert result.code == 2
    assert victim.read_text(encoding="utf-8") == "do not touch\n"


@pytest.mark.parametrize("output", [None, "bad.csv"])
def test_csv_non_finite_elapsed_exits_1_without_a_file(
    output: str | None,
    fake_network: Callable[..., Any],
    fake_dns: Callable[..., Any],
    fixed_now: Any,
    work_dir: Path,
) -> None:
    argv = ["-p", "22,23", "--format", "csv", "127.0.0.1"]
    if output is not None:
        argv[0:0] = ["-o", output]
    clock = _ListClock(0.0, 0.001, 0.0, math.inf)  # the second probe takes forever
    result = _csv_main(
        argv, net=fake_network(), fake_dns=fake_dns, fixed_now=fixed_now, clock=clock
    )
    assert result.code == 1
    assert result.out == ""
    assert result.err == "netsentinel: error: cannot write CSV report: elapsed_ms is not finite\n"
    assert not (work_dir / "reports").exists()


def test_csv_negative_elapsed_is_written_unprefixed(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    clock = _ListClock(10.0, 9.75)  # a clock that goes backwards
    argv = ["-p", "22", "--format", "csv", "127.0.0.1"]
    result = _csv_main(
        argv, net=fake_network(), fake_dns=fake_dns, fixed_now=fixed_now, clock=clock
    )
    assert result.code == 0
    assert result.out == CSV_HEADER + "127.0.0.1,127.0.0.1,22,closed,-250.000,,,,,,,,,,,,,,,\n"
    clock = _ListClock(10.0, 9.75)
    argv = ["-p", "22", "--format", "json", "127.0.0.1"]
    data = json.loads(
        _csv_main(argv, net=fake_network(), fake_dns=fake_dns, fixed_now=fixed_now, clock=clock).out
    )
    assert data["results"][0]["elapsed_ms"] == -250.0


def test_csv_bool_errno_is_written_as_an_empty_cell(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    # F-07 (fixed in P5.4): a bool errno used to survive ErrorInfo.from_exception,
    # so the CSV report was refused and the run exited 1. It is now recorded as
    # no code. (A report that cannot be rendered still exits 1 without a file:
    # see test_csv_non_finite_elapsed_exits_1_without_a_file.)
    net = fake_network({("127.0.0.1", 80): OSError(True, "odd")})
    result = run(["-p", "80", "--format", "csv", "-o", "r.csv", "127.0.0.1"], net=net)
    assert result.code == 0, result.err
    assert result.out == ""
    target = work_dir / "reports" / "r.csv"
    _assert_reported_destination(result.err, target.resolve())
    text = target.read_text(encoding="ascii")
    (row,) = csv.DictReader(io.StringIO(text))
    assert (row["status"], row["error_message"], row["errno"], row["winerror"]) == (
        "error",
        "odd",
        "",
        "",
    )
    assert row["error_category"] == "other"
    json_run = run(["-p", "80", "--format", "json", "127.0.0.1"], net=net)
    assert json_run.code == 0
    error = json.loads(json_run.out)["results"][0]["error"]
    assert (error["errno"], error["winerror"], error["category"]) == (None, None, "other")


def test_csv_partial_report_after_ctrl_c(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any, work_dir: Path
) -> None:
    net = fake_network({("127.0.0.1", 22): None, ("127.0.0.1", 80): KeyboardInterrupt})
    argv = ["-p", "22,80", "--format", "csv", "-o", "partial.csv", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 130
    assert result.out == ""
    text = (work_dir / "reports" / "partial.csv").read_text(encoding="ascii")
    assert (
        text
        == CSV_HEADER + "127.0.0.1,127.0.0.1,22,open,250.000,,,,,ssh,port,not_requested,,,,,,,,\n"
    )  # no metadata rows


def test_csv_invalid_partial_report_after_ctrl_c_writes_nothing(
    fake_network: Callable[..., Any],
    fake_dns: Callable[..., Any],
    fixed_now: Any,
    work_dir: Path,
) -> None:
    net = fake_network({("127.0.0.1", 80): KeyboardInterrupt})
    clock = _ListClock(0.0, math.nan, 0.0)  # port 80 reads the clock once, then Ctrl+C
    argv = ["-p", "22,80", "--format", "csv", "-o", "partial.csv", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now, clock=clock)
    assert result.code == 130
    assert result.err == (
        "netsentinel: interrupted; reporting partial results\n"
        "netsentinel: error: cannot write CSV report: elapsed_ms is not finite\n"
    )
    assert not (work_dir / "reports").exists()


# --- port-based service names (P4.1.1) ----------------------------------------------


def test_text_report_shows_port_based_service_names_with_the_inference_note(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("127.0.0.1", 22): None, ("127.0.0.1", 47001): None})
    argv = ["-p", "22,23,47001", "--show-closed", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 0
    lines = result.out.splitlines()
    assert "TARGET     ADDRESS    PORT   STATUS  SERVICE  DETAIL" in lines
    assert "127.0.0.1  127.0.0.1  22     open    ssh" in lines
    assert "127.0.0.1  127.0.0.1  23     closed" in lines  # closed: no name
    assert "127.0.0.1  127.0.0.1  47001  open" in lines  # open, but no known name
    assert lines[-1] == (
        "Service names are inferred from the port number only; "
        "the application on the port was not verified."
    )


def test_json_report_carries_service_and_basis(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("127.0.0.1", 22): None})
    argv = ["-p", "22,23", "--format", "json", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 0
    data = json.loads(result.out)
    assert data["schema_version"] == 1
    assert [
        (r["port"], r["status"], r["service"], r["service_basis"]) for r in data["results"]
    ] == [
        (22, "open", "ssh", "port"),
        (23, "closed", None, None),
    ]


def test_no_new_command_line_options() -> None:
    options = sorted(
        option for action in cli.build_parser()._actions for option in action.option_strings
    )
    assert options == sorted(
        [
            "-h",
            "--help",
            "--version",
            "-p",
            "--ports",
            "--timeout",
            "--dns-timeout",
            "--rate",
            "--workers",
            "-4",
            "-6",
            "--allow-public",
            "--banner",
            "--profile",
            "--list-profiles",
            "--discover",
            "--format",
            "-o",
            "--output",
            "--force",
            "--show-closed",
            "-v",
            "--verbose",
            "--no-logo",
            "--no-animation",
            "--no-color",
        ]
    )


# --- banner collection (P4.1.2) -------------------------------------------------------


def test_banner_option_help_says_nothing_is_sent(run: Callable[..., Run]) -> None:
    help_text = " ".join(run(["--help"]).out.split())
    assert "--banner" in help_text
    assert "nothing is sent" in help_text
    assert "1024 bytes" in help_text
    assert "limit of 1024 per run" in help_text


def test_banner_text_report_and_start_notice(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network(
        {("127.0.0.1", 22): None, ("::1", 22): None},
        replies={("127.0.0.1", 22): [b"SSH-2.0-Test\x1b[2J\r\n"]},
    )
    argv = ["-p", "22,23", "--banner", "127.0.0.1", "::1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 0
    assert result.err == "netsentinel: collecting banners from 2 open port(s), one at a time\n"
    lines = result.out.splitlines()
    assert lines[-3:] == [
        "Banners (data each service sent after a new connection; not verified):",
        "  127.0.0.1:22  received  SSH-2.0-Test\\x1b[2J\\r\\n",
        "  [::1]:22      timeout",
    ]
    assert "\x1b" not in result.out


def test_banner_json_and_csv_reports(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("127.0.0.1", 22): None}, replies={("127.0.0.1", 22): [b"=hi\r\n"]})
    argv = ["-p", "22,23", "--banner", "--format", "json", "127.0.0.1"]
    data = json.loads(_csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now).out)
    assert data["schema_version"] == 1
    first, second = data["results"]
    assert (first["banner_status"], first["banner"], first["banner_bytes"]) == (
        "received",
        "=hi\\r\\n",
        5,
    )
    assert second["banner_status"] is None
    argv[argv.index("json")] = "csv"
    text = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now).out
    assert text.splitlines()[1] == (
        "127.0.0.1,127.0.0.1,22,open,250.000,,,,,ssh,port,received,'=hi\\r\\n,5,false,,,,,"
    )


def test_banner_skipped_notice_when_the_connection_limit_is_used_up(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("127.0.0.1", 1): None})
    argv = ["-p", "1-1024", "--rate", "100", "--banner", "--format", "csv", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 0
    assert result.err == (
        "netsentinel: banner collection skipped for 1 open port(s): "
        "the limit of 1024 connections per run was reached\n"
    )
    assert (
        result.out.splitlines()[1]
        == "127.0.0.1,127.0.0.1,1,open,250.000,,,,,,,skipped,,0,false,,,,,"
    )
    assert len(net.sockets) == 1024


def test_ctrl_c_during_banner_collection_reports_complete_ports_and_exits_130(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network(
        {("127.0.0.1", 22): None, ("127.0.0.1", 25): None},
        replies={("127.0.0.1", 22): [b"SSH-2.0-x\n"], ("127.0.0.1", 25): [KeyboardInterrupt]},
    )
    argv = ["-p", "22,23,25", "--banner", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == cli.EXIT_INTERRUPTED == 130
    assert result.err.splitlines()[-1] == (
        "netsentinel: interrupted during banner collection; the port results are complete; "
        "reporting partial results"
    )
    lines = result.out.splitlines()
    assert "INTERRUPTED: banner collection did not finish; the port results are complete" in lines
    assert "INTERRUPTED: partial results; the scan did not finish" not in lines
    assert lines[-2:] == [
        "  127.0.0.1:22  received     SSH-2.0-x\\n",
        "  127.0.0.1:25  interrupted",
    ]
    assert "Summary: 2 open, 1 closed, 0 filtered, 0 error, 0 unresolved (3 results)" in lines


def test_ctrl_c_during_the_scan_with_banner_keeps_the_original_message(
    fake_network: Callable[..., Any], fake_dns: Callable[..., Any], fixed_now: Any
) -> None:
    net = fake_network({("127.0.0.1", 22): None, ("127.0.0.1", 25): KeyboardInterrupt})
    argv = ["-p", "22,25", "--banner", "--format", "json", "127.0.0.1"]
    result = _csv_main(argv, net=net, fake_dns=fake_dns, fixed_now=fixed_now)
    assert result.code == 130
    assert result.err == "netsentinel: interrupted; reporting partial results\n"
    data = json.loads(result.out)
    assert data["interrupted"] is True
    assert [r["banner_status"] for r in data["results"]] == ["interrupted"]


# --- P5.1 F-06: a report that cannot be written falls back to stdout ----------


def test_report_write_failure_shows_the_error_then_the_whole_report_on_stdout(
    run: Callable[..., Run], monkeypatch: pytest.MonkeyPatch, work_dir: Path
) -> None:
    def failing_open(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(builtins, "open", failing_open)
    rendered = _record_render(monkeypatch)
    result = run(["-p", "80", "--format", "json", "-o", "r.json", "127.0.0.1"])
    target = work_dir / "reports" / "r.json"
    assert result.code == 1
    assert result.err == (
        f"netsentinel: error: could not write report to {sanitize_ascii(str(target))}: "
        "Permission denied\n"
        "netsentinel: writing the report to standard output instead\n"
    )
    # stdout holds exactly the report that would have been written: nothing else.
    assert rendered == [result.out]
    assert json.loads(result.out)["tool"] == "netsentinel"
    assert not target.exists()


@pytest.mark.parametrize("fmt", ["text", "csv"])
def test_report_fallback_keeps_every_format_byte_for_byte(
    run: Callable[..., Run], monkeypatch: pytest.MonkeyPatch, fmt: str
) -> None:
    monkeypatch.setattr(builtins, "open", _raise_os_error)
    rendered = _record_render(monkeypatch)
    result = run(["-p", "80", "--format", fmt, "-o", "r.out", "127.0.0.1"])
    assert result.code == 1
    assert rendered == [result.out]
    assert result.out.isascii()


def test_report_rechecked_and_refused_at_write_time_falls_back_too(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    monkeypatch: pytest.MonkeyPatch,
    work_dir: Path,
) -> None:
    (work_dir / "reports").mkdir()
    target = work_dir / "reports" / "race.txt"

    def create_target() -> None:
        target.write_text("created by someone else\n", encoding="utf-8")

    rendered = _record_render(monkeypatch)
    result = run(
        ["-p", "80", "-o", "race.txt", "127.0.0.1"],
        net=_ChangeDuringScan(fake_network(), create_target),
    )
    assert result.code == 1
    assert result.err.splitlines() == [
        f"netsentinel: error: report not written: report {sanitize_ascii(str(target))} "
        "already exists; use --force to overwrite",
        "netsentinel: writing the report to standard output instead",
    ]
    assert rendered == [result.out]
    assert target.read_text(encoding="utf-8") == "created by someone else\n"


class _BrokenStdout(io.StringIO):
    """A stdout whose every write fails, like a closed pipe."""

    def write(self, _text: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")


@pytest.mark.parametrize("stdout_kind", ["broken-pipe", "closed"])
def test_stdout_failure_after_report_failure_reports_both_errors_in_order(
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Any,
    monkeypatch: pytest.MonkeyPatch,
    stdout_kind: str,
) -> None:
    monkeypatch.setattr(builtins, "open", _raise_os_error)
    out: io.StringIO = _BrokenStdout()
    if stdout_kind == "closed":
        out = io.StringIO()
        out.close()
    err = io.StringIO()
    deps = ScanDeps(getaddrinfo=fake_dns(), socket_factory=fake_network(), now=fixed_now)
    code = cli.main(["-p", "80", "-o", "r.txt", "127.0.0.1"], stdout=out, stderr=err, deps=deps)
    lines = err.getvalue().splitlines()
    assert code == 1
    assert len(lines) == 3
    assert lines[0].startswith("netsentinel: error: could not write report to ")
    assert lines[0].endswith(": Access is denied")  # the original error, first and intact
    assert lines[1] == "netsentinel: writing the report to standard output instead"
    assert lines[2].startswith(
        "netsentinel: error: could not write the report to standard output either: "
    )
    assert "Traceback" not in err.getvalue()
    assert "internal error" not in err.getvalue()


def test_successful_report_write_still_leaves_stdout_empty(
    run: Callable[..., Run], work_dir: Path
) -> None:
    result = run(["-p", "80", "-o", "ok.txt", "127.0.0.1"])
    assert result.code == 0
    assert result.out == ""
    _assert_reported_destination(result.err, work_dir / "reports" / "ok.txt")


# --- P5.1 F-05: report files are owner-only on POSIX ------------------------------


def test_report_file_mode_is_owner_only() -> None:
    assert cli.REPORT_FILE_MODE == 0o600


def test_exclusive_report_creation_asks_for_the_owner_only_mode(
    run: Callable[..., Run], monkeypatch: pytest.MonkeyPatch, work_dir: Path
) -> None:
    """The mode is requested on every platform; POSIX enforces it."""
    calls: list[tuple[str, int]] = []
    real_open = os.open

    def recording_open(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        calls.append((os.fspath(path), mode))
        return real_open(path, flags, mode, **kwargs)

    monkeypatch.setattr(cli.os, "open", recording_open)
    result = run(["-p", "80", "-o", "mode.txt", "127.0.0.1"])
    assert result.code == 0
    target = work_dir / "reports" / "mode.txt"
    # Only the report's own creation matters; os.open is the process-wide function.
    assert [mode for path, mode in calls if Path(path) == target] == [0o600]
    assert "NetSentinel" in target.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077])
@pytest.mark.parametrize("force", [False, True], ids=["create", "force-replace"])
def test_report_files_are_0600_on_posix_on_both_write_paths(
    run: Callable[..., Run], work_dir: Path, umask: int, force: bool
) -> None:
    reports = work_dir / "reports"
    reports.mkdir()
    target = reports / "r.txt"
    if force:
        target.write_text("old report\n", encoding="utf-8")
        target.chmod(0o644)
    previous = os.umask(umask)
    try:
        result = run(["-p", "80", *(["--force"] if force else []), "-o", "r.txt", "127.0.0.1"])
    finally:
        os.umask(previous)
    assert result.code == 0
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert "NetSentinel" in target.read_text(encoding="utf-8")
    assert sorted(p.name for p in reports.iterdir()) == ["r.txt"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_report_in_a_newly_created_reports_dir_is_0600_on_posix(
    run: Callable[..., Run], work_dir: Path
) -> None:
    previous = os.umask(0o022)
    try:
        result = run(["-p", "80", "--format", "csv", "-o", "new.csv", "127.0.0.1"])
    finally:
        os.umask(previous)
    assert result.code == 0
    assert stat.S_IMODE((work_dir / "reports" / "new.csv").stat().st_mode) == 0o600


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="Windows file attributes")
@pytest.mark.parametrize("force", [False, True], ids=["create", "force-replace"])
def test_report_files_stay_ordinary_writable_files_on_windows(
    run: Callable[..., Run], work_dir: Path, force: bool
) -> None:
    reports = work_dir / "reports"
    reports.mkdir()
    target = reports / "w.txt"
    if force:
        target.write_text("old report\n", encoding="utf-8")
    result = run(["-p", "80", *(["--force"] if force else []), "-o", "w.txt", "127.0.0.1"])
    assert result.code == 0
    assert not target.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY
    assert os.access(target, os.W_OK)


# --- startup logo (P6.1) --------------------------------------------------------------
#
# The logo is decided from the streams and the injected terminal access only:
# a run with io.StringIO streams (every other test in this file) never sees it.

_COLOUR = re.compile(r"\x1b\[[0-9;]*m")
_WORDMARK = "N E T S E N T I N E L"
_VT = 0x0004
_STATIC = static_logo(logo_frames(__version__, ColourMode.NONE, Layout.ASCII, 100))


class _Tty(io.StringIO):
    """A stream that says it is an interactive terminal (with no encoding: ASCII art)."""

    def isatty(self) -> bool:
        return True


class _Utf8Tty(_Tty):
    """A UTF-8 terminal, as Python's Windows console streams and most others are."""

    @property
    def encoding(self) -> str:  # type: ignore[override]
        return "utf-8"


class _Cp1252Tty(_Tty):
    @property
    def encoding(self) -> str:  # type: ignore[override]
        return "cp1252"


class _BrokenTty(io.StringIO):
    def isatty(self) -> bool:
        raise OSError("the console went away")


class _FailingTty(_Tty):
    """A terminal whose first ``failures`` writes fail."""

    def __init__(self, failures: int) -> None:
        super().__init__()
        self.failures = failures

    def write(self, text: str) -> int:
        if self.failures:
            self.failures -= 1
            raise OSError("console write failed")
        return super().write(text)


class _Console:
    """Fake Windows console functions; the mode lives in memory."""

    def __init__(self, mode: int = 0x3, *, get_ok: bool = True) -> None:
        self.mode = mode
        self.get_ok = get_ok
        self.modes: list[int] = []

    def GetStdHandle(self, std_handle: int, /) -> Any:
        return 7

    def GetConsoleMode(self, handle: Any, mode: Any, /) -> Any:
        if not self.get_ok:
            return 0
        mode.contents.value = self.mode
        return 1

    def SetConsoleMode(self, handle: Any, mode: int, /) -> Any:
        self.mode = mode
        self.modes.append(mode)
        return 1


def _fresh_now() -> Callable[[], Any]:
    """Like the fixed_now fixture, but new for each run, so two runs match exactly."""
    moments = [datetime(2026, 1, 1, tzinfo=UTC)]

    def now() -> datetime:
        current = moments[-1]
        moments.append(current + timedelta(seconds=1))
        return current

    return now


@dataclass(frozen=True)
class _Startup:
    code: int
    out: str
    err: str
    sleeps: list[float]
    events: list[str]
    console: _Console
    loads: int  # how often the console functions were asked for


@pytest.fixture
def startup_run(
    fake_dns: Callable[..., Any], fake_network: Callable[..., Any], fake_clock: Callable[..., Any]
) -> Callable[..., _Startup]:
    def _run(
        argv: list[str],
        *,
        out: io.StringIO | None = None,
        err: io.StringIO | None = None,
        environ: dict[str, str] | None = None,
        console: _Console | None = None,
        kernel32: Callable[[], Any] | None = None,
        size: Callable[[], tuple[int, int]] = lambda: (100, 40),
        sleep: Callable[[float], None] | None = None,
    ) -> _Startup:
        events: list[str] = []
        sleeps: list[float] = []
        loads = 0
        the_console = console if console is not None else _Console()

        def record_sleep(seconds: float) -> None:
            events.append("sleep")
            sleeps.append(seconds)
            if sleep is not None:
                sleep(seconds)

        def load() -> Any:
            nonlocal loads
            loads += 1
            return kernel32() if kernel32 is not None else the_console

        dns = fake_dns({"host.test": ["127.0.0.1"]})
        network = fake_network()

        def getaddrinfo(*args: Any) -> Any:
            events.append("dns")
            return dns(*args)

        def socket_factory(family: int, type_: int) -> Any:
            events.append("socket")
            return network(family, type_)

        out = out if out is not None else _Tty()
        err = err if err is not None else _Tty()
        code = cli.main(
            argv,
            stdout=out,
            stderr=err,
            deps=ScanDeps(
                getaddrinfo=getaddrinfo,
                socket_factory=socket_factory,
                clock=fake_clock(),
                now=_fresh_now(),
            ),
            terminal=TerminalDeps(
                environ=environ if environ is not None else {},
                sleep=record_sleep,
                kernel32=load,
                size=size,
            ),
        )
        return _Startup(code, out.getvalue(), err.getvalue(), sleeps, events, the_console, loads)

    return _run


def _plain_run(startup_run: Callable[..., _Startup], argv: list[str]) -> _Startup:
    """The same run with redirected stdout and stderr: no logo, as before P6.1."""
    return startup_run(argv, out=io.StringIO(), err=io.StringIO())


def _logo_shown(err: str) -> bool:
    return _WORDMARK in _COLOUR.sub("", err)


@pytest.mark.parametrize(
    ("out_tty", "err_tty"), [(True, True), (True, False), (False, True), (False, False)]
)
def test_logo_only_when_stdout_and_stderr_are_both_terminals(
    startup_run: Callable[..., _Startup], out_tty: bool, err_tty: bool
) -> None:
    argv = ["-p", "22,80", "127.0.0.1"]
    plain = _plain_run(startup_run, argv)
    result = startup_run(
        argv,
        out=_Tty() if out_tty else io.StringIO(),
        err=_Tty() if err_tty else io.StringIO(),
    )
    assert result.code == plain.code == 0
    assert result.out == plain.out
    if out_tty and err_tty:
        assert _logo_shown(result.err)
        assert result.err.endswith(plain.err)
        assert len(result.sleeps) == 10  # animated
    else:
        assert result.err == plain.err
        assert (result.sleeps, result.loads, result.console.modes) == ([], 0, [])


@pytest.mark.parametrize("broken", ["stdout", "stderr"])
def test_a_failing_isatty_means_no_logo(startup_run: Callable[..., _Startup], broken: str) -> None:
    argv = ["-p", "22", "127.0.0.1"]
    plain = _plain_run(startup_run, argv)
    result = startup_run(
        argv,
        out=_BrokenTty() if broken == "stdout" else _Tty(),
        err=_BrokenTty() if broken == "stderr" else _Tty(),
    )
    assert (result.code, result.out, result.err) == (0, plain.out, plain.err)
    assert result.loads == 0


@pytest.mark.parametrize("report_format", ["text", "json", "csv"])
def test_stdout_is_unchanged_by_the_logo(
    startup_run: Callable[..., _Startup], report_format: str
) -> None:
    argv = ["-p", "22,80", "--format", report_format, "--show-closed", "127.0.0.1"]
    plain = _plain_run(startup_run, argv)
    result = startup_run(argv)
    assert _logo_shown(result.err)
    assert result.out == plain.out
    assert "\x1b" not in result.out
    if report_format == "json":
        json.loads(result.out)


@pytest.mark.parametrize("report_format", ["text", "json", "csv"])
def test_report_files_are_unchanged_by_the_logo(
    startup_run: Callable[..., _Startup], work_dir: Path, report_format: str
) -> None:
    def argv(name: str) -> list[str]:
        return ["-p", "22,80", "--format", report_format, "-o", name, "127.0.0.1"]

    plain = _plain_run(startup_run, argv("plain.out"))
    result = startup_run(argv("tty.out"))
    assert plain.code == result.code == 0
    assert result.out == plain.out == ""
    written = (work_dir / "reports" / "tty.out").read_bytes()
    assert written == (work_dir / "reports" / "plain.out").read_bytes()
    assert b"\x1b" not in written
    assert result.err.endswith(plain.err.replace("plain.out", "tty.out"))


def test_no_logo(startup_run: Callable[..., _Startup]) -> None:
    argv = ["--no-logo", "-p", "22", "127.0.0.1"]
    plain = _plain_run(startup_run, argv)
    result = startup_run(argv)
    assert (result.code, result.out, result.err) == (0, plain.out, plain.err)
    assert (result.sleeps, result.loads) == ([], 0)


def test_no_animation_shows_the_static_logo_in_colour(
    startup_run: Callable[..., _Startup],
) -> None:
    result = startup_run(["--no-animation", "-p", "22", "127.0.0.1"])
    assert result.code == 0
    assert result.sleeps == []
    assert _COLOUR.search(result.err)
    assert _COLOUR.sub("", result.err).startswith(_STATIC)
    assert "\x1b[9F" not in result.err  # no redrawing
    assert "\x1b[?25l" not in result.err  # the cursor is never hidden
    assert result.console.modes == [0x3 | _VT, 0x3]  # restored


@pytest.mark.parametrize(
    ("flags", "environ"),
    [(["--no-color"], {}), ([], {"NO_COLOR": "1"}), (["--no-color"], {"COLORTERM": "truecolor"})],
    ids=["flag", "NO_COLOR", "flag-beats-truecolor"],
)
def test_no_color_keeps_the_animation(
    startup_run: Callable[..., _Startup], flags: list[str], environ: dict[str, str]
) -> None:
    result = startup_run([*flags, "-p", "22", "127.0.0.1"], environ=environ)
    assert result.code == 0
    assert len(result.sleeps) == 10
    assert _COLOUR.search(result.err) is None
    assert "\x1b[9F" in result.err
    assert result.err.startswith("\x1b[?25l")
    assert _COLOUR.sub("", result.err).count(_WORDMARK) >= 1


def test_an_empty_no_color_leaves_colour_on(startup_run: Callable[..., _Startup]) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], environ={"NO_COLOR": ""})
    assert _COLOUR.search(result.err)


def test_truecolor_terminals_get_the_violet_palette(
    startup_run: Callable[..., _Startup],
) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], environ={"WT_SESSION": "1"})
    assert "\x1b[38;2;124;58;237m" in result.err  # violet #7C3AED


def test_term_dumb_means_no_logo(startup_run: Callable[..., _Startup]) -> None:
    argv = ["-p", "22", "127.0.0.1"]
    plain = _plain_run(startup_run, argv)
    result = startup_run(argv, environ={"TERM": "dumb"})
    assert (result.code, result.out, result.err) == (0, plain.out, plain.err)
    assert result.loads == 0


@pytest.mark.parametrize(
    "kernel32",
    [
        lambda: _Console(get_ok=False),  # standard error is not a console
        lambda: (_ for _ in ()).throw(OSError("kernel32 could not be loaded")),
    ],
    ids=["no-console-mode", "load-fails"],
)
def test_without_ansi_the_static_logo_is_plain_text(
    startup_run: Callable[..., _Startup], kernel32: Callable[[], Any]
) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], kernel32=kernel32)
    assert result.code == 0
    assert result.sleeps == []
    assert "\x1b" not in result.err
    assert result.err.startswith(_STATIC)


def test_outside_windows_nothing_is_switched(startup_run: Callable[..., _Startup]) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], kernel32=lambda: None)
    assert result.code == 0
    assert len(result.sleeps) == 10
    assert _COLOUR.search(result.err)


def test_the_console_mode_is_restored_after_the_logo(
    startup_run: Callable[..., _Startup],
) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"])
    assert result.console.modes == [0x3 | _VT, 0x3]
    assert result.console.mode == 0x3


def test_a_console_already_in_ansi_mode_is_not_touched(
    startup_run: Callable[..., _Startup],
) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], console=_Console(mode=0x3 | _VT))
    assert len(result.sleeps) == 10
    assert result.console.modes == []


def test_the_animation_ends_before_any_lookup_or_connection(
    startup_run: Callable[..., _Startup],
) -> None:
    result = startup_run(["-p", "22", "host.test"])
    assert result.code == 0
    assert result.events[:10] == ["sleep"] * 10
    assert result.events[10:] == ["dns", "socket"]


def test_ctrl_c_during_the_animation_exits_130_without_scanning(
    startup_run: Callable[..., _Startup],
) -> None:
    calls = 0

    def sleep(_seconds: float) -> None:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise KeyboardInterrupt

    result = startup_run(["-p", "22", "host.test"], sleep=sleep)
    assert result.code == 130
    assert result.out == ""
    assert result.err.endswith("\x1b[0m\x1b[?25h\nnetsentinel: interrupted\n")
    assert "dns" not in result.events
    assert "socket" not in result.events
    assert result.console.modes == [0x3 | _VT, 0x3]  # restored on the way out


def test_a_safety_refusal_after_the_logo_still_restores_the_console(
    startup_run: Callable[..., _Startup],
) -> None:
    plain = _plain_run(startup_run, ["-p", "80", "8.8.8.8"])
    result = startup_run(["-p", "80", "8.8.8.8"])
    assert result.code == plain.code == 3
    assert _logo_shown(result.err)
    assert plain.err.startswith("netsentinel: error: ")
    assert result.err.endswith(plain.err)  # the same refusal, after the logo
    assert "socket" not in result.events
    assert result.console.modes == [0x3 | _VT, 0x3]


@pytest.mark.parametrize("flags", [[], ["--no-animation"]], ids=["animated", "static"])
def test_a_drawing_failure_never_stops_the_scan(
    startup_run: Callable[..., _Startup], flags: list[str]
) -> None:
    argv = [*flags, "-p", "22,80", "127.0.0.1"]
    plain = _plain_run(startup_run, argv)
    result = startup_run(argv, err=_FailingTty(1))
    assert result.code == 0
    assert result.out == plain.out
    assert result.events.count("socket") == 2
    assert result.console.modes == [0x3 | _VT, 0x3]


def test_a_narrow_terminal_gets_the_stacked_logo(startup_run: Callable[..., _Startup]) -> None:
    result = startup_run(["--no-animation", "-p", "22", "127.0.0.1"], size=lambda: (50, 40))
    assert f"\n{_WORDMARK}\n" in _COLOUR.sub("", result.err)


@pytest.mark.parametrize(("lines", "animated"), [(10, False), (11, True)])
def test_a_short_terminal_gets_the_static_logo(
    startup_run: Callable[..., _Startup], lines: int, animated: bool
) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], size=lambda: (100, lines))
    assert result.code == 0
    assert bool(result.sleeps) is animated
    assert _logo_shown(result.err)


def test_an_unknown_terminal_size_falls_back_to_80_by_24(
    startup_run: Callable[..., _Startup],
) -> None:
    def size() -> tuple[int, int]:
        raise OSError("no size")

    result = startup_run(["-p", "22", "127.0.0.1"], size=size)
    assert result.code == 0
    assert len(result.sleeps) == 10
    assert f"     {_WORDMARK}" in _COLOUR.sub("", result.err)  # 80 columns: side by side


@pytest.mark.parametrize(
    "argv",
    [
        ["--help"],
        ["--version"],
        ["--list-profiles"],
        [],
        ["-p"],
        ["-p", "22", "--nonsense", "127.0.0.1"],
        ["-p", "0", "127.0.0.1"],
        ["-p", "22", "--rate", "0", "127.0.0.1"],
        ["-p", "22", "--timeout", "nan", "127.0.0.1"],
        ["-p", "22", "-o", "../outside.txt", "127.0.0.1"],
    ],
    ids=[
        "help",
        "version",
        "list-profiles",
        "no-arguments",
        "missing-value",
        "unknown-option",
        "bad-port",
        "bad-rate",
        "bad-timeout",
        "bad-output",
    ],
)
def test_output_that_never_shows_the_logo(
    startup_run: Callable[..., _Startup], argv: list[str]
) -> None:
    plain = _plain_run(startup_run, argv)
    result = startup_run(argv)
    assert (result.code, result.out, result.err) == (plain.code, plain.out, plain.err)
    assert result.code in {0, 2}
    assert "\x1b" not in result.out + result.err
    assert (result.sleeps, result.loads, result.events) == ([], 0, [])


def test_the_startup_options_are_documented(run: Callable[..., Run]) -> None:
    help_text = " ".join(run(["--help"]).out.split())
    assert "--no-logo" in help_text
    assert "--no-animation" in help_text
    assert "--no-color" in help_text
    assert "NO_COLOR" in help_text


# --- the Unicode layouts (P6.1 redesign) ------------------------------------------


def _static_for(layout: Layout, columns: int) -> str:
    return static_logo(logo_frames(__version__, ColourMode.NONE, layout, columns))


@pytest.mark.parametrize(
    ("columns", "layout"),
    [
        (120, Layout.LARGE),
        (119, Layout.LARGE),
        (118, Layout.MEDIUM),
        (103, Layout.MEDIUM),
        (102, Layout.COMPACT),
        (77, Layout.COMPACT),
        (76, Layout.ASCII),
        (50, Layout.ASCII),
    ],
)
def test_a_utf8_terminal_gets_the_largest_layout_that_fits(
    startup_run: Callable[..., _Startup], columns: int, layout: Layout
) -> None:
    result = startup_run(
        ["--no-animation", "-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=lambda: (columns, 40)
    )
    assert result.code == 0
    assert _COLOUR.sub("", result.err).startswith(_static_for(layout, columns))
    widest = max(len(line) for line in _COLOUR.sub("", result.err).splitlines())
    assert widest < columns  # nothing reaches the right edge


def test_a_terminal_that_cannot_encode_the_art_gets_the_ascii_logo(
    startup_run: Callable[..., _Startup],
) -> None:
    result = startup_run(
        ["--no-animation", "-p", "22", "127.0.0.1"], err=_Cp1252Tty(), size=lambda: (150, 40)
    )
    assert _COLOUR.sub("", result.err).startswith(_static_for(Layout.ASCII, 150))
    assert result.err.isascii()


@pytest.mark.parametrize("columns", [120, 104, 80])
def test_the_unicode_animation(startup_run: Callable[..., _Startup], columns: int) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=lambda: (columns, 40))
    layout = {120: Layout.LARGE, 104: Layout.MEDIUM, 80: Layout.COMPACT}[columns]
    frames = logo_frames(__version__, ColourMode.BASIC, layout, columns)
    assert result.code == 0
    assert result.sleeps == [0.1] * (len(frames) - 1)  # 10 frames a second
    assert sum(result.sleeps) <= 1.0 + 1e-9
    assert f"\x1b[{len(frames[0])}F" in result.err
    assert result.err.startswith("\x1b[?25l")
    assert _COLOUR.sub("", result.err).endswith("\x1b[?25h\n")
    assert result.console.modes == [0x3 | _VT, 0x3]


@pytest.mark.parametrize("report_format", ["text", "json", "csv"])
def test_stdout_and_report_files_are_unchanged_by_the_unicode_logo(
    startup_run: Callable[..., _Startup], work_dir: Path, report_format: str
) -> None:
    def argv(name: str) -> list[str]:
        return ["-p", "22,80", "--format", report_format, "-o", name, "127.0.0.1"]

    plain_stdout = _plain_run(startup_run, ["-p", "22,80", "--format", report_format, "127.0.0.1"])
    tty_stdout = startup_run(
        ["-p", "22,80", "--format", report_format, "127.0.0.1"],
        err=_Utf8Tty(),
        size=lambda: (150, 40),
    )
    assert tty_stdout.out == plain_stdout.out
    assert "\x1b" not in tty_stdout.out
    assert "\u2588" in tty_stdout.err
    _plain_run(startup_run, argv("plain.out"))
    startup_run(argv("tty.out"), err=_Utf8Tty(), size=lambda: (150, 40))
    written = (work_dir / "reports" / "tty.out").read_bytes()
    assert written == (work_dir / "reports" / "plain.out").read_bytes()
    assert written.isascii()


def test_a_narrower_terminal_during_the_animation_gets_a_logo_that_fits(
    startup_run: Callable[..., _Startup],
) -> None:
    sizes = iter([(120, 40), (120, 40), (120, 40)])

    def size() -> tuple[int, int]:
        return next(sizes, (80, 40))  # narrowed after the second frame

    result = startup_run(["-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=size)
    assert result.code == 0
    assert len(result.sleeps) == 3  # stopped early
    # The partial frame is erased, then a static logo that fits is drawn.
    before, erased, after = result.err.partition("\x1b[15F\x1b[J")
    assert erased
    assert "\x1b[J" not in before
    assert _COLOUR.sub("", after) == "\x1b[?25h" + _static_for(Layout.COMPACT, 80)
    assert result.events.count("socket") == 1  # the scan ran
    assert result.console.modes == [0x3 | _VT, 0x3]


def test_a_failing_size_during_the_animation_falls_back_safely(
    startup_run: Callable[..., _Startup],
) -> None:
    calls = 0

    def size() -> tuple[int, int]:
        nonlocal calls
        calls += 1
        if calls > 1:
            raise OSError("no size any more")
        return (120, 40)

    result = startup_run(["-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=size)
    assert result.code == 0
    assert _COLOUR.sub("", result.err).endswith(_static_for(Layout.COMPACT, 80))  # 80x24 fits


def test_ctrl_c_during_the_unicode_animation(startup_run: Callable[..., _Startup]) -> None:
    calls = 0

    def sleep(_seconds: float) -> None:
        nonlocal calls
        calls += 1
        if calls == 5:
            raise KeyboardInterrupt

    result = startup_run(
        ["-p", "22", "host.test"], err=_Utf8Tty(), size=lambda: (120, 40), sleep=sleep
    )
    assert result.code == 130
    assert result.out == ""
    assert result.err.endswith("\x1b[0m\x1b[?25h\nnetsentinel: interrupted\n")
    assert "dns" not in result.events
    assert "socket" not in result.events
    assert result.console.modes == [0x3 | _VT, 0x3]


@pytest.mark.parametrize(("lines", "animated"), [(16, False), (17, True)])
def test_the_large_logo_is_animated_only_when_it_fits_on_screen(
    startup_run: Callable[..., _Startup], lines: int, animated: bool
) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=lambda: (120, lines))
    assert bool(result.sleeps) is animated


@pytest.mark.parametrize(
    ("flags", "environ"), [(["--no-color"], {}), ([], {"NO_COLOR": "1"})], ids=["flag", "NO_COLOR"]
)
def test_the_unicode_logo_without_colour(
    startup_run: Callable[..., _Startup], flags: list[str], environ: dict[str, str]
) -> None:
    result = startup_run(
        [*flags, "-p", "22", "127.0.0.1"], err=_Utf8Tty(), environ=environ, size=lambda: (120, 40)
    )
    assert _COLOUR.search(result.err) is None
    assert len(result.sleeps) == 10
    assert "\u2588" in result.err


def test_the_unicode_logo_without_ansi_is_plain_and_static(
    startup_run: Callable[..., _Startup],
) -> None:
    result = startup_run(
        ["-p", "22", "127.0.0.1"],
        err=_Utf8Tty(),
        size=lambda: (120, 40),
        kernel32=lambda: _Console(get_ok=False),
    )
    assert result.sleeps == []
    assert "\x1b" not in result.err
    assert result.err.startswith(_static_for(Layout.LARGE, 120))


def test_the_unicode_logo_never_shows_when_redirected(startup_run: Callable[..., _Startup]) -> None:
    argv = ["-p", "22", "127.0.0.1"]
    plain = _plain_run(startup_run, argv)
    result = startup_run(argv, out=io.StringIO(), err=_Utf8Tty(), size=lambda: (150, 40))
    assert (result.code, result.out, result.err) == (0, plain.out, plain.err)
    assert result.loads == 0


@pytest.mark.parametrize("columns", [45, 20, 1])
def test_no_logo_on_a_terminal_too_narrow_for_any(
    startup_run: Callable[..., _Startup], columns: int
) -> None:
    result = startup_run(["-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=lambda: (columns, 40))
    assert result.code == 0
    assert result.err == _plain_run(startup_run, ["-p", "22", "127.0.0.1"]).err
    assert result.sleeps == []
    assert result.console.modes == [0x3 | _VT, 0x3]  # still restored


def test_the_narrowest_stacked_logo(startup_run: Callable[..., _Startup]) -> None:
    result = startup_run(["--no-animation", "-p", "22", "127.0.0.1"], size=lambda: (46, 40))
    assert _COLOUR.sub("", result.err).startswith(_static_for(Layout.ASCII, 46))


def test_a_terminal_too_narrow_after_a_resize_gets_no_second_logo(
    startup_run: Callable[..., _Startup],
) -> None:
    sizes = iter([(120, 40), (120, 40)])
    result = startup_run(
        ["-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=lambda: next(sizes, (30, 40))
    )
    assert result.code == 0
    assert len(result.sleeps) == 2
    after = result.err.partition("\x1b[15F\x1b[J")[2]
    assert after == "\x1b[0m\x1b[?25h" + _plain_run(startup_run, ["-p", "22", "127.0.0.1"]).err


def test_a_shorter_terminal_during_the_animation_stops_it(
    startup_run: Callable[..., _Startup],
) -> None:
    sizes = iter([(120, 40), (120, 40), (120, 40)])
    result = startup_run(
        ["-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=lambda: next(sizes, (120, 12))
    )
    assert result.code == 0
    assert len(result.sleeps) == 3
    # Erased, and the 15-line logo is not drawn into a 12-line terminal.
    after = result.err.partition("\x1b[15F\x1b[J")[2]
    assert after == "\x1b[0m\x1b[?25h" + _plain_run(startup_run, ["-p", "22", "127.0.0.1"]).err
    assert result.console.modes == [0x3 | _VT, 0x3]


@pytest.mark.parametrize(
    ("resized", "shown"),
    [
        ((120, 30), Layout.LARGE),  # shorter but tall enough again: same layout
        ((104, 16), None),  # narrower and too short for the medium logo
        ((80, 10), Layout.COMPACT),  # 8 lines fit in 10
        ((80, 9), None),  # but not in 9
        ((70, 10), None),  # nor the ASCII logo
        ((70, 11), Layout.ASCII),
    ],
)
def test_after_a_resize_a_static_logo_is_shown_only_if_it_fits(
    startup_run: Callable[..., _Startup], resized: tuple[int, int], shown: Layout | None
) -> None:
    sizes = iter([(120, 40), (120, 40), (110, 15)])  # the third check fails

    def size() -> tuple[int, int]:
        return next(sizes, resized)

    result = startup_run(["-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=size)
    assert result.code == 0
    assert len(result.sleeps) == 2
    after = _COLOUR.sub("", result.err.partition("\x1b[15F\x1b[J")[2])
    plain = _plain_run(startup_run, ["-p", "22", "127.0.0.1"]).err
    expected = "" if shown is None else _static_for(shown, resized[0])
    assert after == "\x1b[?25h" + expected + plain
    assert result.events.count("socket") == 1


@pytest.mark.parametrize(
    "size",
    [
        lambda: (_ for _ in ()).throw(TypeError("bad")),
        lambda: (0, 0),
        lambda: (-5, 40),
        lambda: ("wide", 40),
    ],
    ids=["raises", "zero", "negative", "not-int"],
)
def test_an_unusable_size_means_80_by_24(
    startup_run: Callable[..., _Startup], size: Callable[[], tuple[int, int]]
) -> None:
    result = startup_run(["--no-animation", "-p", "22", "127.0.0.1"], err=_Utf8Tty(), size=size)
    assert result.code == 0
    assert _COLOUR.sub("", result.err).startswith(_static_for(Layout.COMPACT, 80))


def test_a_stream_whose_encoding_fails_gets_the_ascii_logo(
    startup_run: Callable[..., _Startup],
) -> None:
    class _BrokenEncoding(_Tty):
        @property
        def encoding(self) -> str:  # type: ignore[override]
            raise RuntimeError("detached")

    result = startup_run(
        ["--no-animation", "-p", "22", "127.0.0.1"], err=_BrokenEncoding(), size=lambda: (150, 40)
    )
    assert result.code == 0
    assert _COLOUR.sub("", result.err).startswith(_static_for(Layout.ASCII, 150))
