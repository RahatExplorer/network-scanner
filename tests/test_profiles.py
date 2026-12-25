"""Built-in TCP scan profiles (P4.2): data, resolution, CLI, safety and reports.

Every scan here runs on the fake DNS and fake sockets from conftest.py; the
autouse guard there fails any test that tries to contact a real address.
"""

import ast
import builtins
import csv
import dataclasses
import io
import itertools
import json
import math
import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from netsentinel import cli, profiles, service
from netsentinel.config import MAX_PORTS, MAX_TOTAL_PROBES, ScanConfig
from netsentinel.errors import ProfileError, ReportError, ValidationError
from netsentinel.models import ScanResult, ScanStatus, ScanSummary
from netsentinel.profiles import (
    PROFILE_NAMES,
    PROFILES,
    ScanProfile,
    describe_profiles,
    get_profile,
    profile_ports,
)
from netsentinel.reporter import CSV_COLUMNS, format_csv, format_text, render, to_json_obj
from netsentinel.service import ScanDeps, ScanInterrupted, ScanRequest, run_scan

# The frozen P4.2 specification, written out independently of profiles.py.
# fmt: off
FROZEN = {
    "quick": [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 3306, 3389, 5432,
        5900, 8080,
    ],
    "web": [
        80, 443, 3000, 5000, 5001, 7001, 7002, 8000, 8008, 8080, 8081, 8088, 8089, 8181, 8443,
        8888, 9000, 9080, 9443, 10000,
    ],
    "common": [
        21, 22, 23, 25, 53, 79, 80, 110, 111, 119, 135, 139, 143, 179, 389, 443, 445, 465, 587,
        593, 636, 993, 995, 1025, 1080, 1433, 1521, 1723, 1883, 2049, 2375, 2376, 3000, 3306,
        3389, 3690, 5000, 5432, 5900, 5985, 5986, 6379, 6443, 7001, 8000, 8080, 8443, 8888,
        9200, 9418,
    ],
    "infrastructure": [
        22, 25, 53, 88, 135, 139, 389, 445, 464, 636, 873, 993, 995, 1433, 1521, 2049, 3306,
        3389, 5432, 5985, 5986, 6379, 6443, 9200, 11211, 27017, 50000,
    ],
}
# fmt: on
COUNTS = {"quick": 20, "web": 20, "common": 50, "infrastructure": 27}
QUICK = tuple(FROZEN["quick"])


# --- the profile data ----------------------------------------------------------------


def test_exactly_the_four_frozen_profiles_in_documented_order() -> None:
    assert PROFILE_NAMES == ("quick", "web", "common", "infrastructure")
    assert list(PROFILES) == list(PROFILE_NAMES)


@pytest.mark.parametrize("name", list(FROZEN))
def test_profile_ports_match_the_specification(name: str) -> None:
    assert list(PROFILES[name].ports) == FROZEN[name]
    assert len(PROFILES[name].ports) == COUNTS[name]
    assert PROFILES[name].name == name


@pytest.mark.parametrize("name", list(FROZEN))
def test_profile_ports_are_sorted_unique_valid_tuples_of_int(name: str) -> None:
    ports = PROFILES[name].ports
    assert type(ports) is tuple
    assert list(ports) == sorted(set(ports))
    assert all(type(port) is int and 1 <= port <= 65535 for port in ports)
    assert len(ports) <= MAX_PORTS


def test_profiles_are_immutable() -> None:
    assert isinstance(PROFILES, MappingProxyType)
    with pytest.raises(TypeError):
        PROFILES["full"] = PROFILES["quick"]  # type: ignore[index]
    with pytest.raises(TypeError):
        del PROFILES["quick"]  # type: ignore[attr-defined]
    with pytest.raises(dataclasses.FrozenInstanceError):
        PROFILES["quick"].ports = (1,)  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        PROFILES["quick"].name = "web"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        PROFILES["quick"].ports.append(1)  # type: ignore[attr-defined]
    assert type(PROFILE_NAMES) is tuple


def test_returned_ports_cannot_change_the_profile() -> None:
    ports = profile_ports("quick")
    assert ports is PROFILES["quick"].ports  # a tuple: nothing to copy, nothing to change
    assert list(profile_ports("quick")) == FROZEN["quick"]


@pytest.mark.parametrize("name", list(FROZEN))
def test_resolution_is_deterministic(name: str) -> None:
    first = profile_ports(name)
    assert all(profile_ports(name) == first for _ in range(5))
    assert get_profile(name) is get_profile(name) is PROFILES[name]


@pytest.mark.parametrize(
    "name",
    [
        *("", "QUICK", "Quick", " quick", "quick ", "quick\n", "full", "all", "default"),
        *("quick,web", "qu", "infra", "web\x00", "c\u00f6mmon", None, 1, b"quick", ["quick"], True),
    ],
)
def test_unknown_profile_names_are_rejected(name: object) -> None:
    with pytest.raises(ProfileError, match="unknown scan profile; choose one of: quick, web"):
        get_profile(name)
    with pytest.raises(ProfileError):
        profile_ports(name)


def test_profile_error_is_a_validation_error() -> None:
    assert issubclass(ProfileError, ValidationError)
    assert issubclass(ProfileError, ValueError)


def test_profile_names_are_not_looked_up_as_attributes_or_keys_of_other_kinds() -> None:
    class Sneaky(str):
        __slots__ = ()

    with pytest.raises(ProfileError):
        get_profile(Sneaky("quick"))


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"name": "Quick"}, "invalid profile name"),
        ({"name": "my-list"}, "invalid profile name"),
        ({"name": ""}, "invalid profile name"),
        ({"description": "caf\u00e9"}, "description must be ASCII"),
        ({"ports": ()}, "non-empty tuple"),
        ({"ports": [22, 80]}, "non-empty tuple"),
        ({"ports": tuple(range(1, MAX_PORTS + 2))}, "non-empty tuple"),
        ({"ports": (0, 80)}, "invalid port 0"),
        ({"ports": (80, 65536)}, "invalid port 65536"),
        ({"ports": (True, 80)}, "invalid port True"),
        ({"ports": (22, "80")}, "invalid port '80'"),
        ({"ports": (80, 22)}, "ascending and unique"),
        ({"ports": (22, 22)}, "ascending and unique"),
    ],
)
def test_profile_definitions_are_checked(kwargs: dict[str, Any], message: str) -> None:
    fields = {"name": "sample", "description": "sample ports", "ports": (22, 80)} | kwargs
    with pytest.raises(ValueError, match=message):
        ScanProfile(**fields)


def test_profile_module_reads_nothing_from_outside_and_creates_no_sockets() -> None:
    path = Path(profiles.__file__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert imported == {
        "re",
        "textwrap",
        "collections.abc",
        "dataclasses",
        "types",
        "typing",
        "netsentinel.config",
        "netsentinel.errors",
    }
    calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not calls & {"open", "eval", "exec", "__import__", "getattr", "input"}


@pytest.mark.parametrize("name", list(FROZEN))
def test_descriptions_do_not_overstate_coverage(name: str) -> None:
    text = PROFILES[name].description.lower()
    assert text.isascii()
    assert text.startswith(("ports often used", "frequently used ports"))
    for claim in ("all ", "every", "guarantee", "complete", "detect", "identif", "find", "full"):
        assert claim not in text


# --- --list-profiles text ------------------------------------------------------------


def test_profile_listing_names_every_profile_count_and_port() -> None:
    text = describe_profiles()
    assert text.isascii()
    assert text.endswith("\n")
    assert all(len(line) <= 78 for line in text.splitlines())
    assert "may be closed, filtered or used by a different service" in " ".join(text.split())
    for name, ports in FROZEN.items():
        assert f"\n{name} - {len(ports)} ports\n" in text
        block = text.split(f"\n{name} - ")[1].split("\n\n")[0]
        listed = block.split("ports:")[1]
        assert [int(port) for port in listed.replace(",", " ").split()] == ports
    assert describe_profiles() == text


# --- ScanRequest: a profile only names where the ports came from ---------------------


def test_request_without_profile_is_unchanged() -> None:
    request = ScanRequest(("127.0.0.1",), (443, 80, 80))
    assert request.profile is None
    assert request.ports == (80, 443)


@pytest.mark.parametrize("name", list(FROZEN))
def test_request_with_profile_keeps_the_profile_ports(name: str) -> None:
    request = ScanRequest(("127.0.0.1",), profile_ports(name), profile=name)
    assert request.ports == tuple(FROZEN[name])
    assert request.profile == name


def test_request_ports_must_be_the_profile_ports() -> None:
    with pytest.raises(ProfileError, match="not the ports of scan profile quick"):
        ScanRequest(("127.0.0.1",), (22, 80), profile="quick")
    with pytest.raises(ProfileError, match="not the ports of scan profile web"):
        ScanRequest(("127.0.0.1",), QUICK, profile="web")
    with pytest.raises(ProfileError, match="not the ports of scan profile quick"):
        ScanRequest(("127.0.0.1",), (*QUICK, 9999), profile="quick")


@pytest.mark.parametrize("name", ["full", "QUICK", ""])
def test_request_with_unknown_profile_is_refused(name: str) -> None:
    with pytest.raises(ProfileError, match="unknown scan profile"):
        ScanRequest(("127.0.0.1",), QUICK, profile=name)


def test_request_checks_ports_before_the_profile() -> None:
    # The existing port checks still run first, with their own messages.
    with pytest.raises(ValidationError, match="at least one port"):
        ScanRequest(("127.0.0.1",), (), profile="quick")
    with pytest.raises(ValidationError):
        ScanRequest(("127.0.0.1",), (0, *QUICK), profile="quick")


# --- reports -------------------------------------------------------------------------

START = datetime(2026, 1, 1, tzinfo=UTC)
END = datetime(2026, 1, 1, 0, 0, 3, tzinfo=UTC)
ROWS = (
    ScanResult("localhost", "127.0.0.1", 22, ScanStatus.OPEN, 1.5, service="ssh"),
    ScanResult("localhost", "127.0.0.1", 23, ScanStatus.CLOSED, 0.4),
)


def _summary(profile: object = None, **kwargs: Any) -> ScanSummary:
    return ScanSummary(START, END, ROWS, profile=profile, **kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("name", list(FROZEN))
def test_text_report_names_the_profile_after_the_times(name: str) -> None:
    with_profile = format_text(_summary(name)).splitlines()
    assert with_profile[3] == f"Profile:  {name} ({COUNTS[name]} built-in ports)"
    without = format_text(_summary()).splitlines()
    assert with_profile[:3] + with_profile[4:] == without


def test_text_report_without_profile_has_no_profile_line() -> None:
    text = format_text(_summary())
    assert "Profile" not in text
    assert "profile" not in text


def test_text_profile_line_comes_before_the_interruption_line() -> None:
    lines = format_text(_summary("web", interrupted=True)).splitlines()
    assert lines[3] == "Profile:  web (20 built-in ports)"
    assert lines[4].startswith("INTERRUPTED:")


@pytest.mark.parametrize("name", [*FROZEN, None])
def test_json_scan_profile_follows_the_results(name: str | None) -> None:
    data = to_json_obj(_summary(name))
    # P4.4 appended banner_interrupted and error_counts after scan_profile.
    keys = list(data)
    assert keys[keys.index("results") + 1 :] == [
        "scan_profile",
        "banner_interrupted",
        "error_counts",
    ]
    assert data["scan_profile"] == name
    assert data["schema_version"] == 1
    plain = to_json_obj(_summary())
    assert {k: v for k, v in data.items() if k != "scan_profile"} == {
        k: v for k, v in plain.items() if k != "scan_profile"
    }


@pytest.mark.parametrize("name", [*FROZEN, None])
def test_csv_scan_profile_column_on_every_row(name: str | None) -> None:
    # P4.4 appended error_category and banner_error_category after it.
    column = CSV_COLUMNS.index("scan_profile")
    assert CSV_COLUMNS[column:] == ("scan_profile", "error_category", "banner_error_category")
    rows = list(csv.reader(io.StringIO(format_csv(_summary(name)), newline="")))
    assert rows[0][column] == "scan_profile"
    assert [row[column] for row in rows[1:]] == [name or ""] * len(ROWS)
    plain = list(csv.reader(io.StringIO(format_csv(_summary()), newline="")))
    assert [row[:column] + row[column + 1 :] for row in rows] == [
        row[:column] + row[column + 1 :] for row in plain
    ]


def test_empty_profile_report_still_has_the_metadata() -> None:
    summary = ScanSummary(START, END, (), profile="quick")
    assert format_csv(summary).splitlines() == [",".join(CSV_COLUMNS)]
    assert to_json_obj(summary)["scan_profile"] == "quick"
    assert "Profile:  quick (20 built-in ports)" in format_text(summary)


@pytest.mark.parametrize("bad", ["full", "QUICK", "", "=cmd", 1, b"quick", ["quick"]])
@pytest.mark.parametrize("fmt", ["text", "json", "csv"])
def test_reports_refuse_an_unknown_profile(bad: object, fmt: str) -> None:
    with pytest.raises(ReportError, match="unknown scan profile"):
        render(_summary(bad), fmt)


# --- command line --------------------------------------------------------------------


class Run:
    def __init__(self, code: int, out: str, err: str) -> None:
        self.code, self.out, self.err = code, out, err


@pytest.fixture(autouse=True)
def work_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _wall_clock() -> Callable[[], datetime]:
    """2026-01-01T00:00:00Z, then one second later on each call; fresh per run."""
    seconds = itertools.count()
    return lambda: datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=next(seconds))


@pytest.fixture
def run(fake_dns: Callable[..., Any], fake_network: Callable[..., Any]) -> Callable[..., Run]:
    def _run(argv: list[str], *, dns: Any = None, net: Any = None) -> Run:
        out, err = io.StringIO(), io.StringIO()
        deps = ScanDeps(
            getaddrinfo=dns if dns is not None else fake_dns(),
            socket_factory=net if net is not None else fake_network(),
            now=_wall_clock(),
            clock=itertools.count(100, 0.25).__next__,
        )
        code = cli.main(argv, stdout=out, stderr=err, deps=deps)
        return Run(code, out.getvalue(), err.getvalue())

    return _run


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[ScanRequest]:
    """Record every ScanRequest the CLI hands to the service."""
    seen: list[ScanRequest] = []
    real = cli.run_scan

    def recording(request: ScanRequest, deps: Any = None) -> ScanSummary:
        seen.append(request)
        return real(request, deps)

    monkeypatch.setattr(cli, "run_scan", recording)
    return seen


def _forbid_everything(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network or scan activity during --list-profiles")

    for target, name in [
        (socket, "socket"),
        (socket, "getaddrinfo"),
        (socket, "create_connection"),
        (cli, "run_scan"),
        (cli, "ScanRequest"),
        (cli, "ScanConfig"),
        (service, "run_scan"),
        (service, "resolve"),
        (service, "iter_scan"),
        (builtins, "input"),
    ]:
        monkeypatch.setattr(target, name, forbidden)


@pytest.mark.parametrize(
    "argv",
    [
        ["--list-profiles"],
        ["--list-profiles", "127.0.0.1"],
        ["--list-profiles", "8.8.8.8", "--allow-public"],
        ["-p", "80", "--list-profiles", "10.0.0.0/22"],
        ["--profile", "quick", "--list-profiles"],
        ["--list-profiles", "--format", "xml"],  # nothing after it is looked at
    ],
)
def test_list_profiles_needs_no_target_and_does_nothing_else(
    argv: list[str],
    monkeypatch: pytest.MonkeyPatch,
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    work_dir: Path,
) -> None:
    _forbid_everything(monkeypatch)
    dns, net = fake_dns(), fake_network()
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(getaddrinfo=dns, socket_factory=net)
    assert cli.main(argv, stdout=out, stderr=err, deps=deps) == cli.EXIT_OK
    assert out.getvalue() == describe_profiles()
    assert err.getvalue() == ""
    assert dns.calls == []
    assert net.sockets == []
    assert list(work_dir.iterdir()) == []  # no reports directory, no files


def test_help_describes_both_options(run: Callable[..., Run]) -> None:
    result = run(["--help"])
    assert result.code == 0
    text = " ".join(result.out.split())
    assert "--profile PROFILE" in text
    assert "quick, web, common, infrastructure" in text
    assert "cannot be combined with -p" in text
    assert "--list-profiles" in text
    assert "(-p PORTS | --profile PROFILE)" in text
    result.out.encode("ascii")


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["-p", "80", "--profile", "quick", "127.0.0.1"], "not allowed with argument -p/--ports"),
        (["--profile", "quick", "-p", "80", "127.0.0.1"], "not allowed with argument --profile"),
        (["--profile", "quick", "--ports", "1-1024", "127.0.0.1"], "not allowed with"),
        (["127.0.0.1"], "one of the arguments -p/--ports --profile is required"),
        (["--profile", "full", "127.0.0.1"], "invalid choice: 'full'"),
        (["--profile", "QUICK", "127.0.0.1"], "invalid choice: 'QUICK'"),
        (["--profile", "", "127.0.0.1"], "invalid choice: ''"),
        (["--profile", "quick,web", "127.0.0.1"], "invalid choice"),
        (["--profile", "127.0.0.1"], "invalid choice: '127.0.0.1'"),
        (["--profile"], "expected one argument"),
        (["--profile", "quick"], "the following arguments are required: TARGET"),
        (["-p", "80", "--prof", "quick", "127.0.0.1"], "unrecognized arguments: --prof"),
        (["--profile", "quick", "--profile", "web", "127.0.0.1"], "may only be given once"),
        (["--profile", "quick", "--profile", "quick", "127.0.0.1"], "may only be given once"),
        (["-p", "80", "--list-profile", "127.0.0.1"], "unrecognized arguments: --list-profile"),
    ],
)
def test_profile_usage_errors_exit_2_before_any_network(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    argv: list[str],
    message: str,
) -> None:
    dns, net = fake_dns(), fake_network()
    result = run(argv, dns=dns, net=net)
    assert result.code == cli.EXIT_USAGE
    assert "usage: netsentinel" in result.err
    assert message in result.err
    assert result.out == ""
    assert dns.calls == []
    assert net.sockets == []


def test_profile_equals_form_is_accepted(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network()
    assert run(["--profile=web", "127.0.0.1"], net=net).code == 0
    assert [port for _ip, port in net.endpoints] == FROZEN["web"]


@pytest.mark.parametrize("name", list(FROZEN))
def test_profile_scans_exactly_its_ports_in_order(
    run: Callable[..., Run],
    fake_network: Callable[..., Any],
    requests: list[ScanRequest],
    name: str,
) -> None:
    net = fake_network()
    result = run(["--profile", name, "127.0.0.1"], net=net)
    assert result.code == 0, result.err
    assert result.err == ""
    assert net.endpoints == [("127.0.0.1", port) for port in FROZEN[name]]
    (request,) = requests
    assert (request.ports, request.profile) == (tuple(FROZEN[name]), name)


def test_explicit_ports_request_carries_no_profile(
    run: Callable[..., Run], fake_network: Callable[..., Any], requests: list[ScanRequest]
) -> None:
    net = fake_network()
    spec = ",".join(map(str, QUICK))
    assert run(["-p", spec, "127.0.0.1"], net=net).code == 0
    (request,) = requests
    assert (request.ports, request.profile) == (QUICK, None)


def test_explicit_ports_are_never_reinterpreted_as_a_profile(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    # The same ports as "quick", given with -p, are reported as explicit ports.
    spec = ",".join(map(str, QUICK))
    data = json.loads(run(["-p", spec, "--format", "json", "127.0.0.1"]).out)
    assert data["scan_profile"] is None
    text = run(["-p", spec, "127.0.0.1"]).out
    assert "Profile" not in text


@pytest.mark.parametrize("fmt", ["text", "json", "csv"])
def test_profile_report_equals_the_explicit_report_plus_metadata(
    run: Callable[..., Run], fake_network: Callable[..., Any], fmt: str
) -> None:
    outcomes = {("127.0.0.1", 22): None, ("127.0.0.1", 80): None, ("127.0.0.1", 443): OSError}
    spec = ",".join(map(str, QUICK))
    explicit = run(["-p", spec, "--format", fmt, "127.0.0.1"], net=fake_network(outcomes))
    chosen = run(["--profile", "quick", "--format", fmt, "127.0.0.1"], net=fake_network(outcomes))
    assert (explicit.code, chosen.code) == (0, 0)
    assert explicit.err == chosen.err == ""
    if fmt == "text":
        lines = chosen.out.splitlines()
        assert lines[3] == "Profile:  quick (20 built-in ports)"
        assert lines[:3] + lines[4:] == explicit.out.splitlines()
        assert "Profile" not in explicit.out
    elif fmt == "json":
        profile_data, explicit_data = json.loads(chosen.out), json.loads(explicit.out)
        assert (profile_data.pop("scan_profile"), explicit_data.pop("scan_profile")) == (
            "quick",
            None,
        )
        assert profile_data == explicit_data
    else:
        profile_rows = list(csv.reader(io.StringIO(chosen.out, newline="")))
        explicit_rows = list(csv.reader(io.StringIO(explicit.out, newline="")))
        column = CSV_COLUMNS.index("scan_profile")

        def others(rows: list[list[str]]) -> list[list[str]]:
            return [row[:column] + row[column + 1 :] for row in rows]

        assert others(profile_rows) == others(explicit_rows)
        assert [row[column] for row in profile_rows[1:]] == ["quick"] * 20
        assert [row[column] for row in explicit_rows[1:]] == [""] * 20
        assert profile_rows[0] == explicit_rows[0] == list(CSV_COLUMNS)


def test_profile_report_written_to_a_file(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path
) -> None:
    result = run(["--profile", "web", "--format", "json", "-o", "web.json", "127.0.0.1"])
    assert result.code == 0
    data = json.loads((work_dir / "reports" / "web.json").read_text(encoding="ascii"))
    assert data["scan_profile"] == "web"
    assert [r["port"] for r in data["results"]] == FROZEN["web"]


# --- safety and limits still apply ---------------------------------------------------


@pytest.mark.parametrize(
    ("argv", "code"),
    [
        (["--profile", "quick", "8.8.8.8"], cli.EXIT_SAFETY_REFUSAL),
        (["--profile", "web", "1.1.1.1", "127.0.0.1"], cli.EXIT_SAFETY_REFUSAL),
        (["--profile", "quick", "2606:4700::1111"], cli.EXIT_SAFETY_REFUSAL),
        (["--profile", "quick", "8.8.8.0/30"], cli.EXIT_SAFETY_REFUSAL),
        (["--profile", "quick", "public.test"], cli.EXIT_SAFETY_REFUSAL),
        (["--profile", "quick", "127.1"], cli.EXIT_USAGE),
        (["--profile", "quick", "10.0.0.0/8"], cli.EXIT_USAGE),
        (["--profile", "quick", "fe80::1%1"], cli.EXIT_USAGE),
        (["--profile", "quick", "-4", "::1"], cli.EXIT_USAGE),
        (["--profile", "quick", "missing.test"], cli.EXIT_UNRESOLVED),
        (["--profile", "quick", "--rate", "0", "127.0.0.1"], cli.EXIT_USAGE),
        (["--profile", "quick", "--rate", "101", "127.0.0.1"], cli.EXIT_USAGE),
        (["--profile", "quick", "--workers", "0", "127.0.0.1"], cli.EXIT_USAGE),
        (["--profile", "quick", "--workers", "33", "127.0.0.1"], cli.EXIT_USAGE),
        (["--profile", "quick", "--timeout", "31", "127.0.0.1"], cli.EXIT_USAGE),
    ],
)
def test_profile_cannot_bypass_validation_or_safety(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    argv: list[str],
    code: int,
) -> None:
    net = fake_network(default=None)
    result = run(argv, dns=fake_dns({"public.test": ["93.184.216.34"]}), net=net)
    assert result.code == code, result.err
    assert result.err.startswith("netsentinel: error: ")
    assert result.out == ""
    assert net.sockets == []


def test_public_target_with_allow_public_is_still_only_planned_on_fakes(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    # --allow-public keeps working with a profile; the scan runs on fake sockets.
    net = fake_network()
    result = run(["--profile", "quick", "--allow-public", "8.8.8.8"], net=net)
    assert result.code == 0
    assert net.endpoints == [("8.8.8.8", port) for port in QUICK]


@pytest.mark.parametrize(
    ("target", "hosts"),
    [
        ("10.0.0.0/30", ["10.0.0.1", "10.0.0.2"]),
        ("192.168.7.8/29", [f"192.168.7.{n}" for n in range(9, 15)]),
        ("fd00::/126", ["fd00::", "fd00::1", "fd00::2", "fd00::3"]),
    ],
)
def test_cidr_targets_work_with_profiles(
    run: Callable[..., Run], fake_network: Callable[..., Any], target: str, hosts: list[str]
) -> None:
    net = fake_network()
    result = run(["--profile", "quick", "--rate", "100", "--format", "json", target], net=net)
    assert result.code == 0, result.err
    assert net.endpoints == [(host, port) for host in hosts for port in QUICK]
    data = json.loads(result.out)
    assert data["scan_profile"] == "quick"
    assert len(data["results"]) == len(hosts) * 20


@pytest.mark.parametrize(
    ("argv", "probes"),
    [
        (["--profile", "common", "10.0.0.0/27"], 30 * 50),
        (["--profile", "infrastructure", "10.0.0.0/26"], 62 * 27),
        (["--profile", "quick", "10.0.0.0/22"], 1022 * 20),
        (["--profile", "web", "10.0.0.0/26", "127.0.0.1"], 63 * 20),
    ],
)
def test_probe_budget_is_enforced_for_profiles(
    run: Callable[..., Run],
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    argv: list[str],
    probes: int,
) -> None:
    assert probes > MAX_TOTAL_PROBES
    dns, net = fake_dns(), fake_network()
    result = run(argv, dns=dns, net=net)
    assert result.code == cli.EXIT_USAGE
    assert str(probes) in result.err
    assert net.sockets == []


def test_profile_exactly_at_the_probe_budget_runs(
    run: Callable[..., Run], fake_network: Callable[..., Any], fake_dns: Callable[..., Any]
) -> None:
    # 20 ports x 51 resolved addresses = 1020 probes, under the 1024 limit.
    dns = fake_dns({"many.test": [f"10.1.0.{n}" for n in range(1, 52)]})
    net = fake_network()
    result = run(["--profile", "quick", "--rate", "100", "many.test"], dns=dns, net=net)
    assert result.code == 0, result.err
    assert len(net.sockets) == 1020


def test_profile_passes_workers_and_rate_through_unchanged(
    run: Callable[..., Run], fake_network: Callable[..., Any], requests: list[ScanRequest]
) -> None:
    outcomes = {("127.0.0.1", 22): None, ("127.0.0.1", 6379): None}
    net = fake_network(outcomes)
    argv = ["--profile", "infrastructure", "--workers", "4", "--rate", "5", "--format", "json"]
    result = run([*argv, "127.0.0.1"], net=net)
    assert result.code == 0, result.err
    spec = ",".join(map(str, FROZEN["infrastructure"]))
    explicit = run(
        ["-p", spec, "--workers", "4", "--rate", "5", "--format", "json", "127.0.0.1"],
        net=fake_network(outcomes),
    )
    profile_request, explicit_request = requests
    assert profile_request.config == explicit_request.config
    assert (profile_request.config.workers, profile_request.config.rate) == (4, 5.0)
    assert profile_request.ports == explicit_request.ports
    assert sorted(net.endpoints) == [("127.0.0.1", port) for port in FROZEN["infrastructure"]]
    data = json.loads(result.out)
    assert data["scan_profile"] == "infrastructure"
    assert [r["port"] for r in data["results"]] == FROZEN["infrastructure"]
    assert [r["port"] for r in data["results"] if r["status"] == "open"] == [22, 6379]
    explicit_results = json.loads(explicit.out)["results"]
    # The fake clock is one +0.25 s counter shared by the 4 worker threads, so a
    # probe's elapsed_ms also counts other threads' reads in between: a multiple
    # of 250 that depends on thread scheduling (CI run #30 saw 1250.0 vs 250.0).
    # Every other field is deterministic and must be identical.
    assert _without_elapsed(explicit_results) == _without_elapsed(data["results"])
    for results in (data["results"], explicit_results):
        for elapsed in (r["elapsed_ms"] for r in results):
            assert type(elapsed) is float
            assert math.isfinite(elapsed)
            assert elapsed >= 250.0
            assert elapsed % 250.0 == 0.0


def _without_elapsed(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    assert all("elapsed_ms" in r for r in results)
    return [{key: value for key, value in r.items() if key != "elapsed_ms"} for r in results]


@pytest.mark.parametrize("workers", [1, 4])
def test_profile_start_rate_is_the_configured_rate(
    fake_network: Callable[..., Any], limiter_time: Any, workers: int
) -> None:
    """The profile's probes go through the same rate gate as explicit ports."""
    times: list[float] = []
    net = fake_network()

    def factory(family: int, type_: int) -> Any:
        times.append(limiter_time.last.monotonic())
        return net(family, type_)

    config = ScanConfig(rate=4.0, workers=workers)
    request = ScanRequest(("127.0.0.1",), profile_ports("web"), config, profile="web")
    summary = run_scan(request, ScanDeps(socket_factory=factory))
    assert summary.profile == "web"
    assert sorted(times) == pytest.approx([n * 0.25 for n in range(20)])
    assert sorted(port for _ip, port in net.endpoints) == FROZEN["web"]


def test_profile_with_banner(run: Callable[..., Run], fake_network: Callable[..., Any]) -> None:
    net = fake_network(
        {("127.0.0.1", 80): None, ("127.0.0.1", 8080): None},
        replies={("127.0.0.1", 8080): [b"HTTP/1.0 400 Bad\r\n"]},
    )
    result = run(["--profile", "web", "--banner", "--format", "json", "127.0.0.1"], net=net)
    assert result.code == 0, result.err
    assert result.err == "netsentinel: collecting banners from 2 open port(s), one at a time\n"
    data = json.loads(result.out)
    assert data["scan_profile"] == "web"
    statuses = {r["port"]: r["banner_status"] for r in data["results"] if r["status"] == "open"}
    assert statuses == {80: "timeout", 8080: "received"}
    # 20 probes, then one new connection per open port, in port order.
    assert net.endpoints[20:] == [("127.0.0.1", 80), ("127.0.0.1", 8080)]
    assert len(net.sockets) == 22
    assert all(sock.closed for sock in net.sockets)


def test_profile_with_banner_shares_the_connection_budget(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    # 14 hosts x 50 ports = 700 probes, all open: 324 connections are left for banners.
    net = fake_network(default=None)
    argv = ["--profile", "common", "--banner", "--rate", "100", "--format", "csv", "10.0.0.0/28"]
    result = run(argv, net=net)
    assert result.code == 0, result.err
    assert len(net.sockets) == MAX_TOTAL_PROBES
    assert "banner collection skipped for 376 open port(s)" in result.err
    rows = list(csv.reader(io.StringIO(result.out, newline="")))[1:]
    status = CSV_COLUMNS.index("banner_status")
    assert sum(row[status] == "skipped" for row in rows) == 376
    assert sum(row[status] == "timeout" for row in rows) == 324
    assert {row[CSV_COLUMNS.index("scan_profile")] for row in rows} == {"common"}


@pytest.mark.parametrize("workers", ["1", "2"])
def test_ctrl_c_during_a_profile_scan_keeps_the_profile(
    run: Callable[..., Run], fake_network: Callable[..., Any], work_dir: Path, workers: str
) -> None:
    net = fake_network({("127.0.0.1", 22): None, ("127.0.0.1", 110): KeyboardInterrupt})
    argv = ["--profile", "quick", "--workers", workers, "--format", "json", "-o", "p.json"]
    result = run([*argv, "127.0.0.1"], net=net)
    assert result.code == cli.EXIT_INTERRUPTED
    data = json.loads((work_dir / "reports" / "p.json").read_text(encoding="ascii"))
    assert data["interrupted"] is True
    assert data["scan_profile"] == "quick"


def test_ctrl_c_during_banner_collection_keeps_the_profile(
    run: Callable[..., Run], fake_network: Callable[..., Any]
) -> None:
    net = fake_network({("127.0.0.1", 22): None}, replies={("127.0.0.1", 22): [KeyboardInterrupt]})
    result = run(["--profile", "quick", "--banner", "127.0.0.1"], net=net)
    assert result.code == cli.EXIT_INTERRUPTED
    assert "interrupted during banner collection" in result.err
    lines = result.out.splitlines()
    assert lines[3] == "Profile:  quick (20 built-in ports)"
    assert lines[4].startswith("INTERRUPTED: banner collection did not finish")


def test_service_summaries_carry_the_profile_on_every_path(
    fake_network: Callable[..., Any],
) -> None:
    ports = profile_ports("quick")

    def request(**config: Any) -> ScanRequest:
        return ScanRequest(("127.0.0.1",), ports, ScanConfig(**config), profile="quick")

    def interrupted(net: Any, **config: Any) -> ScanSummary:
        with pytest.raises(ScanInterrupted) as caught:
            run_scan(request(**config), ScanDeps(socket_factory=net))
        assert caught.value.summary.interrupted
        return caught.value.summary

    finished = run_scan(request(), ScanDeps(socket_factory=fake_network()))
    sequential = interrupted(fake_network({("127.0.0.1", 25): KeyboardInterrupt}))
    concurrent = interrupted(fake_network({("127.0.0.1", 25): KeyboardInterrupt}), workers=2)
    banners = interrupted(
        fake_network({("127.0.0.1", 22): None}, replies={("127.0.0.1", 22): [KeyboardInterrupt]}),
        banner=True,
    )
    assert banners.banner_interrupted
    for summary in (finished, sequential, concurrent, banners):
        assert summary.profile == "quick"
    plain = run_scan(ScanRequest(("127.0.0.1",), ports), ScanDeps(socket_factory=fake_network()))
    assert plain.profile is None
