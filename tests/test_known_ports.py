"""The built-in port-to-service table: contents, lookup rules and determinism."""

import ast
import importlib
import re
import socket
from pathlib import Path
from typing import Any

import pytest

from netsentinel import known_ports
from netsentinel.known_ports import KNOWN_TCP_PORTS, conventional_service

SOURCE = Path(known_ports.__file__)
NAME_RE = re.compile(r"\A[a-z0-9]+(-[a-z0-9]+)*\Z")


@pytest.mark.parametrize(
    ("port", "name"),
    [
        (21, "ftp"),
        (22, "ssh"),
        (23, "telnet"),
        (25, "smtp"),
        (53, "dns"),
        (80, "http"),
        (110, "pop3"),
        (143, "imap"),
        (443, "https"),
        (445, "smb"),
        (465, "smtps"),
        (587, "submission"),
        (993, "imaps"),
        (1433, "mssql"),
        (3306, "mysql"),
        (3389, "rdp"),
        (5432, "postgresql"),
        (5900, "vnc"),
        (6379, "redis"),
        (8080, "http-alt"),
        (8443, "https-alt"),
        (27017, "mongodb"),
    ],
)
def test_common_ports(port: int, name: str) -> None:
    assert conventional_service(port) == name


@pytest.mark.parametrize("port", [1, 2, 24, 81, 1024, 47001, 49152, 65535])
def test_unknown_valid_ports_have_no_name(port: int) -> None:
    assert port not in KNOWN_TCP_PORTS
    assert conventional_service(port) is None


@pytest.mark.parametrize("port", [0, -1, -22, 65536, 70000, 2**63])
def test_out_of_range_ports_are_rejected(port: int) -> None:
    with pytest.raises(ValueError, match="between 1 and 65535"):
        conventional_service(port)


@pytest.mark.parametrize("port", [True, False, 22.0, "22", b"22", None, [22]])
def test_non_int_ports_are_rejected(port: Any) -> None:
    with pytest.raises(TypeError, match="port must be an int"):
        conventional_service(port)


def test_int_subclasses_other_than_exact_int_are_rejected() -> None:
    class Port(int):
        pass

    with pytest.raises(TypeError):
        conventional_service(Port(22))


def test_table_size_and_entries_are_well_formed() -> None:
    assert 40 <= len(KNOWN_TCP_PORTS) <= 60
    for port, name in KNOWN_TCP_PORTS.items():
        assert type(port) is int
        assert 1 <= port <= 65535
        assert type(name) is str
        assert NAME_RE.fullmatch(name), name
        assert name.isascii()


def test_names_are_unique() -> None:
    names = list(KNOWN_TCP_PORTS.values())
    assert len(names) == len(set(names))


def _table_literal() -> ast.Dict:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "KNOWN_TCP_PORTS":
            assert isinstance(node.value, ast.Call)
            (literal,) = node.value.args
            assert isinstance(literal, ast.Dict)
            return literal
    raise AssertionError("KNOWN_TCP_PORTS not found")


def test_source_has_no_repeated_or_conflicting_ports() -> None:
    """A dict literal silently keeps the last of two equal keys; the source must not have any."""
    keys = [node.value for node in _table_literal().keys if isinstance(node, ast.Constant)]
    assert len(keys) == len(_table_literal().keys)  # every key is a literal
    assert len(keys) == len(set(keys)) == len(KNOWN_TCP_PORTS)
    assert keys == sorted(keys)  # kept in ascending order


def test_table_is_read_only() -> None:
    with pytest.raises(TypeError):
        KNOWN_TCP_PORTS[22] = "other"  # type: ignore[index]
    assert conventional_service(22) == "ssh"


def test_lookup_is_deterministic_across_reloads() -> None:
    before = dict(KNOWN_TCP_PORTS)
    reloaded = importlib.reload(known_ports)
    assert dict(reloaded.KNOWN_TCP_PORTS) == before
    assert [reloaded.conventional_service(port) for port in range(1, 1025)] == [
        before.get(port) for port in range(1, 1025)
    ]


def test_operating_system_services_database_is_never_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*_args: object) -> str:
        raise AssertionError("socket.getservbyport was called")

    monkeypatch.setattr(socket, "getservbyport", forbidden)
    monkeypatch.setattr(socket, "getservbyname", forbidden)
    assert conventional_service(22) == "ssh"
    assert conventional_service(47001) is None
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom)
        for alias in node.names
    } | {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert "socket" not in imported
    assert not any(name and name.startswith(("netsentinel", ".")) for name in imported)
