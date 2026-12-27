"""Importing the package must have no side effects, and modules must respect
the approved dependency layering."""

import ast
import builtins
import importlib
import logging
import os
import pkgutil
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

import netsentinel

SRC = Path(__file__).resolve().parents[1] / "src"
PACKAGE_DIR = SRC / "netsentinel"

EXPECTED_MODULES = {
    "netsentinel",
    "netsentinel._banner",
    "netsentinel._branding",
    "netsentinel._dispatch",
    "netsentinel._ratelimit",
    "netsentinel._terminal",
    "netsentinel.__main__",
    "netsentinel.cli",
    "netsentinel.config",
    "netsentinel.discovery",
    "netsentinel.errors",
    "netsentinel.known_ports",
    "netsentinel.models",
    "netsentinel.profiles",
    "netsentinel.reporter",
    "netsentinel.resolver",
    "netsentinel.safety",
    "netsentinel.scanner",
    "netsentinel.service",
    "netsentinel.validator",
}

DISCOVERED = {"netsentinel"} | {
    info.name for info in pkgutil.walk_packages(netsentinel.__path__, "netsentinel.")
}
ORDINARY_MODULES = sorted(DISCOVERED - {"netsentinel.__main__"})

# Standard-library modules the package uses, imported up front so that patching
# socket and threading below cannot break their own initialisation.
STDLIB_PRELOAD = [
    "argparse",
    "concurrent.futures",
    "contextlib",
    "csv",
    "dataclasses",
    "datetime",
    "enum",
    "errno",
    "io",
    "ipaddress",
    "json",
    "logging",
    "math",
    "re",
    "socket",
    "threading",
    "time",
    "traceback",
    "typing",
]


def test_expected_modules_present() -> None:
    assert DISCOVERED == EXPECTED_MODULES


def test_init_is_minimal() -> None:
    assert netsentinel.__all__ == ["__version__"]
    assert netsentinel.__version__ == "0.1.0"
    tree = ast.parse((PACKAGE_DIR / "__init__.py").read_text(encoding="utf-8"))
    assert not any(isinstance(node, (ast.Import, ast.ImportFrom)) for node in tree.body)


@pytest.mark.parametrize("name", ORDINARY_MODULES)
def test_import_has_no_side_effects(
    name: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for module in STDLIB_PRELOAD:
        importlib.import_module(module)
    for loaded in list(sys.modules):
        if loaded == "netsentinel" or loaded.startswith("netsentinel."):
            monkeypatch.delitem(sys.modules, loaded)

    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"side effect while importing {name}")

    monkeypatch.setattr(builtins, "input", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "gethostbyname", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "setdefaulttimeout", forbidden)
    monkeypatch.setattr(threading.Thread, "start", forbidden)
    monkeypatch.setattr(sys, "exit", forbidden)
    monkeypatch.setattr(logging, "basicConfig", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)

    timeout_before = socket.getdefaulttimeout()
    stdout_before, stderr_before = sys.stdout, sys.stderr
    root_handlers = list(logging.getLogger().handlers)

    importlib.import_module(name)  # Thread.start is patched, so no thread can start

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert socket.getdefaulttimeout() == timeout_before
    assert sys.stdout is stdout_before
    assert sys.stderr is stderr_before
    assert logging.getLogger().handlers == root_handlers
    assert logging.getLogger("netsentinel").handlers == []


@pytest.mark.subprocess
def test_import_in_isolated_interpreter() -> None:
    code = f"""
import builtins, socket, sys, threading
sys.path.insert(0, {str(SRC)!r})

def forbidden(*args, **kwargs):
    raise AssertionError("side effect during import")

builtins.input = forbidden
socket.socket = forbidden
socket.getaddrinfo = forbidden
socket.create_connection = forbidden
socket.setdefaulttimeout = forbidden
import importlib
for name in {ORDINARY_MODULES!r}:
    importlib.import_module(name)
assert threading.active_count() == 1, threading.enumerate()
assert socket.getdefaulttimeout() is None
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", code],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    assert result.stderr == ""


# --- static checks ---------------------------------------------------------

BANNED_CALLS = {"input", "print", "exit", "quit", "breakpoint", "eval", "exec"}
BANNED_ATTRIBUTES = {
    ("sys", "exit"),
    ("os", "getenv"),
    ("os", "environ"),
    ("os", "system"),
    ("socket", "setdefaulttimeout"),
    ("socket", "create_connection"),
    ("socket", "gethostbyname"),
    ("logging", "basicConfig"),
    ("signal", "signal"),
}


def _source_files() -> list[Path]:
    return sorted(PACKAGE_DIR.glob("*.py"))


# The one exception: _terminal.py reads os.environ, in one function that keeps
# only the four terminal variables in _terminal.ENVIRONMENT_VARIABLES (see
# test_only_the_terminal_module_reads_the_environment).
ALLOWED_BANNED_ATTRIBUTES = {"_terminal.py": {("os", "environ")}}


@pytest.mark.parametrize("path", _source_files(), ids=lambda p: p.name)
def test_no_banned_calls_or_attributes(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    problems = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in BANNED_CALLS
        ):
            problems.append(f"line {node.lineno}: {node.func.id}()")
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and (node.value.id, node.attr) in BANNED_ATTRIBUTES
            and (node.value.id, node.attr) not in ALLOWED_BANNED_ATTRIBUTES.get(path.name, set())
        ):
            problems.append(f"line {node.lineno}: {node.value.id}.{node.attr}")
    assert problems == []


def test_only_the_terminal_module_reads_the_environment() -> None:
    """os.environ appears once in the package, inside _terminal_environ."""
    path = PACKAGE_DIR / "_terminal.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    uses = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and (node.value.id, node.attr) == ("os", "environ")
    ]
    (function,) = (
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_terminal_environ"
    )
    assert uses
    assert all(use in set(ast.walk(function)) for use in uses)
    from netsentinel import _terminal

    assert _terminal.ENVIRONMENT_VARIABLES == ("NO_COLOR", "TERM", "COLORTERM", "WT_SESSION")


# Socket methods that transmit data (or wrap the socket in a writable file).
# NetSentinel only connects and, for banners, reads: none of these may appear
# anywhere in the package, on any object.
SENDING_METHODS = {"send", "sendall", "sendto", "sendmsg", "sendfile", "makefile", "write"}
SENDING_MODULES = ("scanner.py", "_banner.py", "_dispatch.py", "service.py")


@pytest.mark.parametrize("name", SENDING_MODULES)
def test_network_modules_never_call_a_sending_method(name: str) -> None:
    path = PACKAGE_DIR / name
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    calls = [
        f"line {node.lineno}: .{node.func.attr}()"
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in SENDING_METHODS
    ]
    assert calls == []


def test_no_module_calls_a_socket_sending_method() -> None:
    for path in _source_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in SENDING_METHODS - {"write"}, (path.name, node.lineno)


# Every call in _banner.py, by name. A new call there is a deliberate change:
# the banner connection may only be created through the gate, connected,
# given timeouts and read from.
BANNER_CALLS_ALLOWED = {
    "BannerInfo",
    "ErrorInfo.from_exception",
    "_read",
    "address.sockaddr_for_port",
    "bytearray",
    "bytes",
    "chunk.find",
    "factory",
    "gate.issue",
    "gate.open",
    "len",
    "now",
    "sock.connect",
    "sock.recv",
    "sock.settimeout",
}


def test_banner_module_only_connects_and_reads() -> None:
    path = PACKAGE_DIR / "_banner.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    calls = {_call_name(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)}
    assert calls <= BANNER_CALLS_ALLOWED, calls - BANNER_CALLS_ALLOWED
    socket_methods = {name.split(".", 1)[1] for name in calls if name.startswith("sock.")}
    assert socket_methods == {"settimeout", "connect", "recv"}


TOP_LEVEL_CALLS_ALLOWED = {
    "_v4",
    "_v6",
    "frozenset",
    "ipaddress.IPv6Network",
    "logging.getLogger",
    "MappingProxyType",
    "re.compile",
    "ScanProfile",  # profiles.py: a frozen dataclass checking built-in data
    "threading.BoundedSemaphore",
    "tuple",
}


def _call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return f"{_call_name(func.value)}.{func.attr}"
    return "<dynamic>"


@pytest.mark.parametrize(
    "path", [p for p in _source_files() if p.name != "__main__.py"], ids=lambda p: p.name
)
def test_top_level_calls_are_inert(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    calls = set()
    for statement in tree.body:
        if isinstance(statement, (ast.FunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
            continue
        calls |= {
            _call_name(node.func) for node in ast.walk(statement) if isinstance(node, ast.Call)
        }
    assert calls <= TOP_LEVEL_CALLS_ALLOWED


ALLOWED_IMPORTS = {
    "__init__": set(),
    "errors": set(),
    "config": {"errors"},
    "models": set(),
    "known_ports": set(),
    "profiles": {"errors", "config"},
    "discovery": {"models"},
    "validator": {"errors", "config", "models"},
    "resolver": {"errors", "config", "models"},
    "safety": {"errors", "config", "models"},
    "_ratelimit": set(),
    "_terminal": set(),
    "_branding": {"_terminal"},
    "_banner": {"config", "models", "scanner", "_ratelimit"},
    "_dispatch": {"models", "scanner", "_ratelimit"},
    "scanner": {"errors", "config", "models", "_ratelimit"},
    "reporter": {"__init__", "errors", "models", "profiles"},
    "service": {
        "errors",
        "config",
        "models",
        "validator",
        "resolver",
        "safety",
        "scanner",
        "_ratelimit",
        "_dispatch",
        "known_ports",
        "_banner",
        "profiles",
        "discovery",
    },
    "cli": {
        "__init__",
        "_branding",
        "_terminal",
        "errors",
        "config",
        "models",
        "profiles",
        "validator",
        "reporter",
        "service",
    },
    "__main__": {"cli"},
}


def _package_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                found.add(node.module or "__init__")
            elif node.module == "netsentinel":
                found.add("__init__")
            elif node.module and node.module.startswith("netsentinel."):
                found.add(node.module.split(".")[1])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "netsentinel":
                    found.add("__init__")
                elif alias.name.startswith("netsentinel."):
                    found.add(alias.name.split(".")[1])
    return found


@pytest.mark.parametrize("path", _source_files(), ids=lambda p: p.name)
def test_dependency_layering(path: Path) -> None:
    assert _package_imports(path) <= ALLOWED_IMPORTS[path.stem]


def test_layering_has_no_cycles() -> None:
    graph = {path.stem: _package_imports(path) - {"__init__"} for path in _source_files()}
    visiting: set[str] = set()
    done: set[str] = set()

    def visit(node: str) -> None:
        assert node not in visiting, f"import cycle through {node}"
        if node in done:
            return
        visiting.add(node)
        for child in graph.get(node, set()):
            visit(child)
        visiting.remove(node)
        done.add(node)

    for module in graph:
        visit(module)


# --- the plan/execute boundary (P5.3) ---------------------------------------------
#
# Execution may only connect to what planning approved: it must never parse,
# resolve or safety-check a target again, which could widen the scan. The
# modules execution uses are kept away from the planning modules by
# ALLOWED_IMPORTS; inside service.py, the functions execution reaches must
# not use what the planning modules provide, nor DNS through ScanDeps.

PLANNING_MODULES = frozenset({"validator", "resolver", "safety"})
EXECUTION_MODULES = ("scanner", "_dispatch", "_banner", "_ratelimit", "known_ports", "discovery")


def _service_functions() -> tuple[ast.Module, dict[str, ast.FunctionDef]]:
    tree = ast.parse((PACKAGE_DIR / "service.py").read_text(encoding="utf-8"))
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    return tree, functions


def _planning_imports(tree: ast.Module) -> set[str]:
    """Every name service.py imports from a planning module."""
    return {
        alias.asname or alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        and node.module is not None
        and node.module.split(".")[-1] in PLANNING_MODULES
        for alias in node.names
    }


def _reachable(start: str, functions: dict[str, ast.FunctionDef]) -> set[str]:
    """The module-level functions ``start`` refers to, directly or through others."""
    found: set[str] = set()
    pending = [start]
    while pending:
        name = pending.pop()
        if name in found:
            continue
        found.add(name)
        pending.extend(
            node.id
            for node in ast.walk(functions[name])
            if isinstance(node, ast.Name) and node.id in functions
        )
    return found


def _uses(names: set[str], functions: dict[str, ast.FunctionDef], forbidden: set[str]) -> set[str]:
    """``function: name`` for each use of a forbidden name or of DNS."""
    return {
        f"{name}: {node.id if isinstance(node, ast.Name) else node.attr}"
        for name in names
        for node in ast.walk(functions[name])
        if (isinstance(node, ast.Name) and node.id in forbidden)
        or (isinstance(node, ast.Attribute) and node.attr == "getaddrinfo")
    }


def test_execution_modules_never_import_planning_modules() -> None:
    for module in EXECUTION_MODULES:
        assert ALLOWED_IMPORTS[module].isdisjoint(PLANNING_MODULES), module


def test_execution_never_parses_resolves_or_safety_checks_again() -> None:
    tree, functions = _service_functions()
    forbidden = _planning_imports(tree)
    assert {"resolve", "check_target", "parse_targets"} <= forbidden
    execution = _reachable("_execute_plan", functions)
    assert "_plan_scan" not in execution
    assert _uses(execution, functions, forbidden) == set()
    # The same check finds what planning uses, so it is not vacuous.
    planning = _reachable("_plan_scan", functions)
    found = _uses(planning, functions, forbidden)
    assert {"_resolve_specs: resolve", "_resolve_specs: getaddrinfo"} <= found
    assert "_approve: check_target" in found
