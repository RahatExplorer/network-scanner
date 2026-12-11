"""``python -m netsentinel``: child-process runs and exit-code propagation.

No test here touches the network: every child process exits during argument
parsing or validation, and the in-process tests replace ``cli.main``.
"""

import importlib
import os
import runpy
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

import netsentinel.cli
from netsentinel import __version__

SRC = Path(__file__).resolve().parents[1] / "src"


def _run(*args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(SRC) + (os.pathsep + existing if existing else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NO_COLOR"] = "1"
    for name in ("PYTHONIOENCODING", "PYTHONUTF8", "FORCE_COLOR"):
        env.pop(name, None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-m", "netsentinel", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="ascii",
        errors="strict",
        timeout=20,
        env=env,
        check=False,
    )


@pytest.mark.subprocess
def test_help() -> None:
    result = _run("--help")
    assert result.returncode == 0
    assert result.stdout.startswith("usage: netsentinel")
    assert result.stderr == ""


@pytest.mark.subprocess
def test_version() -> None:
    result = _run("--version")
    assert result.returncode == 0
    assert result.stdout.strip() == f"netsentinel {__version__}"


@pytest.mark.subprocess
def test_no_arguments_is_usage_error_and_does_not_prompt() -> None:
    result = _run()
    assert result.returncode == 2
    assert "usage: netsentinel" in result.stderr
    assert result.stdout == ""


@pytest.mark.subprocess
def test_invalid_port_exit_2() -> None:
    result = _run("-p", "70000", "127.0.0.1")
    assert result.returncode == 2
    assert "out of range" in result.stderr


@pytest.mark.subprocess
def test_help_on_legacy_code_page() -> None:
    result = _run("--help", extra_env={"PYTHONIOENCODING": "cp1252"})
    assert result.returncode == 0
    assert "usage: netsentinel" in result.stdout


@pytest.fixture
def fresh_main_module() -> Iterator[None]:
    """Remove ``netsentinel.__main__`` for the test and restore it afterwards."""
    saved = sys.modules.pop("netsentinel.__main__", None)
    try:
        yield
    finally:
        sys.modules.pop("netsentinel.__main__", None)
        if saved is not None:
            sys.modules["netsentinel.__main__"] = saved


def test_importing_main_module_does_not_run_cli(
    monkeypatch: pytest.MonkeyPatch, fresh_main_module: None
) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> int:
        raise AssertionError("main() ran on import")

    monkeypatch.setattr(netsentinel.cli, "main", forbidden)
    module = importlib.import_module("netsentinel.__main__")
    assert module.main is forbidden


@pytest.mark.parametrize("code", [0, 1, 2, 3, 4, 130])
def test_exit_code_propagates_through_main_module(
    monkeypatch: pytest.MonkeyPatch, fresh_main_module: None, code: int
) -> None:
    monkeypatch.setattr(netsentinel.cli, "main", lambda: code)
    with pytest.raises(SystemExit) as info:
        runpy.run_module("netsentinel", run_name="__main__")
    assert info.value.code == code
