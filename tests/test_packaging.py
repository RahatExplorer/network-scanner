"""Packaging: pyproject.toml settings, built distributions and the installed command.

The configuration tests always run. The distribution tests need a directory
holding one built sdist and one built wheel, named by the
``NETSENTINEL_DIST_DIR`` environment variable (CI builds them with
``python -m build --no-isolation``); without it they are skipped.

The installed-command test creates a fresh virtual environment, installs the
wheel into it with ``--no-index`` (offline, so a runtime dependency would make
the install fail) and runs ``netsentinel`` from a temporary directory outside
the checkout without ``PYTHONPATH``. No test here touches the network: every
child process exits during argument parsing or validation.
"""

import configparser
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from dataclasses import dataclass
from email.message import Message
from email.parser import Parser
from importlib import import_module
from pathlib import Path
from typing import Any

import pytest

import netsentinel.cli
from netsentinel import __version__

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_DIR = ROOT / "src" / "netsentinel"
TESTS_DIR = ROOT / "tests"
CONSTRAINTS = ROOT / ".github" / "ci-constraints.txt"
DIST_ENV = "NETSENTINEL_DIST_DIR"

DIST_INFO = f"netsentinel-{__version__}.dist-info"
SDIST_PREFIX = f"netsentinel-{__version__}"


def _pyproject() -> dict[str, Any]:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)


def _files_below(directory: Path) -> list[str]:
    """Relative POSIX paths of the files below ``directory``, without caches."""
    return sorted(
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    )


def _normalize(name: str) -> str:
    """PEP 503 normalized project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement_name(requirement: str) -> str:
    match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", requirement)
    assert match is not None, requirement
    return _normalize(match.group())


# --- pyproject.toml ----------------------------------------------------------


def test_console_script_is_cli_main() -> None:
    scripts = _pyproject()["project"]["scripts"]
    assert scripts == {"netsentinel": "netsentinel.cli:main"}
    module_name, _, attribute = scripts["netsentinel"].partition(":")
    target = getattr(import_module(module_name), attribute)
    assert target is netsentinel.cli.main
    assert callable(target)


def test_version_comes_from_package() -> None:
    project = _pyproject()
    assert project["project"]["dynamic"] == ["version"]
    assert "version" not in project["project"]
    path = ROOT / project["tool"]["hatch"]["version"]["path"]
    assert path == PACKAGE_DIR / "__init__.py"
    found = re.findall(r'^__version__ = "([^"]+)"$', path.read_text("utf-8"), re.MULTILINE)
    assert found == [__version__]


def test_no_runtime_dependencies() -> None:
    project = _pyproject()["project"]
    assert project["dependencies"] == []
    assert project["requires-python"] == ">=3.13"


def test_build_targets() -> None:
    project = _pyproject()
    assert project["build-system"]["build-backend"] == "hatchling.build"
    targets = project["tool"]["hatch"]["build"]["targets"]
    assert targets["wheel"]["packages"] == ["src/netsentinel"]
    assert targets["sdist"]["include"] == [
        "src/netsentinel",
        "tests",
        "README.md",
        "pyproject.toml",
    ]
    assert (PACKAGE_DIR / "py.typed").is_file()


def test_ci_constraints_pin_every_tool_exactly() -> None:
    pins: dict[str, str] = {}
    for line in CONSTRAINTS.read_text("utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9][0-9A-Za-z.]*)", line)
        assert match is not None, f"not an exact pin: {line!r}"
        name = _normalize(match.group(1))
        assert name not in pins, f"pinned twice: {name}"
        pins[name] = match.group(2)

    project = _pyproject()
    tools = {_requirement_name(item) for item in project["project"]["optional-dependencies"]["dev"]}
    backend = {_requirement_name(item) for item in project["build-system"]["requires"]}
    assert backend == {"hatchling"}
    assert tools | backend | {"build"} <= pins.keys()


# --- built distributions (NETSENTINEL_DIST_DIR) -------------------------------


@dataclass(frozen=True)
class Dist:
    wheel: Path
    sdist: Path


def _find_dist(value: str) -> Dist:
    """The built sdist and wheel in directory ``value``, as absolute paths.

    A relative ``value`` (such as ``dist``) is taken relative to the current
    directory now: the installed-wheel tests later run pip from a different
    directory, where a relative wheel path would not be found.
    """
    directory = Path(value).resolve()
    wheels = sorted(directory.glob("*.whl"))
    sdists = sorted(directory.glob("*.tar.gz"))
    assert [path.name for path in wheels] == [f"netsentinel-{__version__}-py3-none-any.whl"]
    assert [path.name for path in sdists] == [f"netsentinel-{__version__}.tar.gz"]
    return Dist(wheel=wheels[0], sdist=sdists[0])


@pytest.fixture(scope="module")
def dist() -> Dist:
    value = os.environ.get(DIST_ENV, "")
    if not value:
        pytest.skip(f"set {DIST_ENV} to a directory holding the built sdist and wheel")
    return _find_dist(value)


@pytest.mark.parametrize("relative", ["dist", "./dist", "out/../dist"])
def test_relative_dist_dir_resolves_against_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str
) -> None:
    directory = tmp_path / "dist"
    directory.mkdir()
    (tmp_path / "out").mkdir()
    wheel = directory / f"netsentinel-{__version__}-py3-none-any.whl"
    sdist = directory / f"netsentinel-{__version__}.tar.gz"
    wheel.touch()
    sdist.touch()
    monkeypatch.chdir(tmp_path)

    found = _find_dist(relative)

    assert found.wheel.is_absolute()
    assert found.sdist.is_absolute()
    assert found == Dist(wheel=wheel.resolve(), sdist=sdist.resolve())
    # Still the same files after the current directory changes.
    monkeypatch.chdir(tmp_path / "out")
    assert found.wheel.is_file()
    assert found.sdist.is_file()


def test_absolute_dist_dir_is_unchanged(tmp_path: Path) -> None:
    wheel = tmp_path / f"netsentinel-{__version__}-py3-none-any.whl"
    sdist = tmp_path / f"netsentinel-{__version__}.tar.gz"
    wheel.touch()
    sdist.touch()
    assert _find_dist(str(tmp_path.resolve())) == Dist(wheel=wheel.resolve(), sdist=sdist.resolve())


def _core_metadata(text: str) -> Message:
    return Parser().parsestr(text, headersonly=True)


def _check_core_metadata(metadata: Message) -> None:
    assert metadata["Name"] == "netsentinel"
    assert metadata["Version"] == __version__
    assert metadata["Requires-Python"] == ">=3.13"
    assert "Typing :: Typed" in metadata.get_all("Classifier", [])
    # Only the "dev" extra has requirements; installing netsentinel needs none.
    requirements = metadata.get_all("Requires-Dist", [])
    assert requirements
    assert all(item.endswith("; extra == 'dev'") for item in requirements), requirements


def test_wheel_contents(dist: Dist) -> None:
    with zipfile.ZipFile(dist.wheel) as wheel:
        names = sorted(wheel.namelist())
    expected = sorted(
        [f"netsentinel/{name}" for name in _files_below(PACKAGE_DIR)]
        + [f"{DIST_INFO}/{name}" for name in ("METADATA", "WHEEL", "entry_points.txt", "RECORD")]
    )
    assert names == expected
    assert "netsentinel/py.typed" in names
    assert "netsentinel/report.schema.json" in names  # the report contract (P5.2)


def test_wheel_metadata(dist: Dist) -> None:
    with zipfile.ZipFile(dist.wheel) as wheel:
        metadata = wheel.read(f"{DIST_INFO}/METADATA").decode("utf-8")
        entry_points = wheel.read(f"{DIST_INFO}/entry_points.txt").decode("utf-8")
        wheel_info = wheel.read(f"{DIST_INFO}/WHEEL").decode("utf-8")
    _check_core_metadata(_core_metadata(metadata))
    parser = configparser.ConfigParser()
    parser.read_string(entry_points)
    assert parser.sections() == ["console_scripts"]
    assert dict(parser["console_scripts"]) == {"netsentinel": "netsentinel.cli:main"}
    assert _core_metadata(wheel_info).get_all("Tag") == ["py3-none-any"]


def test_sdist_contents(dist: Dist) -> None:
    with tarfile.open(dist.sdist, "r:gz") as sdist:
        members = sdist.getmembers()
        pkg_info = sdist.extractfile(f"{SDIST_PREFIX}/PKG-INFO")
        assert pkg_info is not None
        metadata = pkg_info.read().decode("utf-8")
    assert all(member.isfile() for member in members)
    names = sorted(member.name for member in members)
    expected = sorted(
        [f"{SDIST_PREFIX}/src/netsentinel/{name}" for name in _files_below(PACKAGE_DIR)]
        + [f"{SDIST_PREFIX}/tests/{name}" for name in _files_below(TESTS_DIR)]
        + [
            f"{SDIST_PREFIX}/{name}"
            for name in (".gitignore", "PKG-INFO", "README.md", "pyproject.toml")
        ]
    )
    assert names == expected
    assert f"{SDIST_PREFIX}/src/netsentinel/report.schema.json" in names
    _check_core_metadata(_core_metadata(metadata))


# --- installed wheel ----------------------------------------------------------


def _clean_env() -> dict[str, str]:
    """The current environment without Python, pip, coverage or venv settings."""
    prefixes = ("PYTHON", "PIP_", "COV_", "COVERAGE_")
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.upper().startswith(prefixes) and name.upper() != "VIRTUAL_ENV"
    }
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return env


@dataclass(frozen=True)
class Installed:
    venv: Path
    python: Path
    command: Path
    workdir: Path
    env: dict[str, str]

    def run(self, *args: str | Path, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(arg) for arg in args],
            cwd=self.workdir,
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )


@pytest.fixture(scope="module")
def installed(dist: Dist, tmp_path_factory: pytest.TempPathFactory) -> Installed:
    base = tmp_path_factory.mktemp("installed")
    assert not base.resolve().is_relative_to(ROOT), "the temporary directory is inside the checkout"
    venv_dir = base / "venv"
    workdir = base / "work"
    workdir.mkdir()
    bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
    suffix = ".exe" if os.name == "nt" else ""
    env = _clean_env()
    created = subprocess.run(
        [sys.executable, "-I", "-m", "venv", str(venv_dir)],
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    assert created.returncode == 0, created.stderr
    result = Installed(
        venv=venv_dir,
        python=bin_dir / f"python{suffix}",
        command=bin_dir / f"netsentinel{suffix}",
        workdir=workdir,
        env=env,
    )
    install = result.run(
        result.python, "-m", "pip", "install", "--no-index", dist.wheel, timeout=240
    )
    assert install.returncode == 0, install.stdout + install.stderr
    return result


_METADATA_PROBE = """
import importlib.metadata, json, sys
import netsentinel, netsentinel.cli
dist = importlib.metadata.distribution("netsentinel")
print(json.dumps({
    "version": dist.version,
    "requires": dist.requires,
    "console_scripts": {
        ep.name: ep.value for ep in dist.entry_points if ep.group == "console_scripts"
    },
    "package_version": netsentinel.__version__,
    "package_file": netsentinel.__file__,
    "cli_file": netsentinel.cli.__file__,
    "prefix": sys.prefix,
    "path": sys.path,
}))
"""


@pytest.mark.subprocess
@pytest.mark.timeout(600)
def test_installed_metadata_and_location(installed: Installed) -> None:
    result = installed.run(installed.python, "-c", _METADATA_PROBE)
    assert result.returncode == 0, result.stderr
    info = json.loads(result.stdout)
    assert info["version"] == __version__
    assert info["package_version"] == __version__
    assert all(item.endswith("; extra == 'dev'") for item in info["requires"]), info["requires"]
    assert info["console_scripts"] == {"netsentinel": "netsentinel.cli:main"}
    # Imported from the fresh environment, never from the source checkout.
    venv = installed.venv.resolve()
    assert Path(info["prefix"]).resolve() == venv
    for key in ("package_file", "cli_file"):
        location = Path(info[key]).resolve()
        assert location.is_relative_to(venv), location
        assert not location.is_relative_to(ROOT), location
    assert (Path(info["package_file"]).parent / "py.typed").is_file()
    assert not any(entry and Path(entry).resolve().is_relative_to(ROOT) for entry in info["path"])


@pytest.mark.subprocess
@pytest.mark.timeout(600)
def test_installed_command_help_and_version(installed: Installed) -> None:
    assert installed.command.is_file()
    help_result = installed.run(installed.command, "--help")
    assert help_result.returncode == 0, help_result.stderr
    assert help_result.stdout.startswith("usage: netsentinel")
    assert help_result.stderr == ""

    for args in ((installed.command,), (installed.python, "-m", "netsentinel")):
        version = installed.run(*args, "--version")
        assert version.returncode == 0, version.stderr
        assert version.stdout.strip() == f"netsentinel {__version__}"
        assert version.stderr == ""


@pytest.mark.subprocess
@pytest.mark.timeout(600)
@pytest.mark.parametrize(
    ("args", "message"),
    [
        ((), "usage: netsentinel"),
        (("-p", "80", "--no-such-option", "127.0.0.1"), "unrecognized arguments"),
        (("-p", "70000", "127.0.0.1"), "out of range"),
    ],
)
def test_installed_command_usage_errors_exit_2(
    installed: Installed, args: tuple[str, ...], message: str
) -> None:
    result = installed.run(installed.command, *args)
    assert result.returncode == 2
    assert message in result.stderr
    assert result.stdout == ""
