"""P5.2: the report contracts, locked.

Three things are pinned here:

1. Reference reports (``tests/golden``): fixed scan results rendered as text,
   JSON and CSV must match the approved files byte for byte (after universal
   newline reading, so a Windows checkout with CRLF files compares the same;
   the reports themselves never contain CR, which other tests check).
2. The JSON Schema shipped in the package (``netsentinel/report.schema.json``):
   every reference JSON report, and real CLI output from fake scans, must
   validate, and mutated reports (a key removed, renamed, retyped or added)
   must not.
3. The schema's enumerations must equal the code's, so neither can drift.

The scenarios use ``winerror`` codes only: their categories come from a fixed
table, while ``errno`` numbers are read through the running system's table
and differ between Linux, macOS and Windows. The version is fixed to
``0.0.0`` in the reference reports, so a version bump does not change them;
one test checks the real version separately.

To regenerate the reference files after an approved format change, run the
tests with ``NETSENTINEL_UPDATE_GOLDEN=1``: each rewritten file fails its test,
so the run can never pass silently. Review the diff before accepting it.
"""

import copy
import csv
import enum
import importlib.resources
import io
import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from netsentinel import __version__, cli, reporter
from netsentinel.models import (
    BANNER_NOT_REQUESTED,
    BannerInfo,
    BannerStatus,
    ErrorCategory,
    ErrorInfo,
    EvidenceGap,
    HostClassification,
    HostEvidence,
    ScanResult,
    ScanStatus,
    ScanSummary,
)
from netsentinel.profiles import PROFILE_NAMES
from netsentinel.reporter import (
    CSV_COLUMNS,
    DISCOVERY_CSV_COLUMNS,
    SCHEMA_VERSION,
    format_json,
    render,
    to_json_obj,
)
from netsentinel.service import ScanDeps

GOLDEN_DIR = Path(__file__).parent / "golden"
UPDATE_ENV = "NETSENTINEL_UPDATE_GOLDEN"
GOLDEN_VERSION = "0.0.0"
START = datetime(2026, 1, 1, tzinfo=UTC)
END = datetime(2026, 1, 1, 0, 0, 3, tzinfo=UTC)


# --- the reference scenarios ------------------------------------------------------


def _basic() -> ScanSummary:
    """Every port status, an IPv6 address, service names and two kinds of error."""
    return ScanSummary(
        START,
        END,
        (
            ScanResult("localhost", "127.0.0.1", 22, ScanStatus.OPEN, 1.5, service="ssh"),
            ScanResult("localhost", "127.0.0.1", 23, ScanStatus.CLOSED, 0.4),
            ScanResult("localhost", "::1", 22, ScanStatus.FILTERED, 3000.0),
            ScanResult(
                "localhost",
                "::1",
                23,
                ScanStatus.ERROR,
                0.875,
                ErrorInfo("OSError", "No route to host", winerror=10065),
            ),
            ScanResult("10.0.0.5", "10.0.0.5", 443, ScanStatus.OPEN, 2.25, service="https"),
            ScanResult(
                "10.0.0.5",
                "10.0.0.5",
                8080,
                ScanStatus.ERROR,
                12.0,
                # No codes, and a translated, non-ASCII message: category "other".
                ErrorInfo("OSError", "Zugriff verweigert \u00fc"),
            ),
            ScanResult(
                "db.example",
                None,
                None,
                ScanStatus.UNRESOLVED,
                error=ErrorInfo(
                    "ResolutionTimeout",
                    "could not resolve db.example: DNS lookup timed out after 5s",
                ),
            ),
        ),
    )


_LONG_BANNER = (b"5.7.44-log\x00\\" + bytes(range(0x80, 0x90))).ljust(1024, b"B")


def _banners() -> ScanSummary:
    """Every banner status, hostile bytes, the formula guard and a cut banner."""

    def open_port(port: int, service: str, banner: BannerInfo) -> ScanResult:
        return ScanResult(
            "localhost", "127.0.0.1", port, ScanStatus.OPEN, 0.5, service=service, banner=banner
        )

    return ScanSummary(
        START,
        END,
        (
            open_port(21, "ftp", BannerInfo(BannerStatus.RECEIVED, b"220 (vsFTPd 3.0.5)\r\n")),
            open_port(22, "ssh", BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-OpenSSH_9.6\r\n")),
            ScanResult("localhost", "127.0.0.1", 23, ScanStatus.CLOSED, 0.25),
            open_port(
                25,
                "smtp",
                BannerInfo(BannerStatus.RECEIVED, b"=cmd|' /C calc'!A0\x1b[31m\r\n"),
            ),
            open_port(80, "http", BannerInfo(BannerStatus.TIMEOUT)),
            open_port(110, "pop3", BannerInfo(BannerStatus.NO_DATA)),
            open_port(
                143,
                "imap",
                BannerInfo(
                    BannerStatus.ERROR,
                    error=ErrorInfo(
                        "ConnectionResetError", "connection reset by peer", winerror=10054
                    ),
                ),
            ),
            open_port(3306, "mysql", BannerInfo(BannerStatus.RECEIVED, _LONG_BANNER, True)),
            open_port(5900, "vnc", BannerInfo(BannerStatus.SKIPPED)),
        ),
    )


def _interrupted() -> ScanSummary:
    """Ctrl+C during a profile scan with --discover: partial results, untested ports."""
    return ScanSummary(
        START,
        END,
        (
            ScanResult("10.0.0.7", "10.0.0.7", 80, ScanStatus.OPEN, 0.75, service="http"),
            ScanResult("10.0.0.7", "10.0.0.7", 443, ScanStatus.CLOSED, 0.5),
            ScanResult("10.0.0.7", "10.0.0.7", 3000, ScanStatus.FILTERED, 3000.0),
        ),
        interrupted=True,
        profile="web",
        hosts=(
            HostEvidence(
                "10.0.0.7", "10.0.0.7", 20, open_ports=(80,), closed=1, filtered=1, not_tested=17
            ),
        ),
    )


def _banner_interrupted() -> ScanSummary:
    """Ctrl+C during banner collection: complete port results, unread banners."""
    return ScanSummary(
        START,
        END,
        (
            ScanResult(
                "localhost",
                "127.0.0.1",
                22,
                ScanStatus.OPEN,
                0.5,
                service="ssh",
                banner=BannerInfo(BannerStatus.RECEIVED, b"SSH-2.0-OpenSSH_9.6\r\n"),
            ),
            ScanResult("localhost", "127.0.0.1", 23, ScanStatus.CLOSED, 0.25),
            ScanResult(
                "localhost",
                "127.0.0.1",
                80,
                ScanStatus.OPEN,
                0.5,
                service="http",
                banner=BannerInfo(BannerStatus.INTERRUPTED),
            ),
        ),
        interrupted=True,
        banner_interrupted=True,
    )


def _discovery() -> ScanSummary:
    """Every host classification and evidence gap, with ranges and a failed lookup."""
    refused = ErrorInfo("PermissionError", "Permission denied", winerror=10013)
    return ScanSummary(
        START,
        END,
        (
            ScanResult("10.0.0.0/30", "10.0.0.1", 22, ScanStatus.OPEN, 0.5, service="ssh"),
            ScanResult("10.0.0.0/30", "10.0.0.1", 80, ScanStatus.CLOSED, 0.5),
            ScanResult("10.0.0.0/30", "10.0.0.2", 22, ScanStatus.CLOSED, 0.5),
            ScanResult("10.0.0.0/30", "10.0.0.2", 80, ScanStatus.CLOSED, 0.5),
            ScanResult("fd00::/127", "fd00::", 22, ScanStatus.FILTERED, 3000.0),
            ScanResult("fd00::/127", "fd00::", 80, ScanStatus.FILTERED, 3000.0),
            ScanResult("fd00::/127", "fd00::1", 22, ScanStatus.ERROR, 0.25, refused),
            ScanResult("fd00::/127", "fd00::1", 80, ScanStatus.FILTERED, 3000.0),
            ScanResult(
                "lost.example",
                None,
                None,
                ScanStatus.UNRESOLVED,
                error=ErrorInfo(
                    "ResolutionError",
                    "could not resolve lost.example: Name or service not known",
                ),
            ),
        ),
        profile=None,
        hosts=(
            HostEvidence("10.0.0.0/30", "10.0.0.1", 2, open_ports=(22,), closed=1),
            HostEvidence("10.0.0.0/30", "10.0.0.2", 2, closed=2),
            HostEvidence("fd00::/127", "fd00::", 2, filtered=2),
            HostEvidence("fd00::/127", "fd00::1", 2, filtered=1, errors=1),
            HostEvidence("lost.example", None, 2, not_tested=2),
        ),
    )


def _empty_interrupted() -> ScanSummary:
    """Ctrl+C before any probe finished: no results at all."""
    return ScanSummary(START, END, (), interrupted=True, profile="quick")


SCENARIOS: dict[str, Callable[[], ScanSummary]] = {
    "basic": _basic,
    "banners": _banners,
    "interrupted": _interrupted,
    "banner_interrupted": _banner_interrupted,
    "discovery": _discovery,
    "empty_interrupted": _empty_interrupted,
}
_EXTENSIONS = {"text": "txt", "json": "json", "csv": "csv"}

# (file name, scenario, format, show_closed): every reference report.
GOLDEN_CASES = [
    *(
        (f"{name}.{_EXTENSIONS[fmt]}", name, fmt, False)
        for name in SCENARIOS
        for fmt in ("text", "json", "csv")
    ),
    ("basic-show-closed.txt", "basic", "text", True),
]


@pytest.fixture
def golden_version(monkeypatch: pytest.MonkeyPatch) -> None:
    """Render with a fixed version, so the reference files survive a version bump."""
    monkeypatch.setattr(reporter, "__version__", GOLDEN_VERSION)


def _render(name: str, fmt: str, *, show_closed: bool = False) -> str:
    return render(SCENARIOS[name](), fmt, show_closed=show_closed)


@pytest.mark.usefixtures("golden_version")
@pytest.mark.parametrize(
    ("file_name", "scenario", "fmt", "show_closed"),
    GOLDEN_CASES,
    ids=[case[0] for case in GOLDEN_CASES],
)
def test_report_matches_its_reference_file(
    file_name: str, scenario: str, fmt: str, show_closed: bool
) -> None:
    rendered = _render(scenario, fmt, show_closed=show_closed)
    path = GOLDEN_DIR / file_name
    if os.environ.get(UPDATE_ENV) == "1":
        GOLDEN_DIR.mkdir(exist_ok=True)
        with path.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(rendered)
        pytest.fail(f"{UPDATE_ENV}=1: rewrote {file_name}; review the diff, then rerun")
    # Universal newlines: a CRLF checkout of the file reads as LF.
    assert rendered == path.read_text(encoding="ascii"), f"{file_name} changed"


def test_every_reference_file_belongs_to_a_case() -> None:
    expected = {case[0] for case in GOLDEN_CASES}
    assert {path.name for path in GOLDEN_DIR.iterdir()} == expected


def test_reports_carry_the_real_version_outside_the_reference_files() -> None:
    summary = _basic()
    header = f"NetSentinel {__version__} - TCP connect scan"
    assert render(summary, "text").splitlines()[0] == header
    assert to_json_obj(summary)["version"] == __version__


@pytest.mark.usefixtures("golden_version")
@pytest.mark.parametrize("name", list(SCENARIOS))
def test_reports_are_deterministic_and_ascii_with_lf_only(name: str) -> None:
    for fmt in ("text", "json", "csv"):
        first, second = _render(name, fmt), _render(name, fmt)
        assert first == second
        assert first.isascii()
        assert "\r" not in first
        assert first.endswith("\n")


# --- a JSON Schema validator for the subset the schema uses -------------------------

# Keywords that only describe; they never reject a value.
_ANNOTATIONS = frozenset({"$schema", "$id", "title", "description", "$defs"})
# Keywords this validator implements. A schema using any other keyword is
# refused, so a keyword can never be silently ignored.
_ASSERTIONS = frozenset(
    {
        "$ref",
        "anyOf",
        "type",
        "const",
        "enum",
        "minimum",
        "maximum",
        "pattern",
        "minLength",
        "required",
        "properties",
        "additionalProperties",
        "items",
    }
)
_REF_PREFIX = "#/$defs/"


class SchemaError(AssertionError):
    """A value does not match the schema, or the schema uses an unsupported keyword."""


def _json_type(value: object) -> str:
    """The JSON type of a value from ``json.loads``. ``bool`` is never a number."""
    if value is None:
        return "null"
    for kind, name in (
        (bool, "boolean"),
        (int, "integer"),
        (float, "number"),
        (str, "string"),
        (list, "array"),
        (dict, "object"),
    ):
        if type(value) is kind:
            return name
    raise SchemaError(f"not a JSON value: {type(value).__name__}")


def _same(value: object, expected: object) -> bool:
    """JSON equality: ``true`` is not ``1``, as in JSON Schema."""
    return _json_type(value) == _json_type(expected) and value == expected


def _type_matches(value: object, expected: str) -> bool:
    actual = _json_type(value)
    return actual == expected or (expected == "number" and actual == "integer")


def _check_keywords(schema: dict[str, Any], path: str) -> None:
    unknown = set(schema) - _ANNOTATIONS - _ASSERTIONS
    if unknown:
        raise SchemaError(f"{path}: unsupported schema keywords {sorted(unknown)}")


def _check_combinators(value: Any, schema: dict[str, Any], root: dict[str, Any], path: str) -> None:
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith(_REF_PREFIX):
            raise SchemaError(f"{path}: unsupported reference {ref}")
        validate(value, root["$defs"][ref.removeprefix(_REF_PREFIX)], root, path)
    if "anyOf" in schema:
        problems = []
        for option in schema["anyOf"]:
            try:
                validate(value, option, root, path)
            except SchemaError as exc:
                problems.append(str(exc))
            else:
                return
        raise SchemaError(f"{path}: matches no alternative: {problems}")


def _ecma_pattern(pattern: str) -> str:
    """Translate a JSON Schema pattern to Python ``re`` syntax.

    JSON Schema patterns are ECMA-262 regular expressions: unanchored, with
    ``$`` matching only at the very end of the string. Python's ``$`` also
    matches before a final newline, so ``^a$`` would accept ``"a\\n"``. Every
    unescaped ``$`` outside a character class becomes ``\\Z`` (end of string
    only); everything else in the patterns the schema uses means the same in
    both dialects.
    """
    out: list[str] = []
    escaped = in_class = False
    for char in pattern:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "$":
            out.append(r"\Z")
            continue
        out.append(char)
    return "".join(out)


def _check_scalar(value: Any, schema: dict[str, Any], path: str) -> None:
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_matches(value, kind) for kind in types):
            raise SchemaError(f"{path}: {_json_type(value)} is not {types}")
    if "const" in schema and not _same(value, schema["const"]):
        raise SchemaError(f"{path}: {value!r} is not {schema['const']!r}")
    if "enum" in schema and not any(_same(value, option) for option in schema["enum"]):
        raise SchemaError(f"{path}: {value!r} is not one of {schema['enum']!r}")
    kind = _json_type(value)
    if kind in ("integer", "number"):
        if "minimum" in schema and value < schema["minimum"]:
            raise SchemaError(f"{path}: {value} < {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise SchemaError(f"{path}: {value} > {schema['maximum']}")
    if kind == "string":
        if "pattern" in schema and re.search(_ecma_pattern(schema["pattern"]), value) is None:
            raise SchemaError(f"{path}: {value!r} does not match {schema['pattern']}")
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise SchemaError(f"{path}: shorter than {schema['minLength']}")


def _check_container(value: Any, schema: dict[str, Any], root: dict[str, Any], path: str) -> None:
    kind = _json_type(value)
    if kind == "object":
        missing = [key for key in schema.get("required", []) if key not in value]
        if missing:
            raise SchemaError(f"{path}: missing keys {missing}")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        if type(additional) is not bool:
            raise SchemaError(f"{path}: only boolean additionalProperties is supported")
        extra = sorted(set(value) - set(properties))
        if not additional and extra:
            raise SchemaError(f"{path}: unexpected keys {extra}")
        for key, subschema in properties.items():
            if key in value:
                validate(value[key], subschema, root, f"{path}.{key}")
    if kind == "array" and "items" in schema:
        for index, item in enumerate(value):
            validate(item, schema["items"], root, f"{path}[{index}]")


def validate(value: Any, schema: dict[str, Any], root: dict[str, Any], path: str = "$") -> None:
    """Raise ``SchemaError`` unless ``value`` matches ``schema``."""
    _check_keywords(schema, path)
    _check_combinators(value, schema, root, path)
    _check_scalar(value, schema, path)
    _check_container(value, schema, root, path)


def _load_schema() -> dict[str, Any]:
    text = (
        importlib.resources.files("netsentinel")
        .joinpath("report.schema.json")
        .read_text(encoding="utf-8")
    )
    schema = json.loads(text)
    assert isinstance(schema, dict)
    return schema


SCHEMA = _load_schema()


def _validate_report(data: Any) -> None:
    validate(data, SCHEMA, SCHEMA)


def _walk_schemas(schema: Any) -> list[dict[str, Any]]:
    """Every subschema, the ``$defs`` included."""
    found = [schema]
    for key in ("properties", "$defs"):
        for subschema in schema.get(key, {}).values():
            found.extend(_walk_schemas(subschema))
    if "items" in schema:
        found.extend(_walk_schemas(schema["items"]))
    for option in schema.get("anyOf", []):
        found.extend(_walk_schemas(option))
    return found


# --- the validator itself -----------------------------------------------------------


def test_the_schema_uses_only_keywords_the_validator_implements() -> None:
    for subschema in _walk_schemas(SCHEMA):
        _check_keywords(subschema, "schema")
        for ref in [subschema["$ref"]] if "$ref" in subschema else []:
            assert ref.removeprefix(_REF_PREFIX) in SCHEMA["$defs"], ref


@pytest.mark.parametrize(
    ("value", "schema"),
    [
        (True, {"type": "integer"}),
        (1, {"type": "boolean"}),
        (1.5, {"type": "integer"}),
        (True, {"const": 1}),
        (0, {"enum": [False, None]}),
        ({"a": 1, "b": 2}, {"properties": {"a": {}}, "additionalProperties": False}),
        ({}, {"required": ["a"]}),
        ("x", {"pattern": "^y"}),
        ("a\n", {"pattern": "^a$"}),  # $ is the end of the string, as in ECMA-262
        ("a\n", {"pattern": "^(a|b)$"}),
        ("", {"minLength": 1}),
        (0, {"minimum": 1}),
        (2, {"maximum": 1}),
        ([1, "2"], {"items": {"type": "integer"}}),
        ("x", {"anyOf": [{"type": "integer"}, {"type": "null"}]}),
        (1, {"format": "date-time"}),  # an unsupported keyword is refused, not ignored
    ],
)
def test_the_validator_rejects(value: object, schema: dict[str, Any]) -> None:
    with pytest.raises(SchemaError):
        validate(value, schema, schema)


@pytest.mark.parametrize(
    ("value", "schema"),
    [
        (1, {"type": "number"}),
        (None, {"type": ["string", "null"]}),
        (None, {"enum": ["a", None]}),
        ({"a": 1, "b": 2}, {"properties": {"a": {}}}),
        ("xy", {"pattern": "y"}),  # JSON Schema patterns are not anchored
        ("a$", {"pattern": r"^a\$$"}),  # an escaped $ is a literal dollar sign
        ("$", {"pattern": "^[$]$"}),  # so is a $ inside a character class
        ("a]$", {"pattern": r"^[\]a]+\$$"}),
        (3, {"anyOf": [{"type": "string"}, {"$ref": "#/$defs/n"}], "$defs": {"n": {}}}),
    ],
)
def test_the_validator_accepts(value: object, schema: dict[str, Any]) -> None:
    validate(value, schema, schema)


# --- the schema against the reports -------------------------------------------------


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_every_reference_json_report_matches_the_schema(name: str) -> None:
    _validate_report(json.loads(format_json(SCENARIOS[name]())))
    _validate_report(json.loads((GOLDEN_DIR / f"{name}.json").read_text(encoding="ascii")))


def test_schema_version_is_one_in_the_schema_and_the_code() -> None:
    assert SCHEMA_VERSION == 1
    assert SCHEMA["properties"]["schema_version"]["const"] == SCHEMA_VERSION
    assert _basic_json()["schema_version"] == SCHEMA_VERSION


def _basic_json() -> dict[str, Any]:
    data = json.loads(format_json(_basic()))
    assert isinstance(data, dict)
    return data


def _drop(data: dict[str, Any], *keys: str | int) -> None:
    *parents, last = keys
    target: Any = data
    for key in parents:
        target = target[key]
    del target[last]


def _set(data: dict[str, Any], value: object, *keys: str | int) -> None:
    *parents, last = keys
    target: Any = data
    for key in parents:
        target = target[key]
    target[last] = value


def _rename(data: dict[str, Any], new: str, *keys: str | int) -> None:
    *parents, last = keys
    target: Any = data
    for key in parents:
        target = target[key]
    target[new] = target.pop(last)


MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "top-level key removed": lambda d: _drop(d, "error_counts"),
    "top-level key renamed": lambda d: _rename(d, "profile", "scan_profile"),
    "top-level key added": lambda d: _set(d, True, "partial"),
    "schema_version changed": lambda d: _set(d, 2, "schema_version"),
    "schema_version as text": lambda d: _set(d, "1", "schema_version"),
    "tool changed": lambda d: _set(d, "nmap", "tool"),
    "timestamp not ISO": lambda d: _set(d, "1 January 2026", "started_at"),
    "interrupted as text": lambda d: _set(d, "false", "interrupted"),
    "count key removed": lambda d: _drop(d, "counts", "filtered"),
    "count negative": lambda d: _set(d, -1, "counts", "open"),
    "result key removed": lambda d: _drop(d, "results", 0, "service_basis"),
    "result key renamed": lambda d: _rename(d, "state", "results", 0, "status"),
    "result key added": lambda d: _set(d, "tcp", "results", 0, "protocol"),
    "port as text": lambda d: _set(d, "22", "results", 0, "port"),
    "port out of range": lambda d: _set(d, 70000, "results", 0, "port"),
    "port as boolean": lambda d: _set(d, True, "results", 0, "port"),
    "unknown status": lambda d: _set(d, "up", "results", 0, "status"),
    "elapsed as text": lambda d: _set(d, "1.5", "results", 0, "elapsed_ms"),
    "error key removed": lambda d: _drop(d, "results", 3, "error", "category"),
    "unknown error category": lambda d: _set(d, "timeout", "results", 3, "error", "category"),
    "errno as boolean (F-07)": lambda d: _set(d, True, "results", 3, "error", "errno"),
    "winerror as boolean (F-07)": lambda d: _set(d, False, "results", 3, "error", "winerror"),
    "unknown banner status": lambda d: _set(d, "done", "results", 0, "banner_status"),
    "banner with a control character": lambda d: _set(d, "a\x1bb", "results", 0, "banner"),
    # A trailing newline must fail every anchored pattern (audit finding L-01).
    "banner with a trailing newline": lambda d: _set(d, "SSH-2.0\n", "results", 0, "banner"),
    "started_at with a trailing newline": lambda d: _set(
        d, "2026-01-01T00:00:00+00:00\n", "started_at"
    ),
    "finished_at with a trailing newline": lambda d: _set(
        d, "2026-01-01T00:00:03+00:00\n", "finished_at"
    ),
    "version with a trailing newline": lambda d: _set(d, "0.0.0\n", "version"),
    "unknown profile": lambda d: _set(d, "full", "scan_profile"),
    "error_counts category removed": lambda d: _drop(d, "error_counts", "port", "other"),
    "results not a list": lambda d: _set(d, {}, "results"),
}


@pytest.mark.parametrize("mutation", list(MUTATIONS))
def test_the_schema_rejects_a_changed_report(mutation: str) -> None:
    data = _basic_json()
    _validate_report(data)
    changed = copy.deepcopy(data)
    MUTATIONS[mutation](changed)
    with pytest.raises(SchemaError):
        _validate_report(changed)


DISCOVERY_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "host key removed": lambda d: _drop(d, "host_discovery", "hosts", 0, "gaps"),
    "unknown classification": lambda d: _set(
        d, "online", "host_discovery", "hosts", 0, "classification"
    ),
    "unknown gap": lambda d: _set(d, ["timeout"], "host_discovery", "hosts", 0, "gaps"),
    "open port as text": lambda d: _set(d, ["22"], "host_discovery", "hosts", 0, "open_ports"),
    "zero ports planned": lambda d: _set(d, 0, "host_discovery", "hosts", 0, "ports_planned"),
    "classification count removed": lambda d: _drop(d, "host_discovery", "counts", "inconclusive"),
}


@pytest.mark.parametrize("mutation", list(DISCOVERY_MUTATIONS))
def test_the_schema_rejects_a_changed_host_discovery_report(mutation: str) -> None:
    data = json.loads(format_json(_discovery()))
    _validate_report(data)
    DISCOVERY_MUTATIONS[mutation](data)
    with pytest.raises(SchemaError):
        _validate_report(data)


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


_ODD_CODES = [
    ("errno", True),
    ("errno", False),
    ("winerror", True),
    ("winerror", False),
    ("winerror", _Code.UNREACHABLE),
    ("errno", _MyInt(13)),
]


@pytest.mark.parametrize(
    ("code", "value"),
    _ODD_CODES,
    ids=["errno-True", "errno-False", "winerror-True", "winerror-False", "IntEnum", "int-subclass"],
)
def test_f07_an_error_code_that_is_not_an_exact_integer_is_reported_as_null(
    code: str, value: object
) -> None:
    """F-07 (fixed in P5.4): a custom or unusual exception's ``errno`` or
    ``winerror`` that is not exactly an ``int`` (a boolean, an ``IntEnum``, an
    ``int`` subclass) is recorded as no code, in port and banner errors alike.
    The JSON report then matches the schema and the CSV report is written.
    """
    error = ErrorInfo.from_exception(_coded_error(**{f"{code}_value": value}))
    probe = ScanResult("localhost", "127.0.0.1", 22, ScanStatus.ERROR, 1.0, error)
    banner = ScanResult(
        "localhost",
        "127.0.0.1",
        80,
        ScanStatus.OPEN,
        1.0,
        service="http",
        banner=BannerInfo(BannerStatus.ERROR, error=error),
    )
    summary = ScanSummary(START, END, (probe, banner))
    data = json.loads(format_json(summary))
    _validate_report(data)
    port_error, banner_error = data["results"][0]["error"], data["results"][1]["banner_error"]
    for reported in (port_error, banner_error):
        assert reported == {
            "type": "OSError",
            "message": "odd failure",
            "errno": None,
            "winerror": None,
            "category": "other",
        }
    rows = list(csv.DictReader(io.StringIO(render(summary, "csv"))))
    assert [(r["errno"], r["winerror"], r["error_category"]) for r in rows] == [
        ("", "", "other"),
        ("", "", ""),
    ]
    assert (rows[1]["banner_error_type"], rows[1]["banner_error_category"]) == ("OSError", "other")


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_f07_scan_and_banner_errors_with_odd_codes_give_valid_reports(
    fmt: str,
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Callable[[], datetime],
) -> None:
    """Through the real probe and banner code, with fake sockets: a boolean
    ``errno`` beside a real ``winerror`` keeps the real code and its category."""
    net = fake_network(
        {
            ("127.0.0.1", 22): _coded_error(errno_value=True, winerror_value=10065),
            ("127.0.0.1", 80): None,
        },
        replies={("127.0.0.1", 80): [_coded_error(_Code.UNREACHABLE, False)]},
    )
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(getaddrinfo=fake_dns(), socket_factory=net, now=fixed_now, clock=_StepClock())
    argv = ["-p", "22,80", "--banner", "--format", fmt, "127.0.0.1"]
    assert cli.main(argv, stdout=out, stderr=err, deps=deps) == 0, err.getvalue()
    if fmt == "json":
        data = json.loads(out.getvalue())
        _validate_report(data)
        port, opened = data["results"]
        assert (port["status"], port["error"]["category"]) == ("error", "host_unreachable")
        assert (port["error"]["errno"], port["error"]["winerror"]) == (None, 10065)
        assert opened["banner_status"] == "error"
        assert opened["banner_error"]["errno"] is None
        assert opened["banner_error"]["winerror"] is None
        assert opened["banner_error"]["category"] == "other"
    else:
        port, opened = csv.DictReader(io.StringIO(out.getvalue()))
        assert (port["errno"], port["winerror"], port["error_category"]) == (
            "",
            "10065",
            "host_unreachable",
        )
        assert (opened["banner_status"], opened["banner_error_category"]) == ("error", "other")


def test_every_schema_pattern_is_anchored_at_both_ends() -> None:
    patterns = [s["pattern"] for s in _walk_schemas(SCHEMA) if "pattern" in s]
    assert len(patterns) == 3  # version, timestamp, banner
    for pattern in patterns:
        assert pattern.startswith("^"), pattern
        assert _ecma_pattern(pattern).endswith(r"\Z"), pattern


# --- the schema's enumerations equal the code's -------------------------------------


def _enum(*keys: str) -> list[Any]:
    node: Any = SCHEMA
    for key in keys:
        node = node[key]
    values = node["enum"]
    assert isinstance(values, list)
    return values


def test_schema_enumerations_match_the_code() -> None:
    result = ("$defs", "result", "properties")
    host = ("$defs", "host", "properties")
    assert _enum(*result, "status") == [str(status) for status in ScanStatus]
    assert _enum("$defs", "errorCategory") == [str(kind) for kind in ErrorCategory]
    assert _enum(*result, "banner_status") == [
        *(str(status) for status in BannerStatus),
        BANNER_NOT_REQUESTED,
        None,
    ]
    assert _enum(*host, "classification") == [str(kind) for kind in HostClassification]
    assert _enum(*host, "gaps", "items") == [str(gap) for gap in EvidenceGap]
    assert _enum("properties", "scan_profile") == [*PROFILE_NAMES, None]
    counts = SCHEMA["properties"]["counts"]
    assert counts["required"] == [str(status) for status in ScanStatus]
    discovery = SCHEMA["properties"]["host_discovery"]["properties"]["counts"]
    assert discovery["required"] == [str(kind) for kind in HostClassification]


def test_schema_requires_every_key_the_code_writes_in_the_same_order() -> None:
    data = json.loads(format_json(_discovery()))
    assert [*SCHEMA["required"], "host_discovery"] == list(data)
    assert SCHEMA["$defs"]["result"]["required"] == list(data["results"][0])
    assert SCHEMA["$defs"]["error"]["required"] == list(data["results"][-1]["error"])
    assert SCHEMA["$defs"]["host"]["required"] == list(data["host_discovery"]["hosts"][0])
    error_counts = SCHEMA["properties"]["error_counts"]
    assert error_counts["required"] == list(data["error_counts"])
    resolution = error_counts["properties"]["resolution"]["required"]
    assert resolution == list(data["error_counts"]["resolution"])
    socket_counts = SCHEMA["$defs"]["socketCategoryCounts"]["required"]
    assert socket_counts == list(data["error_counts"]["port"])
    assert socket_counts == list(data["error_counts"]["banner"])


# --- CSV columns ----------------------------------------------------------------------

LOCKED_CSV_COLUMNS = (
    "target",
    "address",
    "port",
    "status",
    "elapsed_ms",
    "error_type",
    "error_message",
    "errno",
    "winerror",
    "service",
    "service_basis",
    "banner_status",
    "banner",
    "banner_bytes",
    "banner_truncated",
    "banner_error_type",
    "banner_error_message",
    "scan_profile",
    "error_category",
    "banner_error_category",
)


def test_csv_columns_are_locked_in_name_and_order() -> None:
    assert CSV_COLUMNS == LOCKED_CSV_COLUMNS
    assert DISCOVERY_CSV_COLUMNS[:-1] == LOCKED_CSV_COLUMNS
    assert DISCOVERY_CSV_COLUMNS[-1] == "host_classification"


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_every_reference_csv_has_the_locked_header_and_full_rows(name: str) -> None:
    lines = (GOLDEN_DIR / f"{name}.csv").read_text(encoding="ascii").splitlines()
    header = tuple(lines[0].split(","))
    columns = DISCOVERY_CSV_COLUMNS if SCENARIOS[name]().hosts is not None else CSV_COLUMNS
    assert header == columns
    assert len(lines) == 1 + len(SCENARIOS[name]().results)


def test_report_format_document_lists_the_locked_columns_and_keys() -> None:
    doc = Path(__file__).parent.parent / "docs" / "report-formats.md"
    if not doc.is_file():
        pytest.skip("docs/ is not part of this copy (for example an sdist)")
    text = doc.read_text(encoding="utf-8")
    listed = re.findall(r"^\| [0-9]+ \| `([a-z_]+)` \|", text, flags=re.MULTILINE)
    assert listed == [*LOCKED_CSV_COLUMNS, "host_classification"]
    for key in [*SCHEMA["required"], "host_discovery", *SCHEMA["$defs"]["result"]["required"]]:
        assert f"`{key}`" in text, key


# --- real CLI output (fake DNS and sockets) matches the schema ----------------------


class _StepClock:
    def __init__(self) -> None:
        self.value = 100.0

    def __call__(self) -> float:
        self.value += 0.25
        return self.value


CLI_CASES: dict[str, tuple[list[str], int]] = {
    "ports, errors and a failed lookup": (
        ["-p", "22,23,80", "127.0.0.1", "::1", "lost.example"],
        0,
    ),
    "banners": (["-p", "22,23,80", "--banner", "127.0.0.1"], 0),
    "profile and discovery": (["--profile", "quick", "--discover", "127.0.0.1"], 0),
    "interrupted": (["-p", "22,23,80,443", "--discover", "::1"], 130),
    "banner collection interrupted": (["-p", "22,80", "--banner", "127.0.0.1"], 130),
}


@pytest.mark.parametrize("case", list(CLI_CASES))
def test_cli_json_output_matches_the_schema(
    case: str,
    fake_dns: Callable[..., Any],
    fake_network: Callable[..., Any],
    fixed_now: Callable[[], datetime],
) -> None:
    argv, expected_code = CLI_CASES[case]
    replies: dict[tuple[str, int], list[Any]] = {
        ("127.0.0.1", 22): [b"SSH-2.0-test\r\n"],
        ("127.0.0.1", 80): (
            [KeyboardInterrupt] if case == "banner collection interrupted" else [b"\x1b]0;x\x07"]
        ),
    }
    net = fake_network(
        {
            ("127.0.0.1", 22): None,
            ("127.0.0.1", 80): None,
            ("::1", 22): TimeoutError("timed out"),
            ("::1", 80): OSError(10065, "No route to host"),
            ("::1", 443): KeyboardInterrupt,
        },
        replies=replies,
    )
    out, err = io.StringIO(), io.StringIO()
    deps = ScanDeps(getaddrinfo=fake_dns(), socket_factory=net, now=fixed_now, clock=_StepClock())
    code = cli.main([*argv, "--format", "json"], stdout=out, stderr=err, deps=deps)
    assert code == expected_code, err.getvalue()
    data = json.loads(out.getvalue())
    _validate_report(data)
    assert data["interrupted"] is (expected_code == 130)
