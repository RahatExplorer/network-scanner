import ipaddress
import math

import pytest

from netsentinel.config import MAX_TARGETS
from netsentinel.errors import ConfigError, PortSpecError, TargetSpecError
from netsentinel.models import HostName
from netsentinel.validator import (
    parse_dns_timeout,
    parse_hostname,
    parse_port,
    parse_ports,
    parse_target,
    parse_targets,
    parse_timeout,
)

# --- ports -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"), [("1", 1), ("80", 80), ("65535", 65535), (443, 443)]
)
def test_valid_ports(value: str | int, expected: int) -> None:
    assert parse_port(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "0",
        "65536",
        "-1",
        "+80",
        " 80",
        "80 ",
        "80.5",
        "0x50",
        "abc",
        "",
        "٨٠",  # Arabic-Indic digits for "80"
        "²",  # superscript two
        "000000080",
        0,
        -1,
        65536,
        True,
        None,
        80.0,
    ],
)
def test_invalid_ports(value: object) -> None:
    with pytest.raises(PortSpecError):
        parse_port(value)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("80", (80,)),
        ("443,22,80", (22, 80, 443)),
        ("80,80,80", (80,)),
        ("20-22", (20, 21, 22)),
        ("80-80", (80,)),
        ("20-22, 21-23", (20, 21, 22, 23)),
        (" 22 , 80 ", (22, 80)),
        ("1-3,5", (1, 2, 3, 5)),
    ],
)
def test_valid_port_specs(spec: str, expected: tuple[int, ...]) -> None:
    assert parse_ports(spec) == expected


def test_port_cap_is_1024() -> None:
    ports = parse_ports("1-1024")
    assert len(ports) == 1024
    assert ports[-1] == 1024
    assert len(parse_ports("64512-65535")) == 1024
    with pytest.raises(PortSpecError, match="more than 1024"):
        parse_ports("1-1025")
    with pytest.raises(PortSpecError, match="more than 1024"):
        parse_ports("1-65535")


@pytest.mark.parametrize(
    "spec",
    [
        "",
        "   ",
        ",",
        "80,",
        ",80",
        "80,,81",
        "90-80",
        "80-",
        "-80",
        "1-2-3",
        "0-10",
        "1-65536",
        "a-b",
    ],
)
def test_invalid_port_specs(spec: str) -> None:
    with pytest.raises(PortSpecError):
        parse_ports(spec)


def test_port_spec_cap_checked_before_expansion() -> None:
    with pytest.raises(PortSpecError, match="more than"):
        parse_ports("1-65535,1-65535")


def test_port_spec_custom_cap() -> None:
    assert parse_ports("1-10", max_ports=10) == tuple(range(1, 11))
    with pytest.raises(PortSpecError):
        parse_ports("1-11", max_ports=10)


def test_port_spec_length_limit() -> None:
    with pytest.raises(PortSpecError, match="too long"):
        parse_ports("80," * 2000 + "80")


def test_port_spec_must_be_string() -> None:
    with pytest.raises(PortSpecError):
        parse_ports(80)  # type: ignore[arg-type]


# --- timeouts --------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"), [("2", 2.0), ("0.05", 0.05), ("30", 30.0), (1.5, 1.5)]
)
def test_valid_timeouts(value: str | float, expected: float) -> None:
    assert parse_timeout(value) == expected


@pytest.mark.parametrize(
    "value", ["", "abc", "nan", "inf", "-inf", "0", "0.04", "30.1", "-2", "٢", math.nan]
)
def test_invalid_timeouts(value: str | float) -> None:
    with pytest.raises(ConfigError):
        parse_timeout(value)


def test_dns_timeout_uses_its_own_name() -> None:
    assert parse_dns_timeout("5") == 5.0
    with pytest.raises(ConfigError, match="dns timeout"):
        parse_dns_timeout("31")


# --- targets ---------------------------------------------------------------


@pytest.mark.parametrize(
    "text", ["127.0.0.1", "10.0.0.1", "8.8.8.8", "::1", "fd00::1", "2001:db8::1", "::ffff:10.0.0.1"]
)
def test_ip_literals(text: str) -> None:
    assert parse_target(text) == ipaddress.ip_address(text)


def test_ipv6_literal_is_normalised() -> None:
    assert str(parse_target("FD00:0:0:0::1")) == "fd00::1"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("localhost", "localhost"),
        ("LocalHost", "localhost"),
        ("localhost.", "localhost."),
        ("Example.TEST", "example.test"),
        ("example.test.", "example.test."),
        ("Example.Test.", "example.test."),
        ("a-b.example", "a-b.example"),
        ("1host.example", "1host.example"),
        ("deadbeef.example", "deadbeef.example"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_hostnames(text: str, expected: str) -> None:
    assert parse_target(text) == HostName(expected)


@pytest.mark.parametrize(
    "text",
    [
        "127.1",
        "10.1",
        "2130706433",
        "0x7f.1",
        "0x7f000001",
        "0177.0.0.1",
        "010.0.0.1",
        "1.2.3",
        "1.2.3.4.5",
        "999.1.1.1",
        "256.0.0.1",
    ],
)
def test_ambiguous_or_invalid_numeric_forms_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError):
        parse_target(text)


@pytest.mark.parametrize(
    "text",
    [
        "",
        " ",
        " localhost",
        "localhost ",
        "local host",
        "host\tname",
        "host\x00name",
        "a..b",
        ".example",
        "-bad.example",
        "bad-.example",
        "under_score.example",
        "http://example.test",
        "example.test:80",
        "example.123",
        "a" * 64 + ".example",
        ".".join(["a" * 63] * 4),
        "x" * 256,
    ],
)
def test_invalid_hostnames(text: str) -> None:
    with pytest.raises(TargetSpecError):
        parse_target(text)


@pytest.mark.parametrize(
    "text",
    [
        "１２７.０.０.１",  # noqa: RUF001 - fullwidth digits for 127.0.0.1
        "127。0。0。1",  # ideographic full stops
        "127．0．0．1",  # noqa: RUF001 - fullwidth full stops
        "①②⑦.0.0.1",  # circled digits
        "0x",
        "0xdeadbeef",
        "0X7F.1",
        ".",
        "a..",
        "127.0.0.1:80",
        "127.0.0.1.",
    ],
)
def test_unicode_and_lookalike_numeric_forms_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError):
        parse_target(text)


def test_port_spec_length_boundary() -> None:
    at_limit = "80" + " " * 4094  # exactly 4096 characters
    assert len(at_limit) == 4096
    assert parse_ports(at_limit) == (80,)
    with pytest.raises(PortSpecError, match="too long"):
        parse_ports(at_limit + " ")


def test_port_spec_cap_counts_overlaps() -> None:
    assert len(parse_ports("1-1023,1024")) == 1024
    with pytest.raises(PortSpecError):
        parse_ports("1-1024,1")


def test_parse_timeout_rejects_bool() -> None:
    with pytest.raises(ConfigError):
        parse_timeout(True)


def test_parse_targets_accepts_exactly_max_targets() -> None:
    texts = [f"10.0.0.{n}" for n in range(1, MAX_TARGETS + 1)]
    assert len(parse_targets(texts)) == MAX_TARGETS


@pytest.mark.parametrize("text", ["fe80::1%eth0", "fe80::1%12", "fe80::1%"])
def test_zone_identifiers_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError, match="zone"):
        parse_target(text)


@pytest.mark.parametrize("text", ["10.0.0.0/8", "::/0", "127.0.0.1/32"])
def test_cidr_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError, match="CIDR"):
        parse_target(text)


@pytest.mark.parametrize("text", ["[::1]", "[::1", "::1]"])
def test_bracketed_ipv6_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError):
        parse_target(text)


@pytest.mark.parametrize("text", ["::g", "1::2::3", "12345::"])
def test_invalid_ipv6_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError, match="IPv6"):
        parse_target(text)


def test_target_must_be_string() -> None:
    with pytest.raises(TargetSpecError):
        parse_target(None)  # type: ignore[arg-type]


def test_hostname_length_limit() -> None:
    label = "a" * 63
    name = ".".join([label, label, label, "a" * 61])  # 253 characters
    assert parse_hostname(name) == name
    with pytest.raises(TargetSpecError):
        parse_hostname(name + "a")


def test_error_messages_are_ascii_and_bounded() -> None:
    with pytest.raises(TargetSpecError) as info:
        parse_target("é" * 100 + "_")
    message = str(info.value)
    assert message.isascii()
    assert len(message) < 200


@pytest.mark.parametrize(
    "text", ["printer", "server", "deadbeef", "wpad", "corp-fileserver", "printer."]
)
def test_single_label_hostnames_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError, match="single-label"):
        parse_target(text)


def test_parse_targets_dedupes_in_order() -> None:
    parsed = parse_targets(["localhost", "127.0.0.1", "localhost"])
    assert [label for label, _ in parsed] == ["localhost", "127.0.0.1"]


@pytest.mark.parametrize(
    ("texts", "labels"),
    [
        (["Example.TEST", "example.test.", "EXAMPLE.test"], ["Example.TEST"]),
        (["localhost", "LOCALHOST", "localhost."], ["localhost"]),
        (["::1", "0:0:0:0:0:0:0:1", "::0001"], ["::1"]),
        (["10.0.0.5", "::ffff:10.0.0.5"], ["10.0.0.5"]),
        (["FD00::1", "fd00:0::1", "fd00::2"], ["FD00::1", "fd00::2"]),
        (["bücher.example", "XN--BCHER-KVA.example"], ["bücher.example"]),
    ],
)
def test_parse_targets_dedupes_after_normalisation(texts: list[str], labels: list[str]) -> None:
    assert [label for label, _ in parse_targets(texts)] == labels


def test_parse_targets_rejects_empty_and_too_many() -> None:
    with pytest.raises(TargetSpecError):
        parse_targets([])
    with pytest.raises(TargetSpecError, match="too many"):
        parse_targets([f"10.0.0.{n}" for n in range(1, MAX_TARGETS + 2)])


def test_parse_targets_rejects_bare_string() -> None:
    with pytest.raises(TargetSpecError):
        parse_targets("localhost")


def test_parse_targets_validates_every_target() -> None:
    with pytest.raises(TargetSpecError):
        parse_targets(["localhost", "127.1"])
