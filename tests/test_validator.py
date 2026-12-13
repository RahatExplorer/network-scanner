import ipaddress
import math
from typing import Any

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


@pytest.mark.parametrize("text", ["10.0.0.0/8", "::/0"])
def test_oversized_cidr_rejected(text: str) -> None:
    # Phase 3 P1.1: CIDR ranges are accepted, but only up to /22 (IPv4) and
    # /118 (IPv6); these are still refused.
    with pytest.raises(TargetSpecError, match=r"CIDR range .* is too large"):
        parse_target(text)


def test_single_host_cidr_accepted() -> None:
    assert parse_target("127.0.0.1/32") == ipaddress.IPv4Network("127.0.0.1/32")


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


# --- Phase 2: stricter port, timeout and target input ----------------------


@pytest.mark.parametrize("value", ["00", "01", "080", "0080", "065535", "00001"])
def test_port_with_leading_zeros_rejected(value: str) -> None:
    with pytest.raises(PortSpecError, match="leading zeros"):
        parse_port(value)


@pytest.mark.parametrize("spec", ["080", "80,081", "080-090", "80-090", " 08 "])
def test_port_spec_with_leading_zeros_rejected(spec: str) -> None:
    with pytest.raises(PortSpecError, match="leading zeros"):
        parse_ports(spec)


def test_zero_port_still_reported_as_out_of_range() -> None:
    with pytest.raises(PortSpecError, match="out of range"):
        parse_port("0")


@pytest.mark.parametrize("value", ["65536", "100000", "9" * 4000])
def test_long_port_numbers_reported_as_out_of_range(value: str) -> None:
    with pytest.raises(PortSpecError, match="out of range"):
        parse_port(value)


@pytest.mark.parametrize(
    "spec",
    [
        "80\t",
        "\t80",
        "22,\t80",
        "80\n",
        "80\r",
        "80\x0b",
        "80\x0c",
        "80\x1c",  # str.strip() removes the ASCII separators \x1c-\x1f
        "80\x1f",
        "80\x85",
        "80\xa0",
        "80\u2028",
        "80\u3000",
        "80\x00",
        "80\x1b[31m",
        "80;81",
        "80 81\x7f",
    ],
)
def test_port_spec_with_control_or_foreign_characters_rejected(spec: str) -> None:
    with pytest.raises(PortSpecError, match="invalid character"):
        parse_ports(spec)


@pytest.mark.parametrize("value", ["1_0", "0_5", "1_0.5", "2.5_0", "1e0_1", "_5", "5_"])
def test_timeout_with_underscore_separators_rejected(value: str) -> None:
    with pytest.raises(ConfigError):
        parse_timeout(value)


def test_dns_timeout_with_underscore_separators_rejected() -> None:
    with pytest.raises(ConfigError):
        parse_dns_timeout("1_5")


@pytest.mark.parametrize("value", ["2", " 2.5 ", "0.05", "30", "30.0", "007", "  3  "])
def test_plain_timeouts_still_accepted(value: str) -> None:
    assert parse_timeout(value) == float(value)


@pytest.mark.parametrize(
    "value",
    ["1e1", "1E1", "5e-1", "+2", "-2", "+0.5", ".5", "5.", "2.5.1", "0x2", "inf", "NaN", "2s"],
)
def test_timeout_signs_exponents_and_other_forms_rejected(value: str) -> None:
    with pytest.raises(ConfigError, match="number of seconds"):
        parse_timeout(value)


@pytest.mark.parametrize(
    "value",
    [
        "\t2",
        "2\t",
        "2\n",
        "\r2",
        "2\x0b",
        "2\x0c",
        "\x1c2",  # str.strip() would remove \x1c-\x1f
        "2\x1f",
        "2\x85",
        "\xa02",
        "2\u2003",
        "\u30002",
        "2\u2028",
        "2\x00",
        " \t 2",
    ],
)
def test_timeout_with_control_or_non_ascii_whitespace_rejected(value: str) -> None:
    with pytest.raises(ConfigError, match="number of seconds"):
        parse_timeout(value)
    with pytest.raises(ConfigError, match="number of seconds"):
        parse_dns_timeout(value)


@pytest.mark.parametrize(
    "texts",
    [b"10.0.0.1", bytearray(b"10.0.0.1"), memoryview(b"10.0.0.1"), b"", bytearray()],
)
def test_parse_targets_rejects_bytes_like_containers(texts: Any) -> None:
    with pytest.raises(TargetSpecError, match="sequence of strings"):
        parse_targets(texts)


@pytest.mark.parametrize(
    "item", [b"10.0.0.1", bytearray(b"localhost"), b"\x7f\x00\x00\x01", memoryview(b"a.test")]
)
def test_bytes_like_targets_rejected(item: Any) -> None:
    with pytest.raises(TargetSpecError, match="must be a string"):
        parse_target(item)
    with pytest.raises(TargetSpecError, match="must be a string"):
        parse_targets([item])


@pytest.mark.parametrize("value", [b"host.example", bytearray(b"host.example"), None, 5])
def test_parse_hostname_requires_a_string(value: Any) -> None:
    with pytest.raises(TargetSpecError, match="must be a string"):
        parse_hostname(value)


# --- Phase 2 audit: direct parse_hostname calls and IDNA edge cases ---------


@pytest.mark.parametrize(
    "text",
    [
        "a" * 256,
        "a." * 128,
        "\xe9" * 300,
        "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 62 + ".e",  # 254 after IDNA
    ],
)
def test_overlong_hostnames_rejected_directly(text: str) -> None:
    with pytest.raises(TargetSpecError, match="longer than"):
        parse_hostname(text)


@pytest.mark.parametrize(
    "text",
    [
        " host.example",
        "host.example ",
        "host .example",
        "host\t.example",
        "host.example\n",
        "host\xa0.example",
        "host\u3000example.test",
        "exa\xadmple.com",  # soft hyphen: IDNA 2003 would delete it silently
        "exa\u200bmple.com",  # zero-width space: likewise
        "a\u200db.example",  # zero-width joiner
        "\ufeffhost.example",  # byte order mark
        "host\u202e.example",  # right-to-left override
        "host\x00.example",
        "host\x7f.example",
    ],
)
def test_whitespace_and_invisible_characters_rejected_directly(text: str) -> None:
    with pytest.raises(TargetSpecError, match="whitespace or invisible"):
        parse_hostname(text)


@pytest.mark.parametrize(
    "text",
    [
        "xn--zz.example",  # incomplete Punycode
        "xn--a.example",  # invalid Punycode
        "xn--zca.example",  # decodes to "\xdf", which IDNA 2003 maps to "ss"
        "XN--ZZ.example",
        "host.xn--zz",
        "ok.xn--bcher-kva.xn--zz.example",
    ],
)
def test_malformed_a_labels_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError, match="IDNA"):
        parse_hostname(text)


@pytest.mark.parametrize(
    "text", ["xn--.example", "xn---.example", "xn--a-.example", "xn--abc-.example"]
)
def test_empty_or_invalid_a_labels_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError):
        parse_hostname(text)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("XN--BCHER-KVA.Example", "xn--bcher-kva.example"),
        ("b\xfccher.example", "xn--bcher-kva.example"),
        ("B\xdcCHER.example", "xn--bcher-kva.example"),
        ("b\xfccher.example.", "xn--bcher-kva.example."),
        ("xn--55qx5d.example", "xn--55qx5d.example"),
        ("stra\xdfe.example", "strasse.example"),  # IDNA 2003 maps \xdf to "ss"
        ("a\u3002b.example", "a.b.example"),  # ideographic full stop separates labels
        ("ab--cd.example", "ab--cd.example"),  # "--" outside "xn--" is plain LDH
    ],
)
def test_valid_idna_names(text: str, expected: str) -> None:
    assert parse_hostname(text) == expected


@pytest.mark.parametrize("text", ["\xe9" * 60 + ".example", "\U0001f600" * 60 + ".example"])
def test_labels_too_long_after_idna_rejected(text: str) -> None:
    with pytest.raises(TargetSpecError):
        parse_hostname(text)


def test_parse_target_and_parse_hostname_agree_on_invisible_characters() -> None:
    for text in ["exa\xadmple.com", "exa\u200bmple.com"]:
        with pytest.raises(TargetSpecError):
            parse_target(text)
        with pytest.raises(TargetSpecError):
            parse_hostname(text)


# --- Phase 2 round 2: RFC 3454 table B.1 characters --------------------------


@pytest.mark.parametrize(
    "char",
    [
        "\u034f",
        "\u180b",
        "\u180c",
        "\u180d",
        "\ufe0f",
        "\ufe00",
        "\u1806",
        "\u00ad",
        "\u200b",
        "\u2060",
    ],
)
def test_characters_idna_maps_to_nothing_rejected(char: str) -> None:
    """IDNA 2003 deletes these silently, so the name would change unseen."""
    text = f"exa{char}mple.com"
    assert text.encode("idna") == b"example.com"  # what would otherwise happen
    with pytest.raises(TargetSpecError, match="whitespace or invisible"):
        parse_hostname(text)
    with pytest.raises(TargetSpecError):
        parse_target(text)


@pytest.mark.parametrize("char", ["\u034f", "\u180b", "\u180c", "\u180d", "\ufe0f"])
def test_printable_table_b1_characters_rejected_in_any_position(char: str) -> None:
    for text in [f"{char}host.example", f"host.example{char}", f"ho{char}st.exa{char}mple"]:
        with pytest.raises(TargetSpecError, match="whitespace or invisible"):
            parse_hostname(text)


def test_ordinary_combining_marks_still_accepted() -> None:
    # U+0301 (combining acute) is not in table B.1; IDNA 2003 normalises it.
    assert parse_hostname("e\u0301xample.com") == parse_hostname("\u00e9xample.com")
