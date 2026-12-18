import dataclasses
import math
import socket

import pytest

from netsentinel import config
from netsentinel.config import ScanConfig, check_seconds
from netsentinel.errors import ConfigError


def test_defaults() -> None:
    cfg = ScanConfig()
    assert cfg.timeout == 3.0
    assert cfg.dns_timeout == 5.0
    assert cfg.allow_public is False
    assert cfg.family is None


def test_approved_limits() -> None:
    assert config.DEFAULT_TIMEOUT == 3.0
    assert config.MIN_TIMEOUT == 0.05
    assert config.MAX_TIMEOUT == 30.0
    assert config.DEFAULT_DNS_TIMEOUT == 5.0
    assert config.MIN_DNS_TIMEOUT == 0.05
    assert config.MAX_DNS_TIMEOUT == 30.0
    assert config.MIN_PORT == 1
    assert config.MAX_PORT == 65535
    assert config.MAX_PORTS == 1024
    assert config.MAX_PORT_SPEC_LENGTH == 4096
    assert config.MAX_TARGETS == 64
    assert config.MAX_TARGET_LENGTH == 255
    assert config.MAX_TOTAL_PROBES == 1024
    assert config.MAX_CONCURRENT_DNS_LOOKUPS == 8
    assert config.MAX_DNS_ENTRIES == 4096
    assert config.REPORTS_DIR == "reports"


def test_huge_integer_timeout_is_config_error() -> None:
    with pytest.raises(ConfigError):
        check_seconds(10**400, name="timeout", minimum=0.05, maximum=30)


@pytest.mark.parametrize("value", [0.05, 1, 2.0, 30, 30.0])
def test_timeout_bounds_are_inclusive(value: float) -> None:
    assert ScanConfig(timeout=value).timeout == float(value)


@pytest.mark.parametrize("value", [0, 0.049, -1, 30.0001, 1e9, math.nan, math.inf, -math.inf])
def test_timeout_out_of_range_or_not_finite(value: float) -> None:
    with pytest.raises(ConfigError):
        ScanConfig(timeout=value)


@pytest.mark.parametrize("value", [True, False, "2", None, [2]])
def test_timeout_wrong_type(value: object) -> None:
    with pytest.raises(ConfigError):
        ScanConfig(timeout=value)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [0.0, 31, math.nan])
def test_dns_timeout_validated(value: float) -> None:
    with pytest.raises(ConfigError):
        ScanConfig(dns_timeout=value)


def test_int_timeout_normalized_to_float() -> None:
    cfg = ScanConfig(timeout=3, dns_timeout=4)
    assert isinstance(cfg.timeout, float)
    assert isinstance(cfg.dns_timeout, float)


@pytest.mark.parametrize("family", [None, socket.AF_INET, socket.AF_INET6])
def test_supported_families(family: int | None) -> None:
    assert ScanConfig(family=family).family == family


def test_unsupported_family() -> None:
    with pytest.raises(ConfigError):
        ScanConfig(family=12345)


def test_allow_public_must_be_bool() -> None:
    with pytest.raises(ConfigError):
        ScanConfig(allow_public="yes")  # type: ignore[arg-type]


def test_config_is_frozen() -> None:
    cfg = ScanConfig()
    with pytest.raises(dataclasses.FrozenInstanceError):
        cfg.allow_public = True  # type: ignore[misc]


def test_check_seconds_message_names_field() -> None:
    with pytest.raises(ConfigError, match="widget"):
        check_seconds(99, name="widget", minimum=0, maximum=1)


def test_banner_collection_is_off_by_default_and_must_be_bool() -> None:
    assert ScanConfig().banner is False
    assert ScanConfig(banner=True).banner is True
    for value in ("yes", 1, None):
        with pytest.raises(ConfigError, match="banner must be a boolean"):
            ScanConfig(banner=value)  # type: ignore[arg-type]


def test_banner_limits() -> None:
    assert config.BANNER_MAX_BYTES == 1024
    assert config.BANNER_READ_SECONDS == 2.0
    assert config.MAX_TOTAL_PROBES == 1024
