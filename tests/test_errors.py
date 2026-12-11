import pytest

from netsentinel import errors


@pytest.mark.parametrize(
    "cls",
    [
        errors.ValidationError,
        errors.PortSpecError,
        errors.TargetSpecError,
        errors.ConfigError,
        errors.ResolutionError,
        errors.ResolutionTimeout,
        errors.ResolutionCapacityError,
        errors.NoResolvableTargets,
        errors.SafetyViolation,
        errors.ReportError,
    ],
)
def test_every_error_derives_from_base(cls: type[Exception]) -> None:
    assert issubclass(cls, errors.NetSentinelError)


@pytest.mark.parametrize(
    "cls", [errors.PortSpecError, errors.TargetSpecError, errors.ConfigError]
)
def test_input_errors_are_validation_and_value_errors(cls: type[Exception]) -> None:
    assert issubclass(cls, errors.ValidationError)
    assert issubclass(cls, ValueError)


def test_no_error_is_an_oserror() -> None:
    for name in dir(errors):
        obj = getattr(errors, name)
        if isinstance(obj, type) and issubclass(obj, Exception):
            assert not issubclass(obj, OSError), name


def test_resolution_timeout_is_resolution_error() -> None:
    assert issubclass(errors.ResolutionTimeout, errors.ResolutionError)
    assert issubclass(errors.ResolutionCapacityError, errors.ResolutionError)
    assert not issubclass(errors.ResolutionCapacityError, errors.ResolutionTimeout)


def test_resolution_error_keeps_host_and_cause() -> None:
    cause = OSError("boom")
    exc = errors.ResolutionError("example.test", "could not resolve", cause=cause)
    assert exc.host == "example.test"
    assert exc.cause is cause
    assert str(exc) == "could not resolve"


def test_safety_violation_keeps_reason_and_address() -> None:
    exc = errors.SafetyViolation("refused", reason_code="public", address="8.8.8.8")
    assert exc.reason_code == "public"
    assert exc.address == "8.8.8.8"
    assert str(exc) == "refused"


def test_no_resolvable_targets_lists_failures() -> None:
    failures = (
        errors.ResolutionError("a.test", "could not resolve a.test"),
        errors.ResolutionTimeout("b.test", "timed out b.test"),
    )
    exc = errors.NoResolvableTargets(failures)
    assert exc.failures == failures
    assert "a.test" in str(exc)
    assert "b.test" in str(exc)


def test_keyboard_interrupt_is_not_part_of_hierarchy() -> None:
    assert not issubclass(KeyboardInterrupt, errors.NetSentinelError)
