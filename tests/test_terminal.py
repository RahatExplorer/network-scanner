"""Terminal capability checks (``_terminal``). No real console mode is changed."""

import ctypes
import io
import os
import shutil
import sys
import time
from typing import Any

import pytest

from netsentinel import _terminal
from netsentinel._terminal import (
    ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    STD_ERROR_HANDLE,
    ColourMode,
    TerminalDeps,
    can_encode,
    colour_mode,
    enable_ansi,
    is_dumb,
    is_tty,
)

VT = ENABLE_VIRTUAL_TERMINAL_PROCESSING


class _Stream:
    def __init__(self, answer: object) -> None:
        self.answer = answer

    def isatty(self) -> object:
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (True, True),
        (False, False),
        (1, False),  # only a real True counts
        ("yes", False),
        (None, False),
        (OSError("closed"), False),
        (ValueError("I/O operation on closed file"), False),
        (RuntimeError("odd stream"), False),
    ],
    ids=["true", "false", "one", "string", "none", "oserror", "valueerror", "runtimeerror"],
)
def test_is_tty(answer: object, expected: bool) -> None:
    assert is_tty(_Stream(answer)) is expected


def test_a_stream_without_a_callable_isatty_is_not_a_terminal() -> None:
    class NotCallable:
        isatty = True

    assert is_tty(object()) is False
    assert is_tty(NotCallable()) is False


class _Encoded:
    def __init__(self, encoding: object) -> None:
        self.encoding = encoding


ART = "\u2588\u2580\u2584\u2554\u2550\u2591"  # a sample of the logo's characters


@pytest.mark.parametrize(
    ("encoding", "expected"),
    [
        ("utf-8", True),
        ("UTF-8", True),
        ("utf-16", True),
        ("cp437", True),  # the classic console code page has every one
        ("cp1252", False),
        ("ascii", False),
        ("no-such-codec", False),
        (None, False),  # io.StringIO
        (42, False),
    ],
)
def test_can_encode(encoding: object, expected: bool) -> None:
    assert can_encode(_Encoded(encoding), ART) is expected


def test_can_encode_a_stream_whose_encoding_fails() -> None:
    class _Broken:
        @property
        def encoding(self) -> str:
            raise OSError("detached")

    assert can_encode(_Broken(), ART) is False


def test_can_encode_without_an_encoding_attribute() -> None:
    assert can_encode(object(), ART) is False
    assert can_encode(io.StringIO(), ART) is False


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({}, False),
        ({"TERM": "dumb"}, True),
        ({"TERM": " DUMB "}, True),
        ({"TERM": "xterm-256color"}, False),
        ({"TERM": ""}, False),
    ],
)
def test_is_dumb(environ: dict[str, str], expected: bool) -> None:
    assert is_dumb(environ) is expected


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({}, ColourMode.BASIC),
        ({"NO_COLOR": "1"}, ColourMode.NONE),
        ({"NO_COLOR": "0"}, ColourMode.NONE),  # any non-empty value
        ({"NO_COLOR": ""}, ColourMode.BASIC),  # empty means unset
        ({"NO_COLOR": "1", "COLORTERM": "truecolor"}, ColourMode.NONE),
        ({"COLORTERM": "truecolor"}, ColourMode.TRUECOLOR),
        ({"COLORTERM": " 24BIT "}, ColourMode.TRUECOLOR),
        ({"COLORTERM": "yes"}, ColourMode.BASIC),
        ({"WT_SESSION": "4f6c"}, ColourMode.TRUECOLOR),
        ({"WT_SESSION": ""}, ColourMode.BASIC),
        ({"TERM": "xterm-256color"}, ColourMode.EXTENDED),
        ({"TERM": "XTERM-256COLOR"}, ColourMode.EXTENDED),
        ({"TERM": "xterm"}, ColourMode.BASIC),
    ],
)
def test_colour_mode(environ: dict[str, str], expected: ColourMode) -> None:
    assert colour_mode(environ) is expected


class FakeKernel32:
    """The Windows console functions, with a console mode held in memory."""

    def __init__(
        self,
        mode: int = 0x3,
        *,
        get_ok: bool = True,
        set_ok: bool = True,
        raise_in: str | None = None,
        restore_raises: bool = False,
    ) -> None:
        self.mode = mode
        self.get_ok = get_ok
        self.set_ok = set_ok
        self.raise_in = raise_in
        self.restore_raises = restore_raises
        self.calls: list[tuple[str, Any]] = []

    def _maybe_raise(self, name: str) -> None:
        if self.raise_in == name:
            raise OSError(f"{name} failed")

    def GetStdHandle(self, std_handle: int, /) -> Any:
        self.calls.append(("GetStdHandle", std_handle))
        self._maybe_raise("GetStdHandle")
        return 0x1234

    def GetConsoleMode(self, handle: Any, mode: Any, /) -> Any:
        self.calls.append(("GetConsoleMode", handle))
        self._maybe_raise("GetConsoleMode")
        if not self.get_ok:
            return 0
        mode.contents.value = self.mode
        return 1

    def SetConsoleMode(self, handle: Any, mode: int, /) -> Any:
        self.calls.append(("SetConsoleMode", mode))
        self._maybe_raise("SetConsoleMode")
        if self.restore_raises and mode & VT == 0:
            raise OSError("restore failed")
        if not self.set_ok:
            return 0
        self.mode = mode
        return 1


def test_without_windows_console_functions_ansi_needs_no_change() -> None:
    restore = enable_ansi(None)
    assert restore is not None
    restore()  # nothing to undo


def test_virtual_terminal_processing_is_switched_on_then_restored() -> None:
    console = FakeKernel32(mode=0x3)
    restore = enable_ansi(console)
    assert restore is not None
    assert console.mode == 0x3 | VT
    assert console.calls == [
        ("GetStdHandle", STD_ERROR_HANDLE),
        ("GetConsoleMode", 0x1234),
        ("SetConsoleMode", 0x3 | VT),
    ]
    restore()
    assert console.mode == 0x3
    assert console.calls[-1] == ("SetConsoleMode", 0x3)


def test_a_console_already_in_ansi_mode_is_left_alone() -> None:
    console = FakeKernel32(mode=0x3 | VT)
    restore = enable_ansi(console)
    assert restore is not None
    restore()
    assert console.mode == 0x3 | VT
    assert [name for name, _ in console.calls] == ["GetStdHandle", "GetConsoleMode"]


def test_no_console_means_no_ansi() -> None:
    console = FakeKernel32(get_ok=False)  # standard error is a pipe or file
    assert enable_ansi(console) is None
    assert [name for name, _ in console.calls] == ["GetStdHandle", "GetConsoleMode"]


def test_a_console_without_ansi_support_means_no_ansi() -> None:
    console = FakeKernel32(mode=0x3, set_ok=False)
    assert enable_ansi(console) is None
    assert console.mode == 0x3


@pytest.mark.parametrize("name", ["GetStdHandle", "GetConsoleMode", "SetConsoleMode"])
def test_an_exception_from_the_console_means_no_ansi(name: str) -> None:
    console = FakeKernel32(mode=0x3, raise_in=name)
    assert enable_ansi(console) is None
    assert console.mode == 0x3


def test_a_failing_restore_never_raises() -> None:
    console = FakeKernel32(mode=0x3, restore_raises=True)
    restore = enable_ansi(console)
    assert restore is not None
    restore()  # the error is swallowed
    assert console.calls[-1] == ("SetConsoleMode", 0x3)


def test_the_real_mode_buffer_is_a_dword() -> None:
    seen: list[object] = []

    class Recording(FakeKernel32):
        def GetConsoleMode(self, handle: Any, mode: Any, /) -> Any:
            seen.append(mode)
            return super().GetConsoleMode(handle, mode)

    enable_ansi(Recording())
    (pointer,) = seen
    assert isinstance(pointer, ctypes.POINTER(ctypes.c_uint32))


def test_system_kernel32_is_none_outside_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    assert _terminal.system_kernel32() is None


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows console API")
def test_system_kernel32_declares_the_console_functions() -> None:
    from ctypes import wintypes

    kernel32: Any = _terminal.system_kernel32()
    assert kernel32 is not None
    assert kernel32.GetStdHandle.argtypes == (wintypes.DWORD,)
    assert kernel32.GetStdHandle.restype is wintypes.HANDLE
    assert kernel32.GetConsoleMode.argtypes == (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    assert kernel32.GetConsoleMode.restype is wintypes.BOOL
    assert kernel32.SetConsoleMode.restype is wintypes.BOOL
    assert kernel32.SetConsoleMode.argtypes == (wintypes.HANDLE, wintypes.DWORD)


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows console API")
def test_the_real_get_std_handle_accepts_std_error_handle() -> None:
    # Read-only: asks for the standard error handle; no console mode is changed.
    kernel32: Any = _terminal.system_kernel32()
    handle = kernel32.GetStdHandle(STD_ERROR_HANDLE)  # no ctypes.ArgumentError for -12
    assert handle is None or isinstance(handle, int)


def test_only_the_terminal_variables_are_read(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _terminal.ENVIRONMENT_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setenv("NETSENTINEL_SECRET", "not for us")
    assert _terminal._terminal_environ() == {"NO_COLOR": "1", "TERM": "xterm"}
    assert TerminalDeps().get_environ() == {"NO_COLOR": "1", "TERM": "xterm"}


def test_terminal_deps_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel = FakeKernel32()
    monkeypatch.setattr(_terminal, "system_kernel32", lambda: sentinel)
    monkeypatch.setattr(shutil, "get_terminal_size", lambda: os.terminal_size((91, 33)))
    deps = TerminalDeps()
    assert deps.get_sleep() is time.sleep
    assert deps.get_kernel32() is sentinel
    assert deps.get_size() == (91, 33)


def test_terminal_deps_overrides() -> None:
    console = FakeKernel32()
    sleeps: list[float] = []
    deps = TerminalDeps(
        environ={"TERM": "dumb"},
        sleep=sleeps.append,
        kernel32=lambda: console,
        size=lambda: (50, 10),
    )
    assert deps.get_environ() == {"TERM": "dumb"}
    deps.get_sleep()(0.5)
    assert sleeps == [0.5]
    assert deps.get_kernel32() is console
    assert deps.get_size() == (50, 10)
