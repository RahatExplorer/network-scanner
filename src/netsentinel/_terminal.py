"""Terminal capabilities for the startup logo. Private to NetSentinel.

Nothing here writes to a stream. The functions answer three questions for
the command line: is a stream an interactive terminal, which colours may be
used, and can ANSI escape sequences be used at all. On Windows the last one
means switching the console to virtual-terminal processing, and the caller
gets back a function that restores the console's original mode.

Every check fails safe: an error, an unknown answer or an unusual stream
means "not a terminal", "no colour" or "no ANSI", so anything decorative is
left out rather than risking escape sequences where they do not belong.
"""

import contextlib
import ctypes
import enum
import os
import shutil
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final, Protocol

# Windows console API values.
STD_ERROR_HANDLE: Final = -12
ENABLE_VIRTUAL_TERMINAL_PROCESSING: Final = 0x0004


class ColourMode(enum.Enum):
    """How many colours the terminal is assumed to show."""

    NONE = "none"
    BASIC = "basic"  # the 16 standard colours
    EXTENDED = "256"
    TRUECOLOR = "truecolor"


class Kernel32(Protocol):
    """The three Windows console functions used here (or a test fake)."""

    def GetStdHandle(self, std_handle: int, /) -> Any: ...

    def GetConsoleMode(self, handle: Any, mode: Any, /) -> Any: ...

    def SetConsoleMode(self, handle: Any, mode: int, /) -> Any: ...


def _nothing() -> None:
    """A restore function for when there is nothing to restore."""


def is_tty(stream: object) -> bool:
    """Whether ``stream`` is an interactive terminal.

    A stream without ``isatty``, one whose ``isatty`` raises, and one that
    answers anything but ``True`` all count as not interactive.
    """
    isatty = getattr(stream, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return isatty() is True
    except Exception:  # noqa: BLE001 - any failure means "not a terminal"
        return False


def can_encode(stream: object, text: str) -> bool:
    """Whether ``stream``'s encoding can write every character of ``text``.

    A stream without a usable ``encoding`` (``io.StringIO`` has none) or
    with an unknown one counts as unable, so the caller falls back to ASCII.
    """
    try:
        encoding = getattr(stream, "encoding", None)
    except Exception:  # noqa: BLE001 - a broken stream just gets the ASCII logo
        return False
    if not isinstance(encoding, str):
        return False
    try:
        text.encode(encoding)
    except (LookupError, UnicodeError):
        return False
    return True


def is_dumb(environ: Mapping[str, str]) -> bool:
    """``TERM=dumb``: the terminal understands no escape sequences at all."""
    return environ.get("TERM", "").strip().lower() == "dumb"


def colour_mode(environ: Mapping[str, str]) -> ColourMode:
    """The colours to use, from the environment alone.

    ``NO_COLOR`` set to anything but the empty string turns colour off
    (https://no-color.org). ``COLORTERM=truecolor`` or ``24bit``, or Windows
    Terminal (``WT_SESSION``), means 24-bit colour; a ``TERM`` naming
    ``256color`` means 256 colours; anything else gets the 16 basic colours.
    Whether escape sequences can be used at all is decided separately.
    """
    if environ.get("NO_COLOR", ""):
        return ColourMode.NONE
    if environ.get("COLORTERM", "").strip().lower() in {"truecolor", "24bit"}:
        return ColourMode.TRUECOLOR
    if environ.get("WT_SESSION", ""):
        return ColourMode.TRUECOLOR
    if "256color" in environ.get("TERM", "").lower():
        return ColourMode.EXTENDED
    return ColourMode.BASIC


def enable_ansi(kernel32: Kernel32 | None) -> Callable[[], None] | None:
    """Make sure ANSI escape sequences work on standard error.

    Returns a function that undoes any change, or ``None`` if ANSI cannot be
    used. ``kernel32`` is ``None`` outside Windows, where terminals handle
    ANSI themselves and nothing is changed. On Windows the console's mode is
    read, virtual-terminal processing is switched on if it is off, and the
    returned function switches it back. Any failure (standard error is not
    a console, an old console without the mode, an exception) means ``None``
    and leaves the console as it was.
    """
    if kernel32 is None:
        return _nothing
    try:
        handle = kernel32.GetStdHandle(STD_ERROR_HANDLE)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.pointer(mode)):
            return None
        original = mode.value
        if original & ENABLE_VIRTUAL_TERMINAL_PROCESSING:
            return _nothing
        if not kernel32.SetConsoleMode(handle, original | ENABLE_VIRTUAL_TERMINAL_PROCESSING):
            return None
    except Exception:  # noqa: BLE001 - any failure means "no ANSI"
        return None

    def restore() -> None:
        # Best effort: failing to restore the mode never fails the run.
        with contextlib.suppress(Exception):
            kernel32.SetConsoleMode(handle, original)

    return restore


def system_kernel32() -> Kernel32 | None:
    """The real Windows console functions; ``None`` outside Windows."""
    kernel32: Kernel32 | None = None
    if sys.platform == "win32":
        from ctypes import wintypes  # noqa: PLC0415 - Windows only

        dll = ctypes.WinDLL("kernel32", use_last_error=True)
        dll.GetStdHandle.argtypes = (wintypes.DWORD,)  # STD_ERROR_HANDLE (-12) as a DWORD
        dll.GetStdHandle.restype = wintypes.HANDLE  # a pointer-sized handle, not an int
        dll.GetConsoleMode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        dll.GetConsoleMode.restype = wintypes.BOOL
        dll.SetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
        dll.SetConsoleMode.restype = wintypes.BOOL
        kernel32 = dll
    return kernel32


# The only environment variables NetSentinel reads, all of them about how
# to show the startup logo. Nothing else in the package reads the
# environment, so no other setting can change what is scanned or reported.
# (The standard library's shutil.get_terminal_size, used for the logo's
# size below, also honours COLUMNS and LINES; that too only sizes the logo.)
ENVIRONMENT_VARIABLES: Final = ("NO_COLOR", "TERM", "COLORTERM", "WT_SESSION")


def _terminal_environ() -> dict[str, str]:
    """The terminal-related environment variables, and nothing else."""
    return {name: os.environ[name] for name in ENVIRONMENT_VARIABLES if name in os.environ}


def _terminal_size() -> tuple[int, int]:
    size = shutil.get_terminal_size()
    return size.columns, size.lines


@dataclass(frozen=True, slots=True)
class TerminalDeps:
    """Replaceable terminal access for the command line. ``None`` means the real one.

    ``environ`` is read for ``NO_COLOR``, ``TERM``, ``COLORTERM`` and
    ``WT_SESSION``; ``sleep`` paces the startup animation; ``kernel32``
    returns the Windows console functions (or ``None`` outside Windows);
    ``size`` returns the terminal's columns and lines.
    """

    environ: Mapping[str, str] | None = None
    sleep: Callable[[float], None] | None = None
    kernel32: Callable[[], Kernel32 | None] | None = None
    size: Callable[[], tuple[int, int]] | None = None

    def get_environ(self) -> Mapping[str, str]:
        return self.environ if self.environ is not None else _terminal_environ()

    def get_sleep(self) -> Callable[[float], None]:
        return self.sleep if self.sleep is not None else time.sleep

    def get_kernel32(self) -> Kernel32 | None:
        return (self.kernel32 if self.kernel32 is not None else system_kernel32)()

    def get_size(self) -> tuple[int, int]:
        return (self.size if self.size is not None else _terminal_size)()
