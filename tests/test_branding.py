"""The startup logo and its animation (``_branding``), with fake streams and sleep."""

import io
import re

import pytest

from netsentinel._branding import (
    CLEAR_LINE,
    FRAME_SECONDS,
    GAP,
    HIDE_CURSOR,
    PALETTES,
    REMINDER,
    RESET,
    SHIELD,
    SHIELD_MASK,
    SHIELD_WIDTH,
    SHOW_CURSOR,
    SIDE_BY_SIDE_COLUMNS,
    WORDMARK,
    Style,
    logo_frames,
    play,
    show,
    static_logo,
)
from netsentinel._terminal import ColourMode

SGR = re.compile(r"\x1b\[([0-9;]*)m")
ANY_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

WIDE = 100
NARROW = 50

EXPECTED_WIDE = (
    ".=============.\n"
    "|  .-------.  |\n"
    "| /  |\\  |  \\ |     N E T S E N T I N E L\n"
    "| |--| \\ |--| |     ---------------------\n"
    "| \\  |  \\|  / |     v9.8.7  TCP connect scanner\n"
    "|  '-------'  |\n"
    " \\           /      Only scan systems you are authorized to test.\n"
    "  '.       .'\n"
    "    '-._.-'\n"
    "\n"
)
EXPECTED_NARROW = (
    ".=============.\n"
    "|  .-------.  |\n"
    "| /  |\\  |  \\ |\n"
    "| |--| \\ |--| |\n"
    "| \\  |  \\|  / |\n"
    "|  '-------'  |\n"
    " \\           /\n"
    "  '.       .'\n"
    "    '-._.-'\n"
    "\n"
    "N E T S E N T I N E L\n"
    "---------------------\n"
    "v9.8.7  TCP connect scanner\n"
    "\n"
    "Only scan systems you are authorized to test.\n"
    "\n"
)


def _plain(text: str) -> str:
    return SGR.sub("", text)


# --- the art ------------------------------------------------------------------


def test_shield_art_and_mask_match() -> None:
    assert len(SHIELD) == len(SHIELD_MASK)
    for art, mask in zip(SHIELD, SHIELD_MASK, strict=True):
        assert len(art) == len(mask)
        assert [char != " " for char in art] == [role != " " for role in mask]
        assert set(mask) <= {" ", "o", "r", "n"}


def test_layout_constants_match_the_art() -> None:
    assert max(len(row) for row in SHIELD) == SHIELD_WIDTH
    assert SHIELD_WIDTH + GAP + len(REMINDER) + 1 == SIDE_BY_SIDE_COLUMNS
    assert len(WORDMARK) == 21


def test_the_logo_is_printable_ascii() -> None:
    for mode in ColourMode:
        for frame in logo_frames("0.1.0", mode, WIDE):
            for line in frame:
                assert line.isascii()
                assert all(char.isprintable() or char == "\x1b" for char in line)


@pytest.mark.parametrize(
    ("columns", "expected"), [(WIDE, EXPECTED_WIDE), (NARROW, EXPECTED_NARROW)]
)
def test_static_logo_without_colour(columns: int, expected: str) -> None:
    text = static_logo(logo_frames("9.8.7", ColourMode.NONE, columns))
    assert text == expected
    assert "\x1b" not in text


def test_side_by_side_needs_the_full_width() -> None:
    assert static_logo(logo_frames("9.8.7", ColourMode.NONE, SIDE_BY_SIDE_COLUMNS)) == (
        EXPECTED_WIDE
    )
    assert static_logo(logo_frames("9.8.7", ColourMode.NONE, SIDE_BY_SIDE_COLUMNS - 1)) == (
        EXPECTED_NARROW
    )
    widest = max(len(line) for line in EXPECTED_WIDE.splitlines())
    assert widest < SIDE_BY_SIDE_COLUMNS


# --- the frames ---------------------------------------------------------------


@pytest.mark.parametrize("columns", [WIDE, NARROW])
def test_every_frame_has_the_same_height(columns: int) -> None:
    frames = logo_frames("0.1.0", ColourMode.TRUECOLOR, columns)
    assert len(frames) == 11
    assert len({len(frame) for frame in frames}) == 1


def test_the_reveal_order() -> None:
    frames = ["\n".join(frame) for frame in logo_frames("0.1.0", ColourMode.NONE, WIDE)]
    # 1. the outline draws itself from the top: more rows each frame
    outline_rows = [sum(1 for line in frame.split("\n") if line) for frame in frames[:4]]
    assert outline_rows == [3, 5, 7, 9]
    assert all("-------" not in frame for frame in frames[:4])  # no ring yet
    # 2. the ring, then the N
    assert "| |--     --| |" in frames[4]
    assert "|\\" not in frames[4]
    assert all("|\\  |" in frame for frame in frames[5:])
    # 3. the scanline reveals the wordmark
    assert all("N E T" not in frame for frame in frames[:7])
    assert WORDMARK[:7] + "_" in frames[7]
    assert WORDMARK[:14] + "_" in frames[8]
    assert WORDMARK in frames[9]
    assert WORDMARK + "_" not in frames[9]  # the scanline is gone
    # 4. the version and the reminder come last
    assert all(REMINDER not in frame for frame in frames[:10])
    assert REMINDER in frames[10]
    assert "v0.1.0" in frames[10]


def test_the_last_frame_is_the_static_logo() -> None:
    frames = logo_frames("0.1.0", ColourMode.EXTENDED, WIDE)
    assert static_logo(frames) == "\n".join(frames[-1]) + "\n\n"


@pytest.mark.parametrize("mode", list(ColourMode))
@pytest.mark.parametrize("columns", [WIDE, NARROW])
def test_colour_changes_nothing_but_colour(mode: ColourMode, columns: int) -> None:
    plain = logo_frames("0.1.0", ColourMode.NONE, columns)
    coloured = logo_frames("0.1.0", mode, columns)
    assert [[_plain(line) for line in frame] for frame in coloured] == [
        list(frame) for frame in plain
    ]


@pytest.mark.parametrize(
    ("mode", "violet", "purple"),
    [
        (ColourMode.TRUECOLOR, "38;2;139;92;246", "1;38;2;168;85;247"),
        (ColourMode.EXTENDED, "38;5;99", "1;38;5;135"),
        (ColourMode.BASIC, "35", "1;95"),
    ],
)
def test_the_palette(mode: ColourMode, violet: str, purple: str) -> None:
    text = "\n".join(logo_frames("0.1.0", mode, WIDE)[-1])
    codes = set(SGR.findall(text))
    assert violet in codes  # the shield outline
    assert purple in codes  # the N
    assert "1" in codes  # the bold wordmark


@pytest.mark.parametrize("mode", list(ColourMode))
def test_no_background_colour_and_every_colour_is_reset(mode: ColourMode) -> None:
    for frame in logo_frames("0.1.0", mode, WIDE):
        for line in frame:
            params = SGR.findall(line)
            for param in params:
                numbers = [int(part) for part in param.split(";") if part]
                assert not any(40 <= n <= 49 or 100 <= n <= 107 for n in numbers[:1])
                assert "48;" not in param
            # every colour is switched off again before the line ends
            last_colour = max(
                (m.start() for m in SGR.finditer(line) if m.group(1) != "0"), default=-1
            )
            assert line.rfind(RESET) > last_colour or last_colour == -1
            assert line.count(RESET) * 2 == len(params)


def test_no_colour_mode_has_no_escapes() -> None:
    for frame in logo_frames("0.1.0", ColourMode.NONE, WIDE):
        assert not any("\x1b" in line for line in frame)


def test_the_n_fades_in() -> None:
    frames = logo_frames("0.1.0", ColourMode.TRUECOLOR, WIDE)
    dim = PALETTES[ColourMode.TRUECOLOR][Style.N_DIM]
    bright = PALETTES[ColourMode.TRUECOLOR][Style.N]
    assert f"\x1b[{dim}m|\\" in "".join(frames[5])
    assert f"\x1b[{bright}m|\\" in "".join(frames[6])


def test_the_scanline_has_its_own_colour() -> None:
    frames = logo_frames("0.1.0", ColourMode.TRUECOLOR, WIDE)
    scan = PALETTES[ColourMode.TRUECOLOR][Style.SCAN]
    assert f"\x1b[{scan}m_{RESET}" in "".join(frames[7])


# --- drawing --------------------------------------------------------------------


class _Recorder(io.StringIO):
    def __init__(self, fail_on: set[int] | None = None, exc: Exception | None = None) -> None:
        super().__init__()
        self.writes: list[str] = []
        self.flushes = 0
        self.fail_on = fail_on or set()
        self.exc = exc or OSError("broken pipe")

    def write(self, text: str) -> int:
        number = len(self.writes)
        self.writes.append(text)
        if number in self.fail_on:
            raise self.exc
        return super().write(text)

    def flush(self) -> None:
        self.flushes += 1


def test_the_animation_draws_every_frame_in_place() -> None:
    frames = logo_frames("0.1.0", ColourMode.BASIC, WIDE)
    stream = _Recorder()
    sleeps: list[float] = []
    assert play(stream, frames, sleeps.append) is True
    assert sleeps == [FRAME_SECONDS] * (len(frames) - 1)
    assert len(stream.writes) == len(frames) + 1  # one write per frame, then the cursor
    assert stream.flushes == len(stream.writes)
    first, *redraws, last = stream.writes
    assert first == HIDE_CURSOR + "".join(f"{line}\n" for line in frames[0])
    for text, frame in zip(redraws, frames[1:], strict=True):
        assert text == "\x1b[9F" + "".join(f"{CLEAR_LINE}{line}\n" for line in frame)
    assert last == SHOW_CURSOR + "\n"


def test_the_animation_is_short_and_calm() -> None:
    frames = logo_frames("0.1.0", ColourMode.BASIC, WIDE)
    assert (len(frames) - 1) * FRAME_SECONDS <= 0.6
    assert 1 / FRAME_SECONDS <= 20  # frames per second


def test_the_animation_only_moves_the_cursor_and_colours() -> None:
    stream = _Recorder()
    play(stream, logo_frames("0.1.0", ColourMode.NONE, NARROW), lambda _s: None)
    finals = {match.group(0)[-1] for match in ANY_ESCAPE.finditer(stream.getvalue())}
    assert finals <= {"F", "K", "l", "h"}  # cursor up, clear line, hide and show cursor


@pytest.mark.parametrize("exc", [OSError("gone"), ValueError("I/O operation on closed file")])
def test_a_drawing_failure_stops_the_animation(exc: Exception) -> None:
    frames = logo_frames("0.1.0", ColourMode.BASIC, WIDE)
    stream = _Recorder(fail_on={2}, exc=exc)
    sleeps: list[float] = []
    assert play(stream, frames, sleeps.append) is False
    assert len(sleeps) == 2  # nothing more is drawn
    assert stream.writes[-1] == RESET + SHOW_CURSOR + "\n"  # the terminal is put back


def test_a_stream_that_keeps_failing_is_left_alone() -> None:
    stream = _Recorder(fail_on=set(range(100)))
    assert play(stream, logo_frames("0.1.0", ColourMode.BASIC, WIDE), lambda _s: None) is False
    assert len(stream.writes) == 2  # the first frame, then one attempt to reset


def test_ctrl_c_during_the_animation_resets_the_terminal_and_propagates() -> None:
    stream = _Recorder()
    calls = 0

    def sleep(_seconds: float) -> None:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        play(stream, logo_frames("0.1.0", ColourMode.BASIC, WIDE), sleep)
    assert len(stream.writes) == 4  # three frames, then the reset
    assert stream.writes[-1] == RESET + SHOW_CURSOR + "\n"


def test_show_writes_the_static_logo() -> None:
    stream = _Recorder()
    assert show(stream, "logo\n") is True
    assert stream.getvalue() == "logo\n"
    assert stream.flushes == 1


@pytest.mark.parametrize("exc", [OSError("gone"), UnicodeEncodeError("ascii", "x", 0, 1, "no")])
def test_show_reports_a_failure(exc: Exception) -> None:
    assert show(_Recorder(fail_on={0}, exc=exc), "logo\n") is False
