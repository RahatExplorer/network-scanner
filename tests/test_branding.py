"""The startup logo and its animation (``_branding``), with fake streams and sleep."""

# ruff: noqa: E501 - the pinned large layout is 118 columns wide by design

import io
import re
import unicodedata

import pytest

from netsentinel._branding import (
    ASCII_MASK,
    ASCII_SHIELD,
    ASCII_SHIELD_WIDTH,
    ASCII_SIDE_BY_SIDE_COLUMNS,
    CLEAR_LINE,
    COMPACT_COLUMNS,
    ELECTRIC_BLUE,
    EMBLEM,
    EMBLEM_MASK,
    EMBLEM_WIDTH,
    ERASE_BELOW,
    FRAME_SECONDS,
    GRADIENT_STEPS,
    HIDE_CURSOR,
    LARGE_COLUMNS,
    MAGENTA,
    MEDIUM_COLUMNS,
    MINIMUM_COLUMNS,
    RESET,
    SHOW_CURSOR,
    VIOLET,
    Layout,
    Outcome,
    Paint,
    art_characters,
    choose_layout,
    logo_frames,
    paint_rgb,
    play,
    required_columns,
    sgr,
    show,
    static_logo,
    xterm_256,
)
from netsentinel._terminal import ColourMode

SGR = re.compile(r"\x1b\[([0-9;]*)m")
ANY_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# Each layout at a width that selects it, as (layout, columns).
LAYOUTS = [
    (Layout.LARGE, 120),
    (Layout.MEDIUM, 104),
    (Layout.COMPACT, 80),
    (Layout.ASCII, 70),
    (Layout.ASCII, 50),
]
LAYOUT_IDS = ["large", "medium", "compact", "ascii-wide", "ascii-narrow"]

EXPECTED_LARGE = """\
  ▄▄▄██████████████▄▄▄
 ███▀▀            ▀▀███
 ██  ╔═════╤══════╗  ██
 ██ ╔╝        ░▒▓ ╚╗ ██    ███╗   ██╗███████╗████████╗███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
 ██ ║  ██▄     ██  ║ ██    ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
 ██ ║  ████▄   ██  ║ ██    ██╔██╗ ██║█████╗     ██║   ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
─██─╢  ██ ▀██▄ ██  ╟─██─   ██║╚██╗██║██╔══╝     ██║   ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
 ██ ║  ██   ▀████  ║ ██    ██║ ╚████║███████╗   ██║   ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
 ██ ║  ██     ▀██  ║ ██    ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
 ██ ╚╗            ╔╝ ██
 ██  ╚═════╧══════╝  ██    v9.8.7  //  TCP connect scanner  //  IPv4 + IPv6  //  standard library only
  ██▄              ▄██
   ▀██▄          ▄██▀
     ▀███▄    ▄███▀
        ▀██████▀

"""

EXPECTED_MEDIUM = """\
  ▄▄▄██████████████▄▄▄
 ███▀▀            ▀▀███
 ██  ╔═════╤══════╗  ██
 ██ ╔╝        ░▒▓ ╚╗ ██    ██▄  ██ ██████ ██████ ▄█████ ██████ ██▄  ██ ██████ ██ ██▄  ██ ██████ ██
 ██ ║  ██▄     ██  ║ ██    ███▄ ██ ██       ██   ██     ██     ███▄ ██   ██   ██ ███▄ ██ ██     ██
 ██ ║  ████▄   ██  ║ ██    ██▀█▄██ █████    ██   ▀████▄ █████  ██▀█▄██   ██   ██ ██▀█▄██ █████  ██
─██─╢  ██ ▀██▄ ██  ╟─██─   ██ ▀███ ██       ██       ██ ██     ██ ▀███   ██   ██ ██ ▀███ ██     ██
 ██ ║  ██   ▀████  ║ ██    ██  ▀██ ██████   ██   █████▀ ██████ ██  ▀██   ██   ██ ██  ▀██ ██████ ██████
 ██ ║  ██     ▀██  ║ ██
 ██ ╚╗            ╔╝ ██    v9.8.7  //  TCP connect scanner  //  IPv4 + IPv6  //  standard library only
 ██  ╚═════╧══════╝  ██
  ██▄              ▄██
   ▀██▄          ▄██▀
     ▀███▄    ▄███▀
        ▀██████▀

"""

EXPECTED_COMPACT = """\
 ██▄  ██ ██████ ██████ ▄█████ ██████ ██▄  ██ ██████ ██ ██▄  ██ ██████ ██
 ███▄ ██ ██       ██   ██     ██     ███▄ ██   ██   ██ ███▄ ██ ██     ██
 ██▀█▄██ █████    ██   ▀████▄ █████  ██▀█▄██   ██   ██ ██▀█▄██ █████  ██
 ██ ▀███ ██       ██       ██ ██     ██ ▀███   ██   ██ ██ ▀███ ██     ██
 ██  ▀██ ██████   ██   █████▀ ██████ ██  ▀██   ██   ██ ██  ▀██ ██████ ██████
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ v9.8.7  //  TCP connect scanner  //  IPv4 + IPv6                        │
 └─────────────────────────────────────────────────────────────────────────┘

"""

EXPECTED_ASCII_WIDE = """\
.=============.
|  .-------.  |
| /  |\\  |  \\ |     N E T S E N T I N E L
| |--| \\ |--| |     ---------------------
| \\  |  \\|  / |     v9.8.7  TCP connect scanner
|  '-------'  |
 \\           /
  '.       .'
    '-._.-'

"""

EXPECTED_ASCII_NARROW = """\
.=============.
|  .-------.  |
| /  |\\  |  \\ |
| |--| \\ |--| |
| \\  |  \\|  / |
|  '-------'  |
 \\           /
  '.       .'
    '-._.-'

N E T S E N T I N E L
---------------------
v9.8.7  TCP connect scanner

"""

PINNED = [
    EXPECTED_LARGE,
    EXPECTED_MEDIUM,
    EXPECTED_COMPACT,
    EXPECTED_ASCII_WIDE,
    EXPECTED_ASCII_NARROW,
]


def _plain(text: str) -> str:
    return SGR.sub("", text)


def _code(paint: Paint, t: float = 0.0) -> str:
    code = sgr(paint, t, ColourMode.TRUECOLOR)
    assert code is not None
    return f"\x1b[{code}m"


# --- the art ------------------------------------------------------------------


@pytest.mark.parametrize(("art", "mask"), [(EMBLEM, EMBLEM_MASK), (ASCII_SHIELD, ASCII_MASK)])
def test_art_and_mask_match(art: tuple[str, ...], mask: tuple[str, ...]) -> None:
    assert len(art) == len(mask)
    for art_row, mask_row in zip(art, mask, strict=True):
        assert len(art_row) == len(mask_row)
        assert [char != " " for char in art_row] == [role != " " for role in mask_row]


def test_each_emblem_role_uses_the_right_characters() -> None:
    allowed = {
        "o": set("▄▀█"),
        "r": set("╔╗╚╝═║╢╟"),
        "x": set("─╤╧"),
        "s": set("░▒▓"),
        "n": set("▄▀█"),
    }
    for art_row, mask_row in zip(EMBLEM, EMBLEM_MASK, strict=True):
        for char, role in zip(art_row, mask_row, strict=True):
            if role != " ":
                assert char in allowed[role], (char, role)


def test_the_shield_outline_is_symmetric() -> None:
    for mask_row in EMBLEM_MASK:
        columns = {index for index, role in enumerate(mask_row) if role == "o"}
        assert columns == {EMBLEM_WIDTH - 1 - index for index in columns}


def test_layout_constants_match_the_art() -> None:
    assert max(len(row) for row in EMBLEM) == EMBLEM_WIDTH
    assert max(len(row) for row in ASCII_SHIELD) == ASCII_SHIELD_WIDTH
    for (layout, columns), required in zip(
        LAYOUTS[:3], [LARGE_COLUMNS, MEDIUM_COLUMNS, COMPACT_COLUMNS], strict=True
    ):
        frames = logo_frames("0.1.0", ColourMode.NONE, layout, columns)
        widest = max(len(line) for frame in frames for line in frame)
        assert required == widest + 1  # never touches the right edge
    # The ASCII thresholds keep room to spare for a longer version.
    for columns, required in ((70, ASCII_SIDE_BY_SIDE_COLUMNS), (50, MINIMUM_COLUMNS)):
        frames = logo_frames("0.1.0", ColourMode.NONE, Layout.ASCII, columns)
        assert max(len(line) for frame in frames for line in frame) < required


def test_the_art_uses_single_width_console_characters_only() -> None:
    for char in art_characters():
        char.encode("cp437")  # drawn by every Windows console font
        assert unicodedata.east_asian_width(char) in {"A", "N"}  # never wide
        assert unicodedata.category(char) == "So"  # a graphic symbol, nothing invisible


def test_art_characters_lists_everything_non_ascii_the_layouts_use() -> None:
    used = set()
    for layout, columns in LAYOUTS:
        for mode in ColourMode:
            for frame in logo_frames("0.1.0", mode, layout, columns):
                used |= {char for line in frame for char in line if not char.isascii()}
    assert used == set(art_characters())


def test_the_ascii_layout_is_pure_printable_ascii() -> None:
    for columns in (70, 50):
        for frame in logo_frames("0.1.0", ColourMode.TRUECOLOR, Layout.ASCII, columns):
            for line in frame:
                assert line.isascii()
                assert all(char.isprintable() or char == "\x1b" for char in _plain(line))


@pytest.mark.parametrize(
    ("case", "expected"), list(zip(LAYOUTS, PINNED, strict=True)), ids=LAYOUT_IDS
)
def test_the_static_logo(case: tuple[Layout, int], expected: str) -> None:
    layout, columns = case
    text = static_logo(logo_frames("9.8.7", ColourMode.NONE, layout, columns))
    assert text == expected
    assert "\x1b" not in text


# --- choosing a layout ----------------------------------------------------------


@pytest.mark.parametrize(
    ("columns", "expected"),
    [
        (200, Layout.LARGE),
        (LARGE_COLUMNS, Layout.LARGE),
        (LARGE_COLUMNS - 1, Layout.MEDIUM),
        (MEDIUM_COLUMNS, Layout.MEDIUM),
        (MEDIUM_COLUMNS - 1, Layout.COMPACT),
        (COMPACT_COLUMNS, Layout.COMPACT),
        (COMPACT_COLUMNS - 1, Layout.ASCII),
        (20, Layout.ASCII),
    ],
)
def test_the_largest_layout_that_fits_is_chosen(columns: int, expected: Layout) -> None:
    assert choose_layout(columns, unicode=True) is expected


@pytest.mark.parametrize("columns", [20, 80, 200])
def test_without_unicode_the_layout_is_ascii(columns: int) -> None:
    assert choose_layout(columns, unicode=False) is Layout.ASCII


@pytest.mark.parametrize(
    ("layout", "columns", "expected"),
    [
        (Layout.LARGE, 150, LARGE_COLUMNS),
        (Layout.MEDIUM, 110, MEDIUM_COLUMNS),
        (Layout.COMPACT, 90, COMPACT_COLUMNS),
        (Layout.ASCII, 70, ASCII_SIDE_BY_SIDE_COLUMNS),
        (Layout.ASCII, 50, MINIMUM_COLUMNS),
    ],
)
def test_required_columns(layout: Layout, columns: int, expected: int) -> None:
    assert required_columns(layout, columns) == expected


# --- the frames ---------------------------------------------------------------


@pytest.mark.parametrize(("layout", "columns"), LAYOUTS, ids=LAYOUT_IDS)
def test_every_frame_has_the_same_height(layout: Layout, columns: int) -> None:
    frames = logo_frames("0.1.0", ColourMode.TRUECOLOR, layout, columns)
    assert len({len(frame) for frame in frames}) == 1


@pytest.mark.parametrize(
    ("layout", "count"),
    [(Layout.LARGE, 11), (Layout.MEDIUM, 11), (Layout.COMPACT, 6), (Layout.ASCII, 11)],
)
def test_the_animation_is_about_a_second_at_ten_frames_a_second(layout: Layout, count: int) -> None:
    frames = logo_frames("0.1.0", ColourMode.BASIC, layout)
    assert len(frames) == count
    assert FRAME_SECONDS >= 0.1  # at most 10 frames per second
    assert (len(frames) - 1) * FRAME_SECONDS <= 1.0 + 1e-9


@pytest.mark.parametrize("layout", [Layout.LARGE, Layout.MEDIUM])
def test_the_emblem_reveal_order(layout: Layout) -> None:
    coloured = ["\n".join(frame) for frame in logo_frames("0.1.0", ColourMode.TRUECOLOR, layout)]
    plain = [_plain(frame) for frame in coloured]
    rows = [frame.split("\n") for frame in plain]
    # 1. the outline draws in: eight rows, then all fifteen
    assert [sum(1 for line in frame if line.strip()) for frame in rows[:2]] == [8, 15]
    assert all("╔" not in frame for frame in plain[:2])
    # 2. the ring, then the crosshair
    assert "╔═════" in plain[2]
    assert not rows[2][6].startswith("─")
    assert rows[3][6].startswith("─██─╢")
    # 3. the sweep passes over the middle, then the right; the trail stays
    assert _code(Paint.SWEEP) in coloured[4]
    assert _code(Paint.SWEEP) in coloured[5]
    assert "░▒▓" not in plain[4]
    assert all("░▒▓" in frame for frame in plain[5:])
    assert all(_code(Paint.SWEEP) not in frame for frame in coloured[6:])
    # 4. the N illuminates: dim, then bright
    assert all("██▄     ██" not in frame for frame in plain[:6])
    assert _code(Paint.N_DIM) + "██▄" in coloured[6]
    assert _code(Paint.N) + "██▄" in coloured[7]
    # 5. the wordmark is revealed from the left, with a white leading edge
    assert all(_code(Paint.WORD, 0.0) not in frame for frame in coloured[:8])
    assert _code(Paint.EDGE, 0.5).split("m")[0] in coloured[8]
    assert _code(Paint.EDGE) not in coloured[9]
    # 6. the version comes last
    assert all("v0.1.0" not in frame for frame in plain[:10])
    assert "v0.1.0  //  TCP connect scanner" in plain[10]


def test_the_compact_reveal_order() -> None:
    plain = ["\n".join(frame) for frame in logo_frames("0.1.0", ColourMode.NONE, Layout.COMPACT)]
    widths = [max(len(line) for line in frame.split("\n")[:5]) for frame in plain[:4]]
    assert widths == sorted(widths)
    assert len(set(widths)) == 4
    assert all("┌" not in frame for frame in plain[:4])
    assert "┌" in plain[4]
    assert "v0.1.0" not in plain[4]
    assert "│ v0.1.0  //  TCP connect scanner" in plain[5]


def test_the_ascii_reveal_order() -> None:
    plain = ["\n".join(frame) for frame in logo_frames("0.1.0", ColourMode.NONE, Layout.ASCII, 70)]
    assert [sum(1 for line in frame.split("\n") if line) for frame in plain[:4]] == [3, 5, 7, 9]
    assert "N E T S_" in plain[7]
    assert "N E T S E N T _" in plain[8]
    assert "v0.1.0  TCP connect scanner" in plain[10]
    assert all("v0.1.0" not in frame for frame in plain[:10])


# --- colour ---------------------------------------------------------------------


@pytest.mark.parametrize("mode", list(ColourMode))
@pytest.mark.parametrize(("layout", "columns"), LAYOUTS, ids=LAYOUT_IDS)
def test_colour_changes_nothing_but_colour(mode: ColourMode, layout: Layout, columns: int) -> None:
    plain = logo_frames("0.1.0", ColourMode.NONE, layout, columns)
    coloured = logo_frames("0.1.0", mode, layout, columns)
    assert [[_plain(line) for line in frame] for frame in coloured] == [
        list(frame) for frame in plain
    ]


def _sgr_attributes(param: str) -> list[int]:
    """The attribute numbers of one SGR sequence, skipping colour arguments."""
    numbers = [int(part) for part in param.split(";") if part] or [0]
    attributes: list[int] = []
    index = 0
    while index < len(numbers):
        number = numbers[index]
        attributes.append(number)
        if number in {38, 48}:
            index += 3 if numbers[index + 1] == 5 else 5  # 5;n or 2;r;g;b
        else:
            index += 1
    return attributes


@pytest.mark.parametrize("mode", list(ColourMode))
@pytest.mark.parametrize(("layout", "columns"), LAYOUTS, ids=LAYOUT_IDS)
def test_no_background_and_every_colour_is_reset(
    mode: ColourMode, layout: Layout, columns: int
) -> None:
    for frame in logo_frames("0.1.0", mode, layout, columns):
        for line in frame:
            matches = list(SGR.finditer(line))
            for match in matches:
                for attribute in _sgr_attributes(match.group(1)):
                    assert attribute not in {48, 49}
                    assert not 40 <= attribute <= 47
                    assert not 100 <= attribute <= 107
            colours = [m.start() for m in matches if m.group(1) != "0"]
            resets = [m.start() for m in matches if m.group(1) == "0"]
            assert len(colours) == len(resets)  # one reset after each colour
            if colours:
                assert max(resets) > max(colours)  # the line never ends coloured


@pytest.mark.parametrize(("layout", "columns"), LAYOUTS, ids=LAYOUT_IDS)
def test_no_colour_mode_has_no_escapes(layout: Layout, columns: int) -> None:
    for frame in logo_frames("0.1.0", ColourMode.NONE, layout, columns):
        assert not any("\x1b" in line for line in frame)


def test_the_wordmark_gradient_runs_violet_magenta_electric_blue() -> None:
    assert paint_rgb(Paint.WORD, 0.0) == VIOLET
    assert paint_rgb(Paint.WORD, 0.5) == MAGENTA
    assert paint_rgb(Paint.WORD, 1.0) == ELECTRIC_BLUE
    steps = {paint_rgb(Paint.WORD, column / 90) for column in range(91)}
    assert len(steps) == GRADIENT_STEPS


def test_the_large_wordmark_shows_the_whole_gradient() -> None:
    frame = "\n".join(logo_frames("0.1.0", ColourMode.TRUECOLOR, Layout.LARGE)[-1])
    for rgb in (VIOLET, ELECTRIC_BLUE):
        assert f"1;38;2;{rgb[0]};{rgb[1]};{rgb[2]}m" in frame
    word_codes = {code for code in SGR.findall(frame) if code.startswith("1;38;2;")}
    assert len(word_codes) >= GRADIENT_STEPS


def test_the_outline_is_shaded_from_magenta_to_violet() -> None:
    assert paint_rgb(Paint.OUTLINE, 0.0) == MAGENTA
    assert paint_rgb(Paint.OUTLINE, 1.0) == VIOLET


@pytest.mark.parametrize(
    ("rgb", "index"),
    [((0, 0, 0), 16), ((255, 255, 255), 231), ((255, 0, 0), 196), ((0, 0, 255), 21)],
)
def test_xterm_256(rgb: tuple[int, int, int], index: int) -> None:
    assert xterm_256(rgb) == index


@pytest.mark.parametrize("mode", [ColourMode.BASIC, ColourMode.EXTENDED, ColourMode.TRUECOLOR])
def test_every_paint_has_a_colour(mode: ColourMode) -> None:
    for paint in Paint:
        code = sgr(paint, 0.5, mode)
        assert (code is None) is (paint is Paint.PLAIN)
        assert sgr(paint, 0.5, ColourMode.NONE) is None
    assert (
        sgr(Paint.WORD, 0.5, ColourMode.EXTENDED)
        == f"1;38;5;{xterm_256(paint_rgb(Paint.WORD, 0.5))}"
    )


def test_basic_colours_split_the_wordmark_in_thirds() -> None:
    codes = [sgr(Paint.WORD, t, ColourMode.BASIC) for t in (0.0, 0.5, 1.0)]
    assert codes == ["1;35", "1;95", "1;94"]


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


@pytest.mark.parametrize(("layout", "columns"), LAYOUTS, ids=LAYOUT_IDS)
def test_the_animation_draws_every_frame_in_place(layout: Layout, columns: int) -> None:
    frames = logo_frames("0.1.0", ColourMode.BASIC, layout, columns)
    stream = _Recorder()
    sleeps: list[float] = []
    assert play(stream, frames, sleeps.append) is Outcome.DONE
    assert sleeps == [FRAME_SECONDS] * (len(frames) - 1)
    assert len(stream.writes) == len(frames) + 1  # one write per frame, then the cursor
    assert stream.flushes == len(stream.writes)
    first, *redraws, last = stream.writes
    assert first == HIDE_CURSOR + "".join(f"{line}\n" for line in frames[0])
    height = len(frames[0])
    for text, frame in zip(redraws, frames[1:], strict=True):
        assert text == f"\x1b[{height}F" + "".join(f"{CLEAR_LINE}{line}\n" for line in frame)
    assert last == SHOW_CURSOR + "\n"


def test_the_animation_only_moves_the_cursor_and_colours() -> None:
    stream = _Recorder()
    play(stream, logo_frames("0.1.0", ColourMode.TRUECOLOR, Layout.LARGE), lambda _s: None)
    finals = {match.group(0)[-1] for match in ANY_ESCAPE.finditer(stream.getvalue())}
    assert finals <= {"F", "K", "l", "h", "m"}  # cursor up, clear line, cursor, colour


def test_a_terminal_that_becomes_too_narrow_stops_the_animation() -> None:
    frames = logo_frames("0.1.0", ColourMode.BASIC, Layout.LARGE)
    answers = iter([True, True, False])
    stream = _Recorder()
    sleeps: list[float] = []
    assert play(stream, frames, sleeps.append, lambda: next(answers)) is Outcome.RESIZED
    assert len(sleeps) == 3
    assert len(stream.writes) == 4  # three frames, then the erase
    # Back to the logo's first line, erase from there down, reset, show the cursor.
    assert stream.writes[-1] == f"\x1b[{len(frames[0])}F" + ERASE_BELOW + RESET + SHOW_CURSOR


def test_the_resize_erase_only_moves_up_and_erases_below() -> None:
    frames = logo_frames("0.1.0", ColourMode.TRUECOLOR, Layout.LARGE)
    stream = _Recorder()
    answers = iter([True, False])
    play(stream, frames, lambda _s: None, lambda: next(answers))
    erase = stream.writes[-1]
    assert [match.group(0) for match in ANY_ESCAPE.finditer(erase)] == [
        f"\x1b[{len(frames[0])}F",
        "\x1b[J",  # below the cursor only: never the whole screen (2J) or scrollback (3J)
        RESET,
        SHOW_CURSOR,
    ]
    assert not ANY_ESCAPE.sub("", erase)  # nothing but those sequences


def test_a_failure_while_erasing_still_resets_the_terminal() -> None:
    stream = _Recorder(fail_on={2})
    answers = iter([True, False])
    frames = logo_frames("0.1.0", ColourMode.BASIC, Layout.LARGE)
    assert play(stream, frames, lambda _s: None, lambda: next(answers)) is Outcome.FAILED
    assert stream.writes[-1] == RESET + SHOW_CURSOR + "\n"


@pytest.mark.parametrize("exc", [OSError("gone"), ValueError("I/O operation on closed file")])
def test_a_drawing_failure_stops_the_animation(exc: Exception) -> None:
    stream = _Recorder(fail_on={2}, exc=exc)
    sleeps: list[float] = []
    assert (
        play(stream, logo_frames("0.1.0", ColourMode.BASIC, Layout.LARGE), sleeps.append)
        is Outcome.FAILED
    )
    assert len(sleeps) == 2  # nothing more is drawn
    assert stream.writes[-1] == RESET + SHOW_CURSOR + "\n"  # the terminal is put back


def test_a_stream_that_keeps_failing_is_left_alone() -> None:
    stream = _Recorder(fail_on=set(range(100)))
    assert (
        play(stream, logo_frames("0.1.0", ColourMode.BASIC, Layout.LARGE), lambda _s: None)
        is Outcome.FAILED
    )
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
        play(stream, logo_frames("0.1.0", ColourMode.BASIC, Layout.LARGE), sleep)
    assert len(stream.writes) == 4  # three frames, then the reset
    assert stream.writes[-1] == RESET + SHOW_CURSOR + "\n"


def test_show_writes_the_static_logo() -> None:
    stream = _Recorder()
    assert show(stream, "logo\n") is True
    assert stream.getvalue() == "logo\n"
    assert stream.flushes == 1


@pytest.mark.parametrize("exc", [OSError("gone"), UnicodeEncodeError("cp1252", "x", 0, 1, "no")])
def test_show_reports_a_failure(exc: Exception) -> None:
    assert show(_Recorder(fail_on={0}, exc=exc), "logo\n") is False


def test_static_logo_ends_with_a_blank_line() -> None:
    frames = logo_frames("0.1.0", ColourMode.EXTENDED, Layout.MEDIUM)
    assert static_logo(frames) == "\n".join(frames[-1]) + "\n\n"


def test_the_stacked_ascii_logo_needs_the_minimum_width() -> None:
    frames = logo_frames("0.1.0", ColourMode.NONE, Layout.ASCII, MINIMUM_COLUMNS)
    assert max(len(line) for frame in frames for line in frame) < MINIMUM_COLUMNS


@pytest.mark.parametrize("version", ["0.1.0", "10.20.30", "123.456.789rc12.dev345"])
@pytest.mark.parametrize(("layout", "columns"), LAYOUTS, ids=LAYOUT_IDS)
def test_a_long_version_never_widens_the_logo(version: str, layout: Layout, columns: int) -> None:
    frames = logo_frames(version, ColourMode.NONE, layout, columns)
    widest = max(len(line) for frame in frames for line in frame)
    assert widest < required_columns(layout, columns)
    assert f"v{version}" in "\n".join(frames[-1])


def test_ctrl_c_while_showing_the_static_logo_resets_the_colour() -> None:
    class _Interrupting(_Recorder):
        def write(self, text: str) -> int:
            if not self.writes:
                self.writes.append(text)
                raise KeyboardInterrupt
            return super().write(text)

    stream = _Interrupting()
    with pytest.raises(KeyboardInterrupt):
        show(stream, "\x1b[95mlogo")
    assert stream.writes[-1] == RESET


# A long but valid PEP 440 version (epoch, release, pre, post, dev and local parts).
LONG_VERSION = "1!2026.12.31rc1.post1234567890.dev1234567890+local.build.identifier.abc"
LONG_VERSIONS = ["10.20.30", "123.456.789rc12.dev345", LONG_VERSION, "9" * 200]


@pytest.mark.parametrize("version", LONG_VERSIONS)
def test_a_long_version_stays_inside_the_compact_box(version: str) -> None:
    for frame in logo_frames(version, ColourMode.NONE, Layout.COMPACT):
        box = [line for line in frame if line.startswith((" ┌", " │", " └"))]
        if not box:
            continue
        assert len({len(line) for line in box}) == 1  # every edge lines up
        assert all(line.endswith(("┐", "│", "┘")) for line in box)
        assert all(line.endswith(" │") for line in box[1:-1])  # never touches the edge
        assert max(len(line) for line in frame) < COMPACT_COLUMNS


@pytest.mark.parametrize("version", LONG_VERSIONS)
@pytest.mark.parametrize(("layout", "columns"), LAYOUTS[:3], ids=LAYOUT_IDS[:3])
def test_a_long_version_fits_every_unicode_layout(
    version: str, layout: Layout, columns: int
) -> None:
    frames = logo_frames(version, ColourMode.TRUECOLOR, layout, columns)
    assert len({len(frame) for frame in frames}) == 1
    plain = [_plain(line) for frame in frames for line in frame]
    assert max(len(line) for line in plain) < required_columns(layout, columns)


def test_a_long_version_drops_tagline_parts_before_shortening_the_version() -> None:
    version = "2026.12.31rc1.post1234567890.dev12345"  # one part fits the box, two do not
    compact = "\n".join(logo_frames(version, ColourMode.NONE, Layout.COMPACT)[-1])
    assert f"│ v{version}  //  TCP connect scanner " in compact
    assert "IPv4" not in compact
    for too_long in (LONG_VERSION, "9" * 200):
        box = "\n".join(logo_frames(too_long, ColourMode.NONE, Layout.COMPACT)[-1])
        assert f"│ v{too_long[:20]}" in box
        assert "TCP connect" not in box
        assert "... │" in box  # shortened, with one space before the edge


def test_the_normal_version_keeps_its_full_taglines() -> None:
    medium = "\n".join(logo_frames("0.1.0", ColourMode.NONE, Layout.MEDIUM)[-1])
    assert "v0.1.0  //  TCP connect scanner  //  IPv4 + IPv6  //  standard library only" in medium
    compact = "\n".join(logo_frames("0.1.0", ColourMode.NONE, Layout.COMPACT)[-1])
    assert "│ v0.1.0  //  TCP connect scanner  //  IPv4 + IPv6" + " " * 24 + "│" in compact


@pytest.mark.parametrize("version", ["0.1.0", *LONG_VERSIONS])
@pytest.mark.parametrize("mode", list(ColourMode))
@pytest.mark.parametrize(("layout", "columns"), LAYOUTS, ids=LAYOUT_IDS)
def test_no_layout_or_frame_shows_a_reminder(
    version: str, mode: ColourMode, layout: Layout, columns: int
) -> None:
    frames = logo_frames(version, mode, layout, columns)
    texts = ["\n".join(_plain(line) for line in frame) for frame in frames]
    texts.append(_plain(static_logo(frames)))
    for text in texts:
        assert "Only scan" not in text
        assert "authorized" not in text
        assert "■" not in text
