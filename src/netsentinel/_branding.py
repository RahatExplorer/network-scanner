"""The NetSentinel startup logo and its short reveal animation. Private.

The logo is an angular shield emblem (a geometric N inside a radar ring,
with a crosshair and a short sweep trail) beside a bold NETSENTINEL
wordmark and the version. Four layouts are
chosen by terminal width:

* LARGE: the emblem and a six-row shadowed wordmark (119 columns or more);
* MEDIUM: the emblem and a five-row solid wordmark (103 or more);
* COMPACT: the solid wordmark above a framed panel (77 or more);
* ASCII: the small ASCII shield, for narrower terminals and for streams
  whose encoding cannot show the block and box-drawing characters.

Every non-ASCII character used is a block, shade or box-drawing character
of the CP437 repertoire, which every Windows console font draws, and each
is one column wide outside East Asian locales. Colours are text colours
only: a violet, magenta and electric-blue gradient with lavender and white
highlights; the background is never painted.

Only the command line uses this module, and only for an interactive
terminal: it writes to standard error, never to standard output or a
report. Drawing errors (``OSError``, ``ValueError``) end the drawing
quietly, so they can never stop a scan. The animation runs before the
scan, in the calling thread, at 10 frames per second for about a second,
with an injected ``sleep``.
"""

import contextlib
import enum
import functools
from collections.abc import Callable, Mapping, Sequence
from typing import Final, TextIO

from netsentinel._terminal import ColourMode

FRAME_SECONDS: Final = 0.1  # 10 frames per second at most

ESC: Final = "\x1b"
RESET: Final = f"{ESC}[0m"
HIDE_CURSOR: Final = f"{ESC}[?25l"
SHOW_CURSOR: Final = f"{ESC}[?25h"
CLEAR_LINE: Final = f"{ESC}[2K"
ERASE_BELOW: Final = f"{ESC}[J"  # from the cursor to the end of the screen


class Layout(enum.Enum):
    LARGE = "large"
    MEDIUM = "medium"
    COMPACT = "compact"
    ASCII = "ascii"


class Outcome(enum.Enum):
    """How an animation ended."""

    DONE = "done"
    FAILED = "failed"  # writing failed; nothing more is drawn
    RESIZED = "resized"  # the terminal became too narrow; the caller redraws


# --- the art --------------------------------------------------------------------

# The emblem. Each character's role is given by the mask below it:
# o = shield outline, r = radar ring, x = crosshair, s = sweep trail, n = the N.
EMBLEM: Final = (
    "  ▄▄▄██████████████▄▄▄",
    " ███▀▀            ▀▀███",
    " ██  ╔═════╤══════╗  ██",
    " ██ ╔╝        ░▒▓ ╚╗ ██",
    " ██ ║  ██▄     ██  ║ ██",
    " ██ ║  ████▄   ██  ║ ██",
    "─██─╢  ██ ▀██▄ ██  ╟─██─",
    " ██ ║  ██   ▀████  ║ ██",
    " ██ ║  ██     ▀██  ║ ██",
    " ██ ╚╗            ╔╝ ██",
    " ██  ╚═════╧══════╝  ██",
    "  ██▄              ▄██",
    "   ▀██▄          ▄██▀",
    "     ▀███▄    ▄███▀",
    "        ▀██████▀",
)
EMBLEM_MASK: Final = (
    "  oooooooooooooooooooo",
    " ooooo            ooooo",
    " oo  rrrrrrxrrrrrrr  oo",
    " oo rr        sss rr oo",
    " oo r  nnn     nn  r oo",
    " oo r  nnnnn   nn  r oo",
    "xooxr  nn nnnn nn  rxoox",
    " oo r  nn   nnnnn  r oo",
    " oo r  nn     nnn  r oo",
    " oo rr            rr oo",
    " oo  rrrrrrxrrrrrrr  oo",
    "  ooo              ooo",
    "   oooo          oooo",
    "     ooooo    ooooo",
    "        oooooooo",
)
EMBLEM_WIDTH: Final = 24  # the widest row of EMBLEM

# The six-row wordmark: solid strokes with a box-drawing shadow.
_SHADOW_FONT: Final = {
    "N": (
        "███╗   ██╗",
        "████╗  ██║",
        "██╔██╗ ██║",
        "██║╚██╗██║",
        "██║ ╚████║",
        "╚═╝  ╚═══╝",
    ),
    "E": (
        "███████╗",
        "██╔════╝",
        "█████╗  ",
        "██╔══╝  ",
        "███████╗",
        "╚══════╝",
    ),
    "T": (
        "████████╗",
        "╚══██╔══╝",
        "   ██║   ",
        "   ██║   ",
        "   ██║   ",
        "   ╚═╝   ",
    ),
    "S": (
        "███████╗",
        "██╔════╝",
        "███████╗",
        "╚════██║",
        "███████║",
        "╚══════╝",
    ),
    "I": (
        "██╗",
        "██║",
        "██║",
        "██║",
        "██║",
        "╚═╝",
    ),
    "L": (
        "██╗     ",
        "██║     ",
        "██║     ",
        "██║     ",
        "███████╗",
        "╚══════╝",
    ),
}
# The five-row wordmark: solid strokes only, for medium and compact widths.
_SOLID_FONT: Final = {
    "N": (
        "██▄  ██",
        "███▄ ██",
        "██▀█▄██",
        "██ ▀███",
        "██  ▀██",
    ),
    "E": (
        "██████",
        "██    ",
        "█████ ",
        "██    ",
        "██████",
    ),
    "T": (
        "██████",
        "  ██  ",
        "  ██  ",
        "  ██  ",
        "  ██  ",
    ),
    "S": (
        "▄█████",
        "██    ",
        "▀████▄",
        "    ██",
        "█████▀",
    ),
    "I": ("██", "██", "██", "██", "██"),
    "L": (
        "██    ",
        "██    ",
        "██    ",
        "██    ",
        "██████",
    ),
}
NAME: Final = "NETSENTINEL"
# Characters of the shadowed wordmark drawn as its shadow.
_SHADOW_CHARS: Final = frozenset("╔╗╚╝═║")

# The ASCII fallback: a small shield beside the spaced wordmark.
ASCII_WORDMARK: Final = "N E T S E N T I N E L"
ASCII_SHIELD: Final = (
    ".=============.",
    "|  .-------.  |",
    "| /  |\\  |  \\ |",
    "| |--| \\ |--| |",
    "| \\  |  \\|  / |",
    "|  '-------'  |",
    " \\           /",
    "  '.       .'",
    "    '-._.-'",
)
ASCII_MASK: Final = (
    "ooooooooooooooo",
    "o  rrrrrrrrr  o",
    "o r  nn  n  r o",
    "o rrrn n nrrr o",
    "o r  n  nn  r o",
    "o  rrrrrrrrr  o",
    " o           o",
    "  oo       oo",
    "    ooooooo",
)
ASCII_SHIELD_WIDTH: Final = 15
ASCII_GAP: Final = 5
# Wide enough for the ASCII shield, the gap and the version line side by
# side, with room to spare for a longer version.
ASCII_SIDE_BY_SIDE_COLUMNS: Final = 66
# Below this no logo is shown (the stacked ASCII logo, with room to spare).
MINIMUM_COLUMNS: Final = 46

GAP: Final = 3  # between the emblem and the wordmark
# The narrowest terminal for each layout: its widest line plus one column,
# so no line ever reaches the right edge (where terminals wrap).
LARGE_COLUMNS: Final = 119
MEDIUM_COLUMNS: Final = 103
COMPACT_COLUMNS: Final = 77

# --- colours --------------------------------------------------------------------

type RGB = tuple[int, int, int]

VIOLET: Final = (124, 58, 237)  # #7C3AED
MAGENTA: Final = (217, 70, 239)  # #D946EF
ELECTRIC_BLUE: Final = (59, 130, 246)  # #3B82F6
SKY: Final = (96, 165, 250)  # #60A5FA
ICE: Final = (147, 197, 253)  # #93C5FD
LAVENDER: Final = (233, 213, 255)  # #E9D5FF
DEEP_VIOLET: Final = (76, 29, 149)  # #4C1D95
DIM_VIOLET: Final = (109, 40, 217)  # #6D28D9
WHITE: Final = (255, 255, 255)

# Colour steps across the wordmark: few enough to keep escapes short, odd so
# the middle step is exactly magenta.
GRADIENT_STEPS: Final = 13


class Paint(enum.Enum):
    """What a character is, which decides its colour."""

    PLAIN = "plain"
    OUTLINE = "outline"  # shaded from magenta at the top to violet at the bottom
    RING = "ring"
    CROSS = "cross"
    SWEEP = "sweep"  # the radar sweep passing over the emblem
    TRAIL_1 = "trail-1"
    TRAIL_2 = "trail-2"
    TRAIL_3 = "trail-3"
    N_DIM = "n-dim"
    N = "n"
    WORD = "word"  # shaded violet, magenta, electric blue from left to right
    SHADOW = "shadow"
    EDGE = "edge"  # the leading edge of the wordmark reveal
    VERSION = "version"
    ACCENT = "accent"
    FRAME = "frame"


type Cell = tuple[str, Paint, float]  # character, paint, gradient position 0..1
type Line = list[Cell]


def _mix(a: RGB, b: RGB, t: float) -> RGB:
    return (
        round(a[0] + (b[0] - a[0]) * t),
        round(a[1] + (b[1] - a[1]) * t),
        round(a[2] + (b[2] - a[2]) * t),
    )


def _wordmark_rgb(t: float) -> RGB:
    """Violet, then magenta, then electric blue, in GRADIENT_STEPS steps."""
    step = round(t * (GRADIENT_STEPS - 1)) / (GRADIENT_STEPS - 1)
    if step < 0.5:
        return _mix(VIOLET, MAGENTA, step * 2)
    return _mix(MAGENTA, ELECTRIC_BLUE, step * 2 - 1)


_FIXED: Final[dict[Paint, RGB]] = {
    Paint.RING: SKY,
    Paint.CROSS: ELECTRIC_BLUE,
    Paint.SWEEP: ICE,
    Paint.TRAIL_1: DIM_VIOLET,
    Paint.TRAIL_2: ELECTRIC_BLUE,
    Paint.TRAIL_3: SKY,
    Paint.N_DIM: DIM_VIOLET,
    Paint.N: LAVENDER,
    Paint.SHADOW: DEEP_VIOLET,
    Paint.EDGE: WHITE,
    Paint.VERSION: WHITE,
    Paint.ACCENT: MAGENTA,
    Paint.FRAME: DIM_VIOLET,
}


def paint_rgb(paint: Paint, t: float) -> RGB:
    """The 24-bit colour of a paint (not PLAIN) at gradient position ``t``."""
    if paint is Paint.OUTLINE:
        return _mix(MAGENTA, VIOLET, t)
    if paint is Paint.WORD:
        return _wordmark_rgb(t)
    return _FIXED[paint]


_BOLD: Final = frozenset({Paint.N, Paint.WORD, Paint.EDGE, Paint.VERSION})
# The 16-colour approximation: 34 blue, 35 magenta, 94 bright blue,
# 95 bright magenta, 96 bright cyan, 97 bright white.
_BASIC: Final = {
    Paint.OUTLINE: "95",
    Paint.RING: "94",
    Paint.CROSS: "34",
    Paint.SWEEP: "96",
    Paint.TRAIL_1: "35",
    Paint.TRAIL_2: "34",
    Paint.TRAIL_3: "94",
    Paint.N_DIM: "35",
    Paint.N: "97",
    Paint.SHADOW: "35",
    Paint.EDGE: "97",
    Paint.VERSION: "97",
    Paint.ACCENT: "95",
    Paint.FRAME: "35",
}
_CUBE_LEVELS: Final = (0, 95, 135, 175, 215, 255)


def _cube_index(value: int) -> int:
    return min(range(6), key=lambda index: abs(_CUBE_LEVELS[index] - value))


def xterm_256(rgb: RGB) -> int:
    """The nearest colour of the 6x6x6 cube of the 256-colour palette."""
    red, green, blue = (_cube_index(value) for value in rgb)
    return 16 + 36 * red + 6 * green + blue


def sgr(paint: Paint, t: float, mode: ColourMode) -> str | None:
    """The Select Graphic Rendition parameters for a paint, or ``None``."""
    if mode is ColourMode.NONE or paint is Paint.PLAIN:
        return None
    bold = "1;" if paint in _BOLD else ""
    if mode is ColourMode.BASIC:
        if paint is Paint.WORD:
            code = "35" if t < 1 / 3 else "95" if t < 2 / 3 else "94"
        else:
            code = _BASIC[paint]
        return bold + code
    rgb = paint_rgb(paint, t)
    if mode is ColourMode.EXTENDED:
        return f"{bold}38;5;{xterm_256(rgb)}"
    return f"{bold}38;2;{rgb[0]};{rgb[1]};{rgb[2]}"


# --- building lines -------------------------------------------------------------


def _text(text: str, paint: Paint = Paint.PLAIN) -> Line:
    return [(char, paint, 0.0) for char in text]


def _blank(width: int) -> Line:
    return _text(" " * width)


_TAGLINE_PARTS: Final = ("TCP connect scanner", "IPv4 + IPv6", "standard library only")


def _tagline(version: str, parts: int) -> Line:
    line = _text(f"v{version}", Paint.VERSION)
    for part in _TAGLINE_PARTS[:parts]:
        line += _text("  ") + _text("//", Paint.ACCENT) + _text(f"  {part}")
    return line


def _fitted_tagline(version: str, width: int, *, parts: int) -> Line:
    """The tagline with up to ``parts`` parts, never wider than ``width``.

    Parts are dropped from the end until it fits; only if the version alone
    is too wide is it shortened, ending in "...".
    """
    for count in range(parts, -1, -1):
        line = _tagline(version, count)
        if len(line) <= width:
            return line
    return _text(f"v{version}"[: width - 3] + "...", Paint.VERSION)


def _font_rows(font: Mapping[str, tuple[str, ...]], separator: str) -> list[str]:
    height = len(font[NAME[0]])
    return [separator.join(font[letter][row] for letter in NAME) for row in range(height)]


def _wordmark(*, shadowed: bool, revealed: float) -> list[Line]:
    """The block wordmark, shown up to the fraction ``revealed`` of its width.

    The last two columns of a partial reveal are the white leading edge.
    """
    rows = _font_rows(_SHADOW_FONT, "") if shadowed else _font_rows(_SOLID_FONT, " ")
    width = max(len(row) for row in rows)
    shown = round(width * revealed)
    lines: list[Line] = []
    for row in rows:
        line: Line = []
        for column, char in enumerate(row.ljust(width)):
            t = column / (width - 1)
            if char == " " or column >= shown:
                line.append((" ", Paint.PLAIN, 0.0))
            elif revealed < 1 and column >= shown - 2:
                line.append((char, Paint.EDGE, t))
            elif char in _SHADOW_CHARS:
                line.append((char, Paint.SHADOW, t))
            else:
                line.append((char, Paint.WORD, t))
        lines.append(line)
    return lines


_ROLES: Final = {"o": Paint.OUTLINE, "r": Paint.RING, "x": Paint.CROSS, "n": Paint.N}
_TRAIL: Final = (Paint.TRAIL_1, Paint.TRAIL_2, Paint.TRAIL_3)


def _emblem(
    *, outline_rows: int, ring: bool, cross: bool, sweep: int | None, trail: bool, n: Paint | None
) -> list[Line]:
    """The emblem with only some parts shown.

    ``sweep`` is the index of the band of eight columns the radar sweep is
    passing over, or ``None``.
    """
    lines: list[Line] = []
    last_row = len(EMBLEM) - 1
    for index, (art, mask) in enumerate(zip(EMBLEM, EMBLEM_MASK, strict=True)):
        line: Line = []
        trail_seen = 0
        for column, (char, role) in enumerate(zip(art, mask, strict=True)):
            shown = (
                (role == "o" and index < outline_rows)
                or (role == "r" and ring)
                or (role == "x" and cross)
                or (role == "s" and trail)
                or (role == "n" and n is not None)
            )
            if not shown:
                line.append((" ", Paint.PLAIN, 0.0))
                continue
            if role == "s":
                paint = _TRAIL[trail_seen]
                trail_seen += 1
            elif role == "n" and n is not None:
                paint = n
            else:
                paint = _ROLES[role]
            if sweep is not None and column // 8 == sweep:
                paint = Paint.SWEEP
            line.append((char, paint, index / last_row))
        lines.append(line)
    return lines


def _beside(emblem: list[Line], text: dict[int, Line]) -> list[Line]:
    lines: list[Line] = []
    for index, row in enumerate(emblem):
        beside = text.get(index)
        if beside is None:
            lines.append(row)
        else:
            lines.append(row + _blank(EMBLEM_WIDTH - len(row) + GAP) + beside)
    return lines


def _emblem_stage(
    version: str,
    *,
    shadowed: bool,
    outline_rows: int = len(EMBLEM),
    ring: bool = True,
    cross: bool = True,
    sweep: int | None = None,
    trail: bool = True,
    n: Paint | None = Paint.N,
    revealed: float = 1.0,
    details: bool = True,
) -> list[Line]:
    """One stage of the LARGE or MEDIUM layout: the emblem with text beside it."""
    emblem = _emblem(
        outline_rows=outline_rows, ring=ring, cross=cross, sweep=sweep, trail=trail, n=n
    )
    top = 3
    text: dict[int, Line] = {}
    if revealed > 0:
        for offset, line in enumerate(_wordmark(shadowed=shadowed, revealed=revealed)):
            text[top + offset] = line
    if details:
        height = 6 if shadowed else 5
        word_width = len(_wordmark(shadowed=shadowed, revealed=0)[0])
        # Never wider than the wordmark, whatever the version.
        text[top + height + 1] = _fitted_tagline(version, word_width, parts=3)
    return _beside(emblem, text)


def _compact_stage(version: str, *, revealed: float, frame: bool, details: bool) -> list[Line]:
    """One stage of the COMPACT layout: the wordmark above a framed panel."""
    word = _wordmark(shadowed=False, revealed=revealed)
    width = len(word[0])
    lines = [_text(" ") + line for line in word]
    if not frame:
        return [*lines, [], [], []]
    inner = width - 2

    def boxed(content: Line) -> Line:
        padding = _blank(inner - 1 - len(content))
        left = _text(" │", Paint.FRAME) + _text(" ")
        return left + content + padding + _text("│", Paint.FRAME)

    return [
        *lines,
        _text(" ┌" + "─" * inner + "┐", Paint.FRAME),
        # At least one space before the right edge of the box.
        boxed(_fitted_tagline(version, inner - 2, parts=2) if details else []),
        _text(" └" + "─" * inner + "┘", Paint.FRAME),
    ]


def _ascii_shield(outline_rows: int, ring: bool, n: Paint | None) -> list[Line]:
    """The ASCII shield with only some parts shown."""
    last_row = len(ASCII_SHIELD) - 1
    shield: list[Line] = []
    for index, (art, mask) in enumerate(zip(ASCII_SHIELD, ASCII_MASK, strict=True)):
        line: Line = []
        for char, role in zip(art, mask, strict=True):
            shown = (
                (role == "o" and index < outline_rows)
                or (role == "r" and ring)
                or (role == "n" and n is not None)
            )
            if not shown:
                line.append((" ", Paint.PLAIN, 0.0))
            elif role == "n" and n is not None:
                line.append((char, n, 0.0))
            else:
                line.append((char, _ROLES[role], index / last_row))
        shield.append(line)
    return shield


def _ascii_stage(
    version: str,
    *,
    outline_rows: int,
    ring: bool = False,
    n: Paint | None = None,
    revealed: int = 0,
    rule: bool = False,
    details: bool = False,
    side_by_side: bool,
) -> list[Line]:
    """One stage of the ASCII layout."""
    shield = _ascii_shield(outline_rows, ring, n)
    text: dict[int, Line] = {}
    if revealed:
        width = len(ASCII_WORDMARK) - 1
        mark = ASCII_WORDMARK[:revealed]
        text[2] = [(char, Paint.WORD, column / width) for column, char in enumerate(mark)]
        if revealed < len(ASCII_WORDMARK):
            text[2] += _text("_", Paint.SWEEP)
    if rule:
        text[3] = _text("-" * len(ASCII_WORDMARK), Paint.FRAME)
    if details:
        text[4] = _text(f"v{version}", Paint.VERSION) + _text("  TCP connect scanner")
    if not side_by_side:
        below = [text.get(row, []) for row in (2, 3, 4)]
        return [*shield, [], *below]
    lines: list[Line] = []
    for index, row in enumerate(shield):
        beside = text.get(index)
        if beside is None:
            lines.append(row)
        else:
            lines.append(row + _blank(ASCII_SHIELD_WIDTH - len(row) + ASCII_GAP) + beside)
    return lines


def _emblem_stages(version: str, *, shadowed: bool) -> list[list[Line]]:
    stage = functools.partial(
        _emblem_stage, version, shadowed=shadowed, revealed=0.0, details=False
    )
    return [
        # 1. the shield outline draws in
        stage(outline_rows=8, ring=False, cross=False, trail=False, n=None),
        stage(ring=False, cross=False, trail=False, n=None),
        # 2. the radar ring and the crosshair activate
        stage(cross=False, trail=False, n=None),
        stage(trail=False, n=None),
        # 3. a restrained sweep passes across the emblem, leaving its trail
        stage(sweep=1, trail=False, n=None),
        stage(sweep=2, n=None),
        # 4. the N illuminates
        stage(n=Paint.N_DIM),
        stage(),
        # 5. the wordmark is revealed from the left
        stage(revealed=0.5),
        stage(revealed=1.0),
        # 6. the version comes last
        stage(revealed=1.0, details=True),
    ]


def _ascii_stages(version: str, columns: int) -> list[list[Line]]:
    side = columns >= ASCII_SIDE_BY_SIDE_COLUMNS
    full = len(ASCII_SHIELD)
    third = -(-len(ASCII_WORDMARK) // 3)  # ceiling division
    stage = functools.partial(_ascii_stage, version, side_by_side=side)
    lit = functools.partial(stage, outline_rows=full, ring=True, n=Paint.N)
    return [
        *(stage(outline_rows=rows) for rows in (3, 5, 7, full)),
        stage(outline_rows=full, ring=True),
        stage(outline_rows=full, ring=True, n=Paint.N_DIM),
        lit(),
        *(lit(revealed=third * step, rule=step == 3) for step in (1, 2, 3)),
        lit(revealed=len(ASCII_WORDMARK), rule=True, details=True),
    ]


def _stages(version: str, layout: Layout, columns: int) -> list[list[Line]]:
    """Every stage of the reveal for ``layout``; the last is the complete logo."""
    if layout is Layout.LARGE:
        return _emblem_stages(version, shadowed=True)
    if layout is Layout.MEDIUM:
        return _emblem_stages(version, shadowed=False)
    if layout is Layout.COMPACT:
        return [
            *(
                _compact_stage(version, revealed=fraction, frame=False, details=False)
                for fraction in (0.25, 0.5, 0.75, 1.0)
            ),
            _compact_stage(version, revealed=1.0, frame=True, details=False),
            _compact_stage(version, revealed=1.0, frame=True, details=True),
        ]
    return _ascii_stages(version, columns)


def _render_line(cells: Line, mode: ColourMode) -> str:
    """One line of text, coloured in runs, without trailing spaces.

    A space never starts a colour, and a space inside a coloured run keeps
    the run going, so each run costs one colour code and one reset.
    """
    while cells and cells[-1][0] == " ":
        cells = cells[:-1]
    parts: list[str] = []
    run: list[str] = []
    run_code: str | None = None

    def flush() -> None:
        text = "".join(run)
        parts.append(f"{ESC}[{run_code}m{text}{RESET}" if run_code else text)
        run.clear()

    for char, paint, t in cells:
        code = run_code if char == " " else sgr(paint, t, mode)
        if code != run_code and run:
            flush()
        run_code = code
        run.append(char)
    if run:
        flush()
    return "".join(parts)


# --- public interface ---------------------------------------------------------------


def art_characters() -> str:
    """Every non-ASCII character any layout uses, for an encoding check."""
    text = "".join(EMBLEM) + "┌┐└┘─│"
    for font in (_SHADOW_FONT, _SOLID_FONT):
        text += "".join("".join(rows) for rows in font.values())
    return "".join(sorted({char for char in text if not char.isascii()}))


def choose_layout(columns: int, *, unicode: bool) -> Layout:
    """The largest layout that fits ``columns``; ASCII without Unicode."""
    if not unicode:
        return Layout.ASCII
    if columns >= LARGE_COLUMNS:
        return Layout.LARGE
    if columns >= MEDIUM_COLUMNS:
        return Layout.MEDIUM
    if columns >= COMPACT_COLUMNS:
        return Layout.COMPACT
    return Layout.ASCII


def required_columns(layout: Layout, columns: int) -> int:
    """The narrowest terminal that still shows ``layout`` as chosen for ``columns``."""
    if layout is Layout.LARGE:
        return LARGE_COLUMNS
    if layout is Layout.MEDIUM:
        return MEDIUM_COLUMNS
    if layout is Layout.COMPACT:
        return COMPACT_COLUMNS
    if columns >= ASCII_SIDE_BY_SIDE_COLUMNS:
        return ASCII_SIDE_BY_SIDE_COLUMNS
    return MINIMUM_COLUMNS  # the stacked ASCII logo


def logo_frames(
    version: str, colour: ColourMode, layout: Layout, columns: int = 80
) -> tuple[tuple[str, ...], ...]:
    """Every frame of the reveal, each a tuple of rendered lines of equal count.

    The last frame is the complete logo, the one shown without animation.
    ``columns`` only matters for the ASCII layout (side by side or stacked).
    """
    stages = _stages(version, layout, columns)
    return tuple(tuple(_render_line(line, colour) for line in stage) for stage in stages)


def static_logo(frames: Sequence[Sequence[str]]) -> str:
    """The complete logo as text, followed by a blank line."""
    return "\n".join(frames[-1]) + "\n\n"


def _write(stream: TextIO, text: str) -> None:
    stream.write(text)
    stream.flush()


def show(stream: TextIO, text: str) -> bool:
    """Write the static logo. Returns ``False`` if writing failed."""
    try:
        _write(stream, text)
    except (OSError, ValueError):
        return False
    except BaseException:  # Ctrl+C part-way: never leave a colour switched on
        with contextlib.suppress(OSError, ValueError):
            _write(stream, RESET)
        raise
    return True


def _always_fits() -> bool:
    return True


def play(
    stream: TextIO,
    frames: Sequence[Sequence[str]],
    sleep: Callable[[float], None],
    fits: Callable[[], bool] = _always_fits,
) -> Outcome:
    """Draw the frames in place, ``FRAME_SECONDS`` apart.

    Before each redraw ``fits`` is asked whether the terminal is still large
    enough; if not, the frame drawn so far is erased and drawing stops with
    ``RESIZED``, the cursor left where the logo began, for the caller to
    show a logo that fits (or none). A write error stops it with
    ``FAILED``. Whatever happens, including Ctrl+C (``KeyboardInterrupt``
    propagates), colours are reset, the cursor is shown again and left at
    the start of a line.
    """
    finished = False
    try:
        for index, frame in enumerate(frames):
            if index == 0:
                text = HIDE_CURSOR + "".join(f"{line}\n" for line in frame)
            else:
                sleep(FRAME_SECONDS)
                up = f"{ESC}[{len(frame)}F"  # to the start of the frame's first line
                if not fits():
                    # Erase only the logo: from its first line down. A narrower
                    # terminal wraps its lines onto more rows, so going up this
                    # many never reaches the shell's text above it; a shorter
                    # one stops the cursor at the top row, and what has
                    # scrolled out of view stays in the scrollback.
                    _write(stream, up + ERASE_BELOW + RESET + SHOW_CURSOR)
                    finished = True
                    return Outcome.RESIZED
                text = up + "".join(f"{CLEAR_LINE}{line}\n" for line in frame)
            _write(stream, text)
        _write(stream, SHOW_CURSOR + "\n")
        finished = True
    except (OSError, ValueError):
        return Outcome.FAILED
    finally:
        if not finished:
            with contextlib.suppress(OSError, ValueError):
                _write(stream, RESET + SHOW_CURSOR + "\n")
    return Outcome.DONE
