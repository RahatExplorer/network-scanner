"""The NetSentinel startup logo and its short reveal animation. Private.

The logo is a shield with a radar ring and a stylized N, next to the
NetSentinel wordmark, the version and the authorization reminder. It is
plain ASCII, so it shows correctly on any console code page, and it is
still recognizable without colour or animation.

Only the command line uses this module, and only for an interactive
terminal: it writes to standard error, never to standard output or a
report. Colours are text colours only; the terminal's background is never
painted. Drawing errors (``OSError``, ``ValueError``) end the drawing
quietly, so they can never stop a scan.

The animation is a few frames redrawn in place, about half a second in
all: the shield outline draws itself from the top, the radar ring and then
the N appear inside it, a scanline reveals the wordmark, and the version
and reminder follow. It runs before the scan starts, in the calling
thread, with an injected ``sleep``.
"""

import contextlib
import enum
from collections.abc import Callable, Sequence
from typing import Final, TextIO

from netsentinel._terminal import ColourMode

FRAME_SECONDS: Final = 0.055

ESC: Final = "\x1b"
RESET: Final = f"{ESC}[0m"
HIDE_CURSOR: Final = f"{ESC}[?25l"
SHOW_CURSOR: Final = f"{ESC}[?25h"
CLEAR_LINE: Final = f"{ESC}[2K"

WORDMARK: Final = "N E T S E N T I N E L"
REMINDER: Final = "Only scan systems you are authorized to test."

# The shield. Each character's role is given by the mask below it:
# o = shield outline, r = radar ring and crosshair, n = the stylized N.
SHIELD: Final = (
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
SHIELD_MASK: Final = (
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
SHIELD_WIDTH: Final = 15  # the widest row of SHIELD
GAP: Final = 5
# Rows of the shield beside which the text lines sit.
WORDMARK_ROW: Final = 2
RULE_ROW: Final = 3
VERSION_ROW: Final = 4
REMINDER_ROW: Final = 6
# Wide enough for the shield, the gap and the reminder side by side, plus
# one column so the longest line never touches the right edge.
SIDE_BY_SIDE_COLUMNS: Final = 66


class Style(enum.Enum):
    """The role of a piece of the logo, which decides its colour."""

    PLAIN = "plain"
    OUTLINE = "outline"
    RING = "ring"
    N = "n"
    N_DIM = "n-dim"
    WORD = "word"
    RULE = "rule"
    SCAN = "scan"


# Select Graphic Rendition parameters for each style in each colour mode.
# Electric violet #8B5CF6, neon purple #A855F7 and a dim violet #6D28D9;
# the wordmark is bold in the terminal's own text colour (white on the
# black background the design assumes, still readable on a light one).
_TRUECOLOR: Final = {
    Style.OUTLINE: "38;2;139;92;246",
    Style.RING: "38;2;109;40;217",
    Style.N: "1;38;2;168;85;247",
    Style.N_DIM: "38;2;109;40;217",
    Style.WORD: "1",
    Style.RULE: "38;2;139;92;246",
    Style.SCAN: "38;2;168;85;247",
}
_EXTENDED: Final = {
    Style.OUTLINE: "38;5;99",
    Style.RING: "38;5;55",
    Style.N: "1;38;5;135",
    Style.N_DIM: "38;5;55",
    Style.WORD: "1",
    Style.RULE: "38;5;99",
    Style.SCAN: "38;5;135",
}
_BASIC: Final = {
    Style.OUTLINE: "35",
    Style.RING: "35",
    Style.N: "1;95",
    Style.N_DIM: "35",
    Style.WORD: "1",
    Style.RULE: "35",
    Style.SCAN: "95",
}
PALETTES: Final[dict[ColourMode, dict[Style, str]]] = {
    ColourMode.NONE: {},
    ColourMode.BASIC: _BASIC,
    ColourMode.EXTENDED: _EXTENDED,
    ColourMode.TRUECOLOR: _TRUECOLOR,
}

_MASK_STYLES: Final = {"o": Style.OUTLINE, "r": Style.RING, "n": Style.N}

type Cell = tuple[str, Style]
type Line = list[Cell]


def _shield_rows(outline_rows: int, ring: bool, n_style: Style | None) -> list[Line]:
    """The shield with only some parts shown, one list of cells per row."""
    rows: list[Line] = []
    for index, (art, mask) in enumerate(zip(SHIELD, SHIELD_MASK, strict=True)):
        cells: Line = []
        for char, role in zip(art, mask, strict=True):
            style = _MASK_STYLES.get(role)
            shown = (
                (style is Style.OUTLINE and index < outline_rows)
                or (style is Style.RING and ring)
                or (style is Style.N and n_style is not None)
            )
            if not shown:
                cells.append((" ", Style.PLAIN))
            elif style is Style.N and n_style is not None:
                cells.append((char, n_style))
            else:
                cells.append((char, style or Style.PLAIN))
        rows.append(cells)
    return rows


def _text(text: str, style: Style) -> Line:
    return [(char, style) for char in text]


def _wordmark(revealed: int) -> Line:
    """The wordmark, revealed up to ``revealed`` characters, with a scanline."""
    if revealed >= len(WORDMARK):
        return _text(WORDMARK, Style.WORD)
    return _text(WORDMARK[:revealed], Style.WORD) + _text("_", Style.SCAN)


def _text_rows(version: str, revealed: int, rule: bool, details: bool) -> dict[int, Line]:
    """The text beside the shield, by shield row."""
    rows: dict[int, Line] = {}
    if revealed:
        rows[WORDMARK_ROW] = _wordmark(revealed)
    if rule:
        rows[RULE_ROW] = _text("-" * len(WORDMARK), Style.RULE)
    if details:
        rows[VERSION_ROW] = _text(f"v{version}  TCP connect scanner", Style.PLAIN)
        rows[REMINDER_ROW] = _text(REMINDER, Style.PLAIN)
    return rows


def _layout(shield: list[Line], text: dict[int, Line], *, side_by_side: bool) -> list[Line]:
    """Put the text beside the shield, or below it on a narrow terminal."""
    if side_by_side:
        lines: list[Line] = []
        for index, row in enumerate(shield):
            beside = text.get(index)
            if beside is None:
                lines.append(row)
            else:
                padding = _text(" " * (SHIELD_WIDTH - len(row) + GAP), Style.PLAIN)
                lines.append(row + padding + beside)
        return lines
    below = [text.get(row, []) for row in (WORDMARK_ROW, RULE_ROW, VERSION_ROW)]
    return [*shield, [], *below, [], text.get(REMINDER_ROW, [])]


def _stage(
    version: str,
    *,
    outline_rows: int,
    ring: bool = False,
    n_style: Style | None = None,
    revealed: int = 0,
    rule: bool = False,
    details: bool = False,
    side_by_side: bool,
) -> list[Line]:
    return _layout(
        _shield_rows(outline_rows, ring, n_style),
        _text_rows(version, revealed, rule, details),
        side_by_side=side_by_side,
    )


def _render_line(cells: Line, palette: dict[Style, str]) -> str:
    """One line of text, coloured in runs, without trailing spaces."""
    while cells and cells[-1][0] == " ":
        cells = cells[:-1]
    parts: list[str] = []
    run_style: Style | None = None
    run: list[str] = []

    def flush() -> None:
        if not run:
            return
        code = palette.get(run_style) if run_style is not None else None
        text = "".join(run)
        parts.append(f"{ESC}[{code}m{text}{RESET}" if code and text.strip() else text)
        run.clear()

    for char, style in cells:
        if style is not run_style:
            flush()
            run_style = style
        run.append(char)
    flush()
    return "".join(parts)


def logo_frames(version: str, colour: ColourMode, columns: int) -> tuple[tuple[str, ...], ...]:
    """Every frame of the reveal, each a tuple of rendered lines of equal count.

    The last frame is the complete logo, the one shown without animation.
    """
    side = columns >= SIDE_BY_SIDE_COLUMNS
    full = len(SHIELD)
    third = -(-len(WORDMARK) // 3)  # ceiling division
    stages = [
        # 1. the shield outline draws itself from the top
        *(_stage(version, outline_rows=rows, side_by_side=side) for rows in (3, 5, 7, full)),
        # 2. the radar ring, then the N fading in
        _stage(version, outline_rows=full, ring=True, side_by_side=side),
        _stage(version, outline_rows=full, ring=True, n_style=Style.N_DIM, side_by_side=side),
        _stage(version, outline_rows=full, ring=True, n_style=Style.N, side_by_side=side),
        # 3. a scanline reveals the wordmark
        *(
            _stage(
                version,
                outline_rows=full,
                ring=True,
                n_style=Style.N,
                revealed=third * step,
                rule=step == 3,
                side_by_side=side,
            )
            for step in (1, 2, 3)
        ),
        # 4. the version and the reminder
        _stage(
            version,
            outline_rows=full,
            ring=True,
            n_style=Style.N,
            revealed=len(WORDMARK),
            rule=True,
            details=True,
            side_by_side=side,
        ),
    ]
    palette = PALETTES[colour]
    return tuple(tuple(_render_line(line, palette) for line in stage) for stage in stages)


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
    return True


def play(stream: TextIO, frames: Sequence[Sequence[str]], sleep: Callable[[float], None]) -> bool:
    """Draw the frames in place, ``FRAME_SECONDS`` apart.

    Returns ``True`` once the complete logo is shown, ``False`` if writing
    failed (drawing then stops). Whatever happens, including Ctrl+C
    (``KeyboardInterrupt`` propagates), colours are reset, the cursor is
    shown again and the cursor is left on a fresh line.
    """
    finished = False
    try:
        for index, frame in enumerate(frames):
            if index == 0:
                text = HIDE_CURSOR + "".join(f"{line}\n" for line in frame)
            else:
                sleep(FRAME_SECONDS)
                up = f"{ESC}[{len(frame)}F"  # to the start of the frame's first line
                text = up + "".join(f"{CLEAR_LINE}{line}\n" for line in frame)
            _write(stream, text)
        _write(stream, SHOW_CURSOR + "\n")
        finished = True
    except (OSError, ValueError):
        return False
    finally:
        if not finished:
            with contextlib.suppress(OSError, ValueError):
                _write(stream, RESET + SHOW_CURSOR + "\n")
    return True
