"""Command-line interface.

``main`` returns an exit code and never calls ``sys.exit``; only
``__main__.py`` converts it into a process exit. No input is ever read from
the console.
"""

import argparse
import contextlib
import dataclasses
import logging
import os
import socket
import sys
import tempfile
import traceback
from collections.abc import Sequence
from pathlib import Path, PureWindowsPath
from typing import Any, Final, NoReturn, TextIO

from netsentinel import __version__
from netsentinel._branding import (
    Outcome,
    art_characters,
    choose_layout,
    logo_frames,
    play,
    required_columns,
    show,
    static_logo,
)
from netsentinel._terminal import (
    ColourMode,
    TerminalDeps,
    can_encode,
    colour_mode,
    enable_ansi,
    is_dumb,
    is_tty,
)
from netsentinel.config import (
    BANNER_MAX_BYTES,
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_RATE,
    DEFAULT_TIMEOUT,
    DEFAULT_WORKERS,
    MAX_RATE,
    MAX_TOTAL_PROBES,
    MAX_WORKERS,
    MIN_RATE,
    MIN_WORKERS,
    REPORTS_DIR,
    ScanConfig,
)
from netsentinel.errors import (
    NetSentinelError,
    NoResolvableTargets,
    ReportError,
    SafetyViolation,
    ValidationError,
)
from netsentinel.models import ScanSummary
from netsentinel.profiles import PROFILE_NAMES, describe_profiles, profile_ports
from netsentinel.reporter import FORMATS, render, sanitize_ascii
from netsentinel.service import ScanDeps, ScanInterrupted, ScanRequest, run_scan
from netsentinel.validator import (
    parse_dns_timeout,
    parse_ports,
    parse_rate,
    parse_timeout,
    parse_workers,
)

EXIT_OK: Final = 0
EXIT_INTERNAL_ERROR: Final = 1
EXIT_USAGE: Final = 2
EXIT_SAFETY_REFUSAL: Final = 3
EXIT_UNRESOLVED: Final = 4
EXIT_INTERRUPTED: Final = 130

PROG: Final = "netsentinel"

_DESCRIPTION = (
    "TCP connect scanner for IPv4 and IPv6. Scans loopback and private addresses; "
    "public addresses require --allow-public. Only scan systems you are authorized to test."
)
_EPILOG = (
    f"reports (-o) are written inside ./{REPORTS_DIR}. "
    "exit codes: 0 scan completed, 1 internal error, 2 usage or validation error, "
    "3 safety refusal, 4 no target could be resolved, 130 interrupted"
)

_WINDOWS_DEVICE_NAMES: Final = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        # Windows also reserves COM and LPT with a superscript 1, 2 or 3.
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
    }
)


class _ListProfiles(argparse.Action):
    """``--list-profiles``: print the built-in profiles and exit, like ``--version``.

    Runs while the arguments are parsed, so no target is needed and nothing
    after it is looked at: no scan, DNS lookup or socket can follow.
    """

    def __init__(self, option_strings: Sequence[str], dest: str, **kwargs: Any) -> None:
        super().__init__(option_strings, dest, nargs=0, default=argparse.SUPPRESS, **kwargs)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        sys.stdout.write(describe_profiles())
        parser.exit()


class _StoreProfileOnce(argparse.Action):
    """``--profile``: store the name, refusing a second ``--profile``.

    A repeated ``--profile`` is a usage error rather than "the last one
    wins", so the profile that is scanned is never a silent choice.
    """

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error("argument --profile: may only be given once")
        setattr(namespace, self.dest, values)


class _Parser(argparse.ArgumentParser):
    """An argument parser whose error messages are ASCII-escaped.

    argparse repeats unrecognized arguments as they were given, so control
    characters in them (escape sequences, CR, LF) would reach the terminal.
    The message is escaped like every other NetSentinel message; the usage
    text and exit code 2 are unchanged.
    """

    def error(self, message: str) -> NoReturn:
        super().error(sanitize_ascii(message))


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser. Has no side effects."""
    parser = _Parser(prog=PROG, description=_DESCRIPTION, epilog=_EPILOG, allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--list-profiles",
        action=_ListProfiles,
        help="list the built-in scan profiles and their ports, then exit",
    )
    # Exactly one of -p and --profile: neither or both is a usage error.
    port_source = parser.add_mutually_exclusive_group(required=True)
    port_source.add_argument(
        "-p",
        "--ports",
        metavar="PORTS",
        help="ports to scan, e.g. 80 or 22,80,443 or 1-1024 (at most 1024 ports)",
    )
    port_source.add_argument(
        "--profile",
        action=_StoreProfileOnce,
        choices=PROFILE_NAMES,
        metavar="PROFILE",
        help=(
            f"scan the ports of a built-in profile: {', '.join(PROFILE_NAMES)} "
            "(see --list-profiles); cannot be combined with -p"
        ),
    )
    parser.add_argument(
        "--timeout",
        metavar="SEC",
        default=str(DEFAULT_TIMEOUT),
        help=f"connect timeout in seconds, 0.05-30 (default {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--dns-timeout",
        metavar="SEC",
        default=str(DEFAULT_DNS_TIMEOUT),
        help=f"DNS lookup deadline in seconds, 0.05-30 (default {DEFAULT_DNS_TIMEOUT:g})",
    )
    parser.add_argument(
        "--rate",
        metavar="N",
        default=str(DEFAULT_RATE),
        help=(
            f"probe starts per second for the whole scan, {MIN_RATE:g}-{MAX_RATE:g} "
            f"(default {DEFAULT_RATE:g}); the first probe starts at once"
        ),
    )
    parser.add_argument(
        "--workers",
        metavar="N",
        default=str(DEFAULT_WORKERS),
        help=(
            f"probes in flight at once, {MIN_WORKERS}-{MAX_WORKERS} "
            f"(default {DEFAULT_WORKERS}); probe starts are still limited by --rate"
        ),
    )
    family = parser.add_mutually_exclusive_group()
    family.add_argument(
        "-4", dest="family", action="store_const", const=socket.AF_INET, help="IPv4 only"
    )
    family.add_argument(
        "-6", dest="family", action="store_const", const=socket.AF_INET6, help="IPv6 only"
    )
    parser.add_argument(
        "--allow-public",
        action="store_true",
        help="permit scanning public addresses you are authorized to test",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help=(
            "after the scan, open one new connection to each open port and read up to "
            f"{BANNER_MAX_BYTES} bytes the service sends on its own (nothing is sent); "
            f"these connections count toward the limit of {MAX_TOTAL_PROBES} per run"
        ),
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help=(
            "also classify each scanned address from the TCP results already collected "
            "(tcp_responsive, tcp_response_observed, no_response_observed or inconclusive); "
            "sends no extra probes. Silence never proves a host is offline"
        ),
    )
    parser.add_argument("--format", choices=FORMATS, default="text", help="report format")
    parser.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help=f"write the report to FILE inside ./{REPORTS_DIR}",
    )
    parser.add_argument("--force", action="store_true", help="overwrite an existing report file")
    parser.add_argument(
        "--show-closed", action="store_true", help="list closed ports in text output"
    )
    parser.add_argument(
        "-v", "--verbose", action="count", default=0, help="show diagnostic details"
    )
    parser.add_argument(
        "--no-logo",
        action="store_true",
        help=(
            "do not show the startup logo (it is only shown on stderr, and only when "
            "stdout and stderr are both terminals)"
        ),
    )
    parser.add_argument(
        "--no-animation",
        action="store_true",
        help="show the startup logo without animating it",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="do not use colors (setting the NO_COLOR environment variable does the same)",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        metavar="TARGET",
        help="IP address, CIDR range (IPv4 /22 or longer, IPv6 /118 or longer) or hostname",
    )
    return parser


class _AsciiFormatter(logging.Formatter):
    """Emits each record as exactly one ASCII line.

    The whole formatted record is escaped, so CR, LF and other control
    characters in a message (for example a resolver error text) appear as
    ``\\n``/``\\r`` escapes and cannot forge additional log lines.
    """

    def format(self, record: logging.LogRecord) -> str:
        return sanitize_ascii(super().format(record))


def _error(stream: TextIO, message: str) -> None:
    stream.write(f"{PROG}: error: {sanitize_ascii(message)}\n")


def _notice(stream: TextIO, message: str) -> None:
    stream.write(f"{PROG}: {sanitize_ascii(message)}\n")
    stream.flush()


def _with_notices(deps: ScanDeps | None, err: TextIO) -> ScanDeps:
    """Show the scan's progress notices on ``err`` unless a caller set its own."""
    scan_deps = deps if deps is not None else ScanDeps()
    if scan_deps.notice is not None:
        return scan_deps
    return dataclasses.replace(scan_deps, notice=lambda text: _notice(err, text))


def _terminal_size(terminal: TerminalDeps) -> tuple[int, int]:
    """The terminal's columns and lines; 80 by 24 if they cannot be read."""
    try:
        columns, lines = terminal.get_size()
    except Exception:  # noqa: BLE001 - the size only shapes the logo
        return 80, 24
    if not (isinstance(columns, int) and isinstance(lines, int)) or columns <= 0 or lines <= 0:
        return 80, 24
    return columns, lines


def _show_startup(
    args: argparse.Namespace, out: TextIO, err: TextIO, terminal: TerminalDeps
) -> None:
    """Show the startup logo on stderr, if this is an interactive terminal.

    Shown only when stdout and stderr are both terminals, ``--no-logo`` is
    not given and ``TERM`` is not ``dumb``, so nothing is added to
    redirected output or pipelines. The layout is the largest that fits the
    terminal's width; it is the ASCII logo if stderr's encoding cannot show
    the block and box-drawing characters. It is animated only when ANSI
    escape sequences can be used (on Windows: the console accepts
    virtual-terminal processing, which is switched back before returning),
    ``--no-animation`` is not given and the whole logo fits on screen;
    otherwise the static logo is shown, in colour only when ANSI works and
    neither ``--no-color`` nor ``NO_COLOR`` says otherwise. If the terminal
    becomes too narrow during the animation, a logo that fits is shown
    instead. Drawing errors only end the drawing; only ``KeyboardInterrupt``
    propagates. Runs before any DNS lookup or socket.
    """
    if args.no_logo or not (is_tty(out) and is_tty(err)):
        return
    environ = terminal.get_environ()
    if is_dumb(environ):
        return
    restore = None
    try:
        # No console functions means no ANSI. Inside the outer try, so a
        # Ctrl+C right after the console mode changes still restores it.
        with contextlib.suppress(Exception):
            restore = enable_ansi(terminal.get_kernel32())
        unicode = can_encode(err, art_characters())
        columns, lines = _terminal_size(terminal)
        layout = choose_layout(columns, unicode=unicode)
        ansi = restore is not None
        colour = colour_mode(environ) if ansi and not args.no_color else ColourMode.NONE
        frames = logo_frames(__version__, colour, layout, columns)
        needed = required_columns(layout, columns)
        if columns < needed:
            return  # too narrow for any logo
        height = len(frames[-1])

        def fits() -> bool:
            now_columns, now_lines = _terminal_size(terminal)
            return now_columns >= needed and now_lines > height + 1

        # Redrawing in place needs the whole logo on screen at once.
        if ansi and not args.no_animation and lines > height + 1:
            if play(err, frames, terminal.get_sleep(), fits) is Outcome.RESIZED:
                # The animation erased itself; show a static logo only if one
                # fits the terminal's new width and height.
                columns, lines = _terminal_size(terminal)
                layout = choose_layout(columns, unicode=unicode)
                frames = logo_frames(__version__, colour, layout, columns)
                if columns >= required_columns(layout, columns) and lines > len(frames[-1]) + 1:
                    show(err, static_logo(frames))
        else:
            show(err, static_logo(frames))
    finally:
        if restore is not None:
            restore()


def _is_link(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


# Characters Windows does not allow in file names (besides ``:``, ``/``, ``\\``
# and control characters, which are checked separately).
_WINDOWS_ILLEGAL_CHARS: Final = frozenset('<>"|?*')


def _check_report_text(raw: str, *, windows: bool = os.name == "nt") -> None:
    """Checks on the raw ``-o`` text that need no filesystem access.

    ``windows`` selects the platform rules; it defaults to the running system
    and is a parameter only so that both branches can be tested anywhere.
    """
    if not raw:
        raise ValidationError("output file name must not be empty")
    if "\x00" in raw:
        raise ValidationError("output file name contains a NUL character")
    if raw.startswith(("\\\\", "//")) or PureWindowsPath(raw).drive.startswith("\\\\"):
        raise ValidationError("UNC and device paths are not allowed for reports")
    windows_path = PureWindowsPath(raw)
    if windows_path.drive and not windows:
        # On POSIX "C:/x" or "C:\\x" is a relative name; it would create a
        # directory or file literally called "C:..." inside the reports dir.
        raise ValidationError(f"Windows drive paths are not valid on this system: {raw}")
    if windows_path.drive and not windows_path.root:
        raise ValidationError(f"drive-relative report paths are not allowed: {raw}")
    # pathlib drops a trailing separator or "." component, so "sub/" or "sub/."
    # would silently become a file named "sub".
    if raw.endswith(("/", "\\")) or raw == "." or raw.endswith(("/.", "\\.")):
        raise ValidationError(f"report path must name a file, not a directory: {raw}")
    for part in windows_path.parts[1:] if windows_path.anchor else windows_path.parts:
        if part == "..":
            raise ValidationError(f"report path must not contain '..': {raw}")


def _check_report_name(part: str, raw: str) -> None:
    """Checks on one path component below the reports directory."""
    if ":" in part:
        # Only names below the reports directory: an ancestor directory may
        # legitimately contain ":" on POSIX.
        raise ValidationError("alternate data streams are not allowed in report names")
    if not all(char.isprintable() for char in part):
        raise ValidationError(f"report path contains control or non-printable characters: {raw}")
    if any(char in _WINDOWS_ILLEGAL_CHARS for char in part):
        raise ValidationError(
            f'report path contains a character not allowed in file names (< > " | ? *): {raw}'
        )
    if part.split(".", maxsplit=1)[0].rstrip(" ").upper() in _WINDOWS_DEVICE_NAMES:
        raise ValidationError(f"report path uses a reserved device name: {raw}")
    if part != part.rstrip(" ."):
        # Windows silently strips trailing dots and spaces, so the name
        # checked here would not be the name that is written.
        raise ValidationError(f"report path components must not end with a space or a dot: {raw}")


def _check_report_names(segments: tuple[str, ...], raw: str) -> None:
    """Check every path segment below the reports directory.

    Each segment is re-split with Windows rules on its own, so a backslash
    separates names on every platform. Splitting segment by segment matters:
    joining them first would let a later segment that starts with ``\\`` or a
    drive (possible on POSIX, where both are ordinary name characters) reset
    the path and drop the earlier segments unchecked.
    """
    for segment in segments:
        windows_segment = PureWindowsPath(segment)
        for part in windows_segment.parts:
            _check_report_name(part, raw)
        if windows_segment.anchor:
            # A name such as "\report.txt" or "\\server\share" inside a POSIX
            # path: not a plain file name under Windows rules.
            raise ValidationError(f"report path components must be plain names: {raw}")


def resolve_report_path(raw: str, *, reports_dir: Path, force: bool) -> Path:
    """Validate ``-o FILE`` and return the absolute path to write.

    The report must end up inside ``reports_dir``. Relative names are taken
    relative to it. Rejected anywhere in the path: empty names, NUL, UNC and
    device paths, drive-relative paths, Windows drive paths on POSIX, ``..``
    components and a trailing separator or ``.`` (a directory, not a file).
    Rejected in the components below the reports directory: ``:``
    (alternate data streams), control and non-printable characters,
    ``< > " | ? *``, Windows device names (including COM/LPT with a
    superscript digit) and names ending in a space or a dot (Windows strips
    them). The directories above
    the reports directory, in an absolute path, are not judged by these name
    rules: they already exist and are only compared for containment. Also
    rejected: symlinks or junctions anywhere under the reports directory (or
    the directory itself), missing parent directories, and existing files
    unless ``force`` is set. A filesystem error while checking is reported as
    a validation error.

    Nothing is created here: the reports directory may not exist yet, and is
    only created by ``_write_report`` once the scan has run. The same checks
    are repeated there immediately before writing.

    Raises:
        ValidationError: if the path is not acceptable.
    """
    _check_report_text(raw)
    try:
        root = reports_dir.absolute()  # reads the working directory
        candidate = Path(raw)
        candidate = candidate if candidate.is_absolute() else root / candidate
        if not candidate.is_relative_to(root) or candidate == root:
            raise ValidationError(f"reports may only be written inside {root}")
        _check_report_names(candidate.relative_to(root).parts, raw)
        return _check_report_on_disk(root, candidate, force=force)
    except OSError as exc:
        reason = exc.strerror or exc
        raise ValidationError(f"could not check report path {raw}: {reason}") from exc


def _check_report_on_disk(root: Path, candidate: Path, *, force: bool) -> Path:
    """Link, containment and existence checks against the filesystem."""
    if _is_link(root):
        raise ValidationError(f"reports directory must not be a link: {root}")
    if root.exists() and not root.is_dir():
        raise ValidationError(f"reports path is not a directory: {root}")
    if not root.exists():
        # Not created yet: only a file directly inside it can be written.
        if candidate.parent != root:
            raise ValidationError(f"output directory does not exist: {candidate.parent}")
        return candidate

    # No component below the reports directory may be a symlink or junction,
    # whether or not it points back inside.
    current = root
    for part in candidate.relative_to(root).parts:
        current = current / part
        if _is_link(current):
            raise ValidationError(f"report path must not pass through a link: {current}")

    # Belt and braces: the fully resolved path must still be inside.
    real_root = root.resolve(strict=True)
    if not candidate.resolve(strict=False).is_relative_to(real_root):
        raise ValidationError(f"reports may only be written inside {root}")
    if not candidate.parent.is_dir():
        raise ValidationError(f"output directory does not exist: {candidate.parent}")
    if candidate.exists():
        if not candidate.is_file():
            raise ValidationError(f"output path is not a regular file: {candidate}")
        if not force:
            raise ValidationError(f"report {candidate} already exists; use --force to overwrite")
    return candidate


# Report files are readable and writable by their owner only. On POSIX they
# are created with this mode (a umask can only remove further bits); on
# Windows the mode only controls the read-only flag, and access follows the
# directory's inherited permissions.
REPORT_FILE_MODE: Final = 0o600


def _create_owner_only(path: str, flags: int) -> int:
    """``open`` opener: create the report file with ``REPORT_FILE_MODE``."""
    return os.open(path, flags, REPORT_FILE_MODE)


def _write_report(raw: str, text: str, *, reports_dir: Path, force: bool) -> Path:
    """Create the reports directory if needed, re-check the path, then write.

    The containment, link and junction checks of ``resolve_report_path`` run
    again here, immediately before the file is opened, so changes made while
    the scan was running are caught. A change in the short interval between
    this check and the open itself is not detected: that would need
    handle-relative file APIs, which the standard library does not offer on
    Windows. The final file is never followed if it is a link: without
    ``force`` it is created exclusively, with ``force`` it is replaced
    atomically from a temporary file in the same directory. Either way the
    new file is created with ``REPORT_FILE_MODE`` (``mkstemp`` uses the same
    mode for the temporary file).

    Raises:
        ReportError: if the directory cannot be created, the path no longer
            passes the checks, or writing fails.
    """
    try:
        root = reports_dir.absolute()  # reads the working directory
        root.mkdir()  # one level only; never creates parents
    except FileExistsError:
        pass  # whatever is there is checked below
    except OSError as exc:
        reason = exc.strerror or exc
        raise ReportError(f"could not create reports directory {reports_dir}: {reason}") from exc
    try:
        path = resolve_report_path(raw, reports_dir=reports_dir, force=force)
    except ValidationError as exc:
        raise ReportError(f"report not written: {exc}") from exc
    try:
        if not force:
            with open(
                path, "x", encoding="utf-8", newline="\n", opener=_create_owner_only
            ) as handle:
                handle.write(text)
            return path
        fd, temp_name = tempfile.mkstemp(prefix=".netsentinel-", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
            os.replace(temp_name, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temp_name)
            raise
    except FileExistsError as exc:
        raise ReportError(f"report {path} already exists; use --force to overwrite") from exc
    except OSError as exc:
        raise ReportError(f"could not write report to {path}: {exc.strerror or exc}") from exc
    return path


def _report_skipped(summary: ScanSummary, err: TextIO) -> None:
    """Name the network and broadcast addresses left out of IPv4 ranges.

    Written to stderr only; the report itself is unchanged.
    """
    skipped: dict[str, list[str]] = {}
    for item in summary.skipped:
        skipped.setdefault(item.target, []).append(f"{item.reason} address {item.address}")
    for target, parts in skipped.items():
        err.write(f"{PROG}: {sanitize_ascii(target)}: skipped {' and '.join(parts)}\n")


def _interrupted_message(summary: ScanSummary) -> str:
    if summary.banner_interrupted:
        return (
            "interrupted during banner collection; the port results are complete; "
            "reporting partial results"
        )
    return "interrupted; reporting partial results"


def _emit(
    summary: ScanSummary,
    args: argparse.Namespace,
    out: TextIO,
    err: TextIO,
) -> bool:
    """Render the report and print it, or write it to ``-o FILE``.

    Returns ``False`` if the report file could not be written. The results
    are not lost then: the error is shown on stderr and the same report
    follows on stdout, with nothing else written there. If stdout fails
    too, that is reported as a second error after the first.

    Raises:
        ReportError: the report could not be rendered (nothing is written).
    """
    _report_skipped(summary, err)
    report = render(summary, args.format, show_closed=args.show_closed)
    if args.output is None:
        out.write(report)
        return True
    try:
        path = _write_report(args.output, report, reports_dir=Path(REPORTS_DIR), force=args.force)
    except ReportError as exc:
        _error(err, str(exc))
        _notice(err, "writing the report to standard output instead")
        try:
            out.write(report)
            out.flush()
        except (OSError, ValueError) as stdout_exc:
            _error(err, f"could not write the report to standard output either: {stdout_exc}")
        return False
    err.write(f"{PROG}: report written to {sanitize_ascii(str(path))}\n")
    return True


# Maps each error class to its documented exit code in one place.
def main(  # noqa: PLR0911, PLR0912
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    deps: ScanDeps | None = None,
    terminal: TerminalDeps | None = None,
) -> int:
    """Run the command line and return the process exit code.

    ``terminal`` replaces the terminal access used for the startup logo
    (environment, sleep, Windows console functions, terminal size); it is
    meant for tests.
    """
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr

    parser = build_parser()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse exits for --help, --version and usage errors
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE

    logger = logging.getLogger("netsentinel")
    handler: logging.Handler | None = None
    previous_level = logger.level
    if args.verbose:
        handler = logging.StreamHandler(err)
        handler.setFormatter(_AsciiFormatter(f"{PROG}: %(levelname)s: %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)

    try:
        if args.output is not None:
            # Fail before scanning; nothing is created until the report is written.
            resolve_report_path(args.output, reports_dir=Path(REPORTS_DIR), force=args.force)
        # A profile becomes an ordinary port list before anything else happens.
        ports = parse_ports(args.ports) if args.profile is None else profile_ports(args.profile)
        config = ScanConfig(
            timeout=parse_timeout(args.timeout),
            dns_timeout=parse_dns_timeout(args.dns_timeout),
            allow_public=args.allow_public,
            family=args.family,
            rate=parse_rate(args.rate),
            workers=parse_workers(args.workers),
            banner=args.banner,
        )
        # The checks done here are complete: argparse errors, the -o path,
        # ports or profile, timeouts, rate and workers. Targets, the address
        # family and the probe limits are only checked inside run_scan, so
        # a refusal of those (exit 2, 3 or 4) can still follow the logo.
        _show_startup(args, out, err, terminal if terminal is not None else TerminalDeps())
        try:
            summary = run_scan(
                ScanRequest(
                    tuple(args.targets),
                    ports,
                    config,
                    profile=args.profile,
                    discover=args.discover,
                ),
                _with_notices(deps, err),
            )
        except ScanInterrupted as interrupted:
            err.write(f"{PROG}: {_interrupted_message(interrupted.summary)}\n")
            try:
                _emit(interrupted.summary, args, out, err)
            except NetSentinelError as exc:
                _error(err, str(exc))
            # Still 130 if the report file failed: the interruption is the
            # documented outcome of the run, and the report is on stdout.
            return EXIT_INTERRUPTED
        return EXIT_OK if _emit(summary, args, out, err) else EXIT_INTERNAL_ERROR
    except ValidationError as exc:
        _error(err, str(exc))
        return EXIT_USAGE
    except SafetyViolation as exc:
        _error(err, str(exc))
        return EXIT_SAFETY_REFUSAL
    except NoResolvableTargets as exc:
        _error(err, str(exc))
        return EXIT_UNRESOLVED
    except NetSentinelError as exc:
        _error(err, str(exc))
        return EXIT_INTERNAL_ERROR
    except KeyboardInterrupt:
        err.write(f"{PROG}: interrupted\n")
        return EXIT_INTERRUPTED
    except Exception as exc:  # noqa: BLE001 - last-resort guard for the CLI boundary
        _error(err, f"internal error: {type(exc).__name__}: {exc}")
        if args.verbose:
            for line in traceback.format_exc().splitlines():
                err.write(sanitize_ascii(line) + "\n")
        return EXIT_INTERNAL_ERROR
    finally:
        if handler is not None:
            logger.removeHandler(handler)
            logger.setLevel(previous_level)
