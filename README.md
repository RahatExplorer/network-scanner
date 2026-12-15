# Network Scanner

A Python TCP network scanner built for learning cybersecurity fundamentals.

## Status

🚧 Project setup completed.

Phase 1 (package foundation) of **NetSentinel** is complete: the scanner has
been rebuilt as the `netsentinel` package under `src/`. Phase 2 hardening
(stricter input validation, DNS and IPv6 safety fixes and boundary tests) is
implemented and under review; it adds no new scanning features.

## Responsible use

Only scan systems you own or are explicitly authorized to test. By default
NetSentinel scans only loopback, RFC 1918 private IPv4 and IPv6 unique-local
addresses. Public addresses require `--allow-public`. Unspecified, multicast,
broadcast, reserved, link-local, CGNAT and documentation addresses are always
refused. A hostname whose DNS answers mix public addresses with loopback or
private ones is always refused, even with `--allow-public`.

## Requirements

- Python 3.13 or newer
- No runtime dependencies (standard library only)

## Usage

From a source checkout (no installation needed):

```powershell
$env:PYTHONPATH = "src"
python -m netsentinel -p 22,80,443 127.0.0.1
python -m netsentinel -4 -p 1-1024 --format json -o report.json localhost
python -m netsentinel -p 1-1024 --format csv -o scan.csv 10.0.0.0/30
python -m netsentinel --help
```

```text
netsentinel [-h] [--version] -p PORTS [--timeout SEC]
            [--dns-timeout SEC] [--rate N] [--workers N] [-4 | -6]
            [--allow-public] [--format {text,json,csv}] [-o FILE] [--force]
            [--show-closed] [-v] TARGET [TARGET ...]
```

- `-p/--ports` is required: `80`, `22,80,443` or `1-1024`. At most 1,024
  ports per run, and at most 1,024 probes (addresses x ports) in total, so a
  dual-stack `localhost` with `-p 1-1024` needs `-4` or `-6`. Only digits,
  commas, hyphens and spaces are accepted: leading zeros (`080`), tabs and
  other control characters are rejected.
- A target may be a CIDR range: IPv4 `/22` or longer, IPv6 `/118` or longer
  (at most 1,024 addresses each), such as `10.0.0.0/30` or `fd00::/120`.
  The prefix must be plain decimal (no netmask form), the range must not
  have host bits set (`10.0.0.1/24` is refused), and IPv4-mapped IPv6
  ranges are refused. IPv4 ranges of `/30` and wider skip their network and
  broadcast addresses, which are listed on stderr (not in the report);
  `/31`, `/32` and IPv6 ranges (including the all-zeros address) keep every
  address. Ranges are never resolved, and every address in a range,
  including skipped ones, must pass the safety policy. An address named by
  more than one range or literal is scanned once, under the first target
  that names it. With ranges, the 1,024-probe limit counts unique addresses
  and is checked before any range is expanded or any name is looked up.
- `--timeout` is the per-connection timeout (default 3 s, range 0.05-30 s).
- `--dns-timeout` bounds hostname resolution (default 5 s, range 0.05-30 s).
- `--rate` limits how many probes start per second across the whole scan
  (default 10, range 0.1-100; it cannot be switched off). The first probe
  starts at once; each later probe's socket is created at least `1/N`
  seconds after the previous socket was created. The limit applies when the
  socket is created; the operating system decides exactly when the
  connection packet leaves. Time spent waiting for the limit is not part of
  a probe's `elapsed_ms`.
- `--workers` is how many probes may be in flight at once (default 1, range
  1-32). Workers never bypass `--rate`: every socket is still created
  through the same limiter, in port and address order, so more workers only
  help when probes wait for their timeout. For example `--rate 10 --workers
  8` still starts at most 10 probes per second, but up to 8 slow ones can
  wait for their timeout together. At most `N` sockets are open at a time.
  Results are always reported in the same order as with one worker. Names
  are still resolved one at a time, before any probe starts. With one
  worker no thread is started. `--workers` takes ASCII digits only
  (surrounding spaces are ignored); signs, decimals, exponents and leading
  zeros (`08`) are rejected.
- Both timeouts and `--rate` take plain decimal numbers only, such as `2`,
  `0.5` or `30` (surrounding spaces are ignored). Signs (`+2`), exponents
  (`1e1`), underscores (`1_0`), `inf`, `nan`, tabs, line breaks and
  non-ASCII whitespace are rejected.
- Hostnames are resolved once; every unique address is scanned, and the
  scanner connects only to those resolved addresses.
- Every IPv4 and IPv6 answer is checked against the safety policy *before*
  `-4`/`-6` is applied: one unsafe answer refuses the whole run before any
  connection, even if the flag would have hidden it. This includes answers
  that mix public addresses with loopback or private ones, and IPv6 answers
  carrying a zone identifier (such as `%eth0`).
- Hostnames must be fully qualified (`host.example`, trailing dot allowed) or
  `localhost`; single-label names such as `printer` are rejected, as are
  names with whitespace or invisible characters (such as a soft hyphen or a
  variation selector) and `xn--` labels that are not valid IDNA. ASCII `xn--`
  labels are checked with Python's standard-library IDNA 2003 codec, so
  "valid" means valid under IDNA 2003, not IDNA 2008. Targets are
  compared case-insensitively, ignoring a trailing dot and IP spelling, so
  duplicates are scanned once.
- `-o FILE` writes the report inside `./reports` (created if missing).
  Relative names are taken relative to it. Paths outside it, `..`, UNC and
  device paths, alternate data streams, paths ending in a separator or `.`,
  and symlinks or junctions are refused. Names below `./reports` must not
  contain control or invisible characters or `< > " | ? *`, be Windows
  device names, or end in a space or a dot (Windows would silently strip
  them). Directories above `./reports` in an absolute path are only checked
  for containment. An existing report is only overwritten with
  `--force`. All of this is checked before scanning.
- Ctrl+C during scanning prints or writes the results completed so far,
  marked as interrupted, and exits with `130`. With more than one worker no
  further probe starts, and probes already connecting are allowed to finish
  (each within `--timeout`); a notice on stderr says how many. A second
  Ctrl+C does not cut this short. The report then lists every completed
  probe in order and may have gaps where a probe did not finish; an
  unresolved-name row is kept only if every probe before it completed.
- `--format` is `text` (default), `json` or `csv`. The text report hides
  closed ports unless `--show-closed` is given; JSON and CSV always list
  every result and ignore `--show-closed`.

### CSV reports

`--format csv` writes one header row and then one row per result, in scan
order, with these columns:

```text
target,address,port,status,elapsed_ms,error_type,error_message,errno,winerror
```

- The header is always written, even when there are no results. There are
  no metadata rows: start and finish times and the "interrupted" flag are
  only in the text and JSON reports. An interrupted scan's CSV holds the
  completed rows; the exit code `130` and the stderr message say that it
  was interrupted.
- A missing value (no address, port, elapsed time or error) is an empty
  cell.
- `port`, `errno` and `winerror` are whole numbers. `elapsed_ms` always has
  exactly three decimals (`250.000`), never an exponent, and keeps a minus
  sign if an injected clock ran backwards (`-250.000`, `-0.000`). It is
  converted to a binary floating-point number first, so a whole number above
  2^53 (9,007,199,254,740,992) is written to the nearest representable value
  and can differ slightly from the JSON report. Numeric cells are never
  prefixed with `'`.
- Text cells (`target`, `address`, `status`, `error_type`,
  `error_message`) are made ASCII first, exactly like the text report:
  control, non-ASCII and invisible characters become backslash escapes
  (`\u00a0`, `\n`), and `\` itself becomes `\\`. Then, if a cell would
  start with `=`, `+`, `-` or `@` (after any leading spaces), a `'` is added
  in front so that spreadsheet programs treat it as text, not as a formula.
  The `'` is visible when the file is read as plain text.
- Lines end with `\n` in report files. On standard output the operating
  system's text mode applies, so Windows shows `\r\n` there.
- The whole report is checked before anything is written. A value that
  cannot be written safely (a wrong type, an infinite or NaN elapsed time,
  a port outside 1-65535) is reported as an error, exit code `1` (`130` if
  the scan had been interrupted), and no report is printed or written.
- Report files use the same `-o`, `./reports` and `--force` rules as the
  other formats.

Port states: `open` (connection accepted), `closed` (connection refused),
`filtered` (no answer before the timeout), `error` (other socket error, with
its error code) and `unresolved` (the hostname could not be resolved).

On Windows a refused connection takes about 2 seconds to be reported (the
SYN is retried). The 3 s default leaves room for this; with `--timeout` below
about 2 s, closed ports on Windows may appear as `filtered`. Windows Defender
Firewall may also silently drop probes, which then appear as `filtered`.

Name resolution uses the operating system's resolver, and inherits its
behaviour:

- On Windows, names ending in `.local` may be resolved with multicast DNS,
  which any device on the local network can answer. They are not blocked:
  every answer still goes through the safety policy before any connection.
- A name without a trailing dot may be tried with the system's DNS search
  suffixes appended, so `host.example` can resolve to `host.example.corp`.
  Add a trailing dot (`host.example.`) to ask for exactly that name.
- Internationalized names are converted with Python's built-in IDNA 2003
  codec, which maps a few names (for example ones with `ß`) differently from
  IDNA 2008 as used by some browsers.
- At most 8 lookups can be in flight per process. The limit is shared by all
  threads of a program that imports NetSentinel; when every slot is held by
  a lookup that has not returned, further lookups fail at once.
- A lookup returning more than 4,096 entries is treated as unresolved rather
  than partly checked. This limits NetSentinel's own processing only; it
  cannot limit what the system resolver allocates.

Exit codes: `0` scan completed, `1` internal error, `2` usage or validation
error, `3` safety refusal, `4` no target could be resolved, `130` interrupted.

By default scans run one probe at a time; `--workers` allows more.

When NetSentinel is used as a library with more than one worker, an injected
`ScanDeps.clock` (used for `elapsed_ms`) is called from several threads at
once and must be thread-safe. It is separate from the rate limiter's own
time source. `ScanDeps.notice`, if set, receives progress messages such as
the Ctrl+C notice above, always in the thread that called `run_scan`;
without it nothing is printed.

## Development

```powershell
python -m pip install -e ".[dev]"
python -m pytest
```

The unit tests use fake sockets and fake DNS. Tests marked `loopback` open
real sockets bound only to `127.0.0.1` and `::1` (IPv6 tests are skipped when
`::1` is unavailable); skip them with `python -m pytest -m "not loopback"`.
No test contacts a LAN or public address.

Continuous integration (`.github/workflows/ci.yml`) runs Ruff lint, the Ruff
format check, strict mypy and the full test suite with branch coverage on
Linux, macOS and Windows with Python 3.13. It uses a read-only token, no
repository secrets, actions pinned to commit SHAs, and the exact tool
versions in `.github/ci-constraints.txt`. CI runs no scans: like the local
suite, it uses only fakes and the loopback addresses.

The original interactive script, `scanner.py`, is kept at the repository root
as it was before Phase 1. It predates NetSentinel and has none of its
safeguards (no validation, timeout or target policy); use `netsentinel`
instead.
