# Network Scanner

A Python TCP network scanner built for learning cybersecurity fundamentals.

## Status

**NetSentinel** 0.1.0 (alpha), an installable `netsentinel` package with a
`netsentinel` command. Phases 1-5 are complete and merged:

- Phase 1: the original script rebuilt as a package under `src/`.
- Phase 2: hardening (stricter input validation, DNS and IPv6 safety fixes
  and boundary tests).
- Phase 3: CIDR targets, rate limiting, bounded concurrent probing
  (`--workers`) and CSV reports.
- Phase 4: port-based service names, opt-in banner collection, built-in
  scan profiles, evidence-based host discovery, error categories in
  reports, and a security review with its fixes (prompt Ctrl+C during
  banner pacing on Windows, escaped argument errors).

Phase 5 (reliability and architectural consolidation) consisted of:

- P5.1: oversized scans of literal addresses and ranges are refused before
  any DNS lookup; if the report file cannot be written, the error goes to
  stderr and the report to stdout instead; report files are created
  owner-only (0600) on POSIX.
- P5.2: the text, JSON and CSV report formats are documented in
  [docs/report-formats.md](docs/report-formats.md), the JSON report has a
  JSON Schema shipped with the package, and reference reports in
  `tests/golden/` pin the exact output.
- P5.3: an internal refactor of the scan pipeline, with no change in
  behaviour; tests now check every summary field on every finished and
  interrupted path, and that the scan never parses, resolves or
  safety-checks a target again once planning is done.
- P5.4: a fix for finding F-07: an `errno` or `winerror` taken from an
  exception that is not exactly an integer (such as a boolean) is now
  reported as `null`. Error codes taken from exceptions therefore stay
  valid under the JSON schema and no longer stop the CSV report from
  being written.

NetSentinel is a TCP connect scanner: it reports whether each port accepted
a connection, and names the service conventionally used on each open port's
number (see [Service names](#service-names)). That name is an inference from
the port number, not a confirmation of the application. With `--banner` it
also collects the banner each open port sends on its own after a new
connection (see [Banner collection](#banner-collection)); it never sends
anything to the port. Instead of a port list, `--profile` scans one of four
fixed, built-in port lists (see [Scan profiles](#scan-profiles)).
`--discover` adds a per-address summary of what those same TCP results show
(see [Host discovery](#host-discovery)); it sends no probes of its own and
never declares a host offline. Every error in a report also gets a cause
category derived from its error codes (see
[Error categories](#error-categories)).
NetSentinel does not identify products or versions, probe application
protocols, or use ICMP, ARP or UDP. It is not published on PyPI;
install it from a checkout of this repository.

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

## Installation

Install into a virtual environment from a checkout of this repository
(Windows PowerShell shown; on Linux and macOS activate with
`source .venv/bin/activate`):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install .
netsentinel --version
```

This installs the `netsentinel` command and the `netsentinel` package. It
installs no runtime dependencies; pip downloads the build backend
(Hatchling) from PyPI to build the package.

## Usage

### Installed

After installation (see above, with the virtual environment activated), use
the `netsentinel` command:

```powershell
netsentinel -p '22,80,443' 127.0.0.1
netsentinel -4 -p 1-1024 --format json -o report.json localhost
netsentinel -p 1-1024 --format csv -o scan.csv 10.0.0.0/30
netsentinel --profile quick 127.0.0.1
netsentinel --list-profiles
netsentinel --help
```

`python -m netsentinel` takes the same arguments in the installed
environment, for example `python -m netsentinel --version`.

In PowerShell, quote port lists that contain commas (`-p '22,80,443'`):
unquoted, PowerShell splits them into separate arguments.

When stdout and stderr are both an interactive terminal, NetSentinel shows
a startup logo on stderr before it scans: a shield emblem and the
NETSENTINEL wordmark in a violet, magenta and blue gradient, sized to the
terminal's width (a small ASCII version where the terminal is narrow or its
encoding cannot show block characters), revealed in about a second where
the terminal supports ANSI escape sequences. It is never shown
when either stream is redirected or piped, or with `TERM=dumb`. It is also
never shown for `--help`, `--version` or `--list-profiles`, for errors in
the command line itself (an unknown or incomplete option), or for an
invalid `-o` path, port list, profile, timeout, rate or worker count. It can
appear before an error about the targets themselves (an invalid target, the
wrong address family, too many targets or probes, a refused or unresolvable
address), because those are checked when the scan starts. It never appears
in a report. `--no-logo` turns it off, `--no-animation` shows it without
animating, and `--no-color` or the `NO_COLOR` environment variable turns
off its colors.

### From a source checkout, without installing

The `netsentinel` command exists only after installation. Without
installing, run the package with `python -m netsentinel` from the
repository root, with `src` on the import path.

Windows PowerShell (`PYTHONPATH` stays set for the rest of the session;
remove it with `Remove-Item Env:PYTHONPATH`):

```powershell
$env:PYTHONPATH = "src"
python -m netsentinel -p '22,80,443' 127.0.0.1
python -m netsentinel --help
```

Linux and macOS (the variable applies only to that one command):

```sh
PYTHONPATH=src python3 -m netsentinel -p 22,80,443 127.0.0.1
PYTHONPATH=src python3 -m netsentinel --help
```

```text
netsentinel [-h] [--version] [--list-profiles]
            (-p PORTS | --profile PROFILE) [--timeout SEC]
            [--dns-timeout SEC] [--rate N] [--workers N] [-4 | -6]
            [--allow-public] [--banner] [--discover]
            [--format {text,json,csv}] [-o FILE] [--force] [--show-closed]
            [-v] TARGET [TARGET ...]
```

- Every scan needs exactly one of `-p/--ports` or `--profile`; there is no
  default port list. Giving neither, or both, is a usage error (exit code
  `2`), and nothing is scanned.
- `-p/--ports` takes `80`, `22,80,443` or `1-1024`. At most 1,024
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
  that names it. The 1,024-probe limit counts the unique addresses of all
  literal addresses and ranges, and is checked before any range is expanded
  or any name is looked up; it is checked again once the names are resolved.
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
- Report files are created readable and writable by their owner only: mode
  `0600` on Linux and macOS, both when a new file is created and when
  `--force` replaces one (a umask can only make it stricter). On Windows the
  file gets the permissions it inherits from its directory.
- If the report file cannot be written after the scan (for example the disk
  is full, or the path was changed during the scan), the error is shown on
  stderr and the complete report is written to stdout instead, so the
  results are not lost. Nothing else is written to stdout. The exit code is
  `1` (`130` if the scan was interrupted).
- Ctrl+C during scanning prints or writes the results completed so far,
  marked as interrupted, and exits with `130`. With more than one worker no
  further probe starts, and probes already connecting are allowed to finish
  (each within `--timeout`); a notice on stderr says how many. A second
  Ctrl+C does not cut this short. The report then lists every completed
  probe in order and may have gaps where a probe did not finish; an
  unresolved-name row is kept only if every probe before it completed.
- `--profile NAME` scans the ports of a built-in profile (`quick`, `web`,
  `common` or `infrastructure`) and `--list-profiles` lists them; see
  [Scan profiles](#scan-profiles).
- `--banner` collects the banner of each open port after the scan; see
  [Banner collection](#banner-collection). It is off by default.
- `--discover` classifies each scanned address from the scan's own TCP
  results; see [Host discovery](#host-discovery). It is off by default and
  adds no probes.
- `--format` is `text` (default), `json` or `csv`. The text report hides
  closed ports unless `--show-closed` is given; JSON and CSV always list
  every result and ignore `--show-closed`.
- JSON reports have `"schema_version": 1`. Within version 1, new keys may be
  added (as `service`, `service_basis`, the `banner_*` keys, the
  top-level `scan_profile`, `banner_interrupted` and `error_counts`, the
  `category` key at the end of each error object and, with `--discover`
  only, the top-level `host_discovery` were);
  existing keys keep their names, order, types and meaning. A change that removes, renames or
  redefines a key would increase the version.
- The full contract for all three formats (every JSON key and CSV column,
  escaping, empty values, line endings and the compatibility rules) is in
  [docs/report-formats.md](docs/report-formats.md). The JSON report is
  described by a JSON Schema installed with the package,
  `netsentinel/report.schema.json`, and reference reports in
  `tests/golden/` pin the exact output.

### CSV reports

`--format csv` writes one header row and then one row per result, in scan
order, with these columns:

```text
target,address,port,status,elapsed_ms,error_type,error_message,errno,winerror,service,service_basis,banner_status,banner,banner_bytes,banner_truncated,banner_error_type,banner_error_message,scan_profile,error_category,banner_error_category
```

The first nine columns are unchanged from earlier versions, in the same
order. `service` and `service_basis` were added after them (see
[Service names](#service-names)), then the six `banner_*` columns (see
[Banner collection](#banner-collection)), then `scan_profile` (see
[Scan profiles](#scan-profiles)), then `error_category` and
`banner_error_category` (see [Error categories](#error-categories)). New
columns are only ever added at the end. A program that reads columns by
position or by name keeps working; one that rejects unknown columns, or
compares the whole header, must be updated for each added column. With `--discover` only, one more column follows, `host_classification`
(see [Host discovery](#host-discovery)); without it the header is exactly
the one above.

- The header is always written, even when there are no results. There are
  no metadata rows: start and finish times and the "interrupted" flag are
  only in the text and JSON reports. The scan profile, the one run-wide
  value in CSV, is repeated in the `scan_profile` cell of every row. An interrupted scan's CSV holds the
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
  `error_message`, `service`, `service_basis`, `banner_status`, `banner`,
  `banner_error_type`, `banner_error_message`, `error_category`,
  `banner_error_category`) are made ASCII first,
  exactly like the text report:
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

### Scan profiles

A scan profile is a fixed, built-in list of TCP ports that you can scan
instead of writing a port list with `-p`:

| Profile | Ports | Intended for |
|---|---|---|
| `quick` | 20 | frequently used ports for remote access, mail, name service, file sharing, databases and web servers |
| `web` | 20 | ports often used by web servers, application servers, proxies and web administration interfaces |
| `common` | 50 | ports often used by widely deployed TCP services |
| `infrastructure` | 27 | ports often used by directory, authentication, file-sharing, database, cache and remote-management services |

```powershell
netsentinel --list-profiles
netsentinel --profile quick 127.0.0.1
netsentinel --profile web --banner 127.0.0.1
netsentinel --profile infrastructure --workers 4 --rate 5 10.0.0.0/28
```

- `--list-profiles` prints every profile with its complete port list and
  exits with `0`. It needs no target, and nothing is resolved, scanned,
  created or written. Like `--version`, it acts as soon as it is read:
  anything after it on the command line is not looked at.
- `--profile` and `-p` cannot be combined, and `--profile` may be given only
  once; either mistake is a usage error (exit code `2`) rather than one
  choice silently winning. Profile names are lower case and must be spelled
  exactly; anything else is refused with the list of valid names.
- Without `--profile`, nothing changes: `-p` is still needed, and reports
  are exactly as before except for the `scan_profile` field (`null` in JSON,
  an empty CSV cell). Ports given with `-p` are always reported as explicit
  ports, even if they happen to match a profile.
- A profile only chooses the ports. Its ports go through the same checks as
  ports given with `-p`, and every other rule still applies: the safety
  policy and `--allow-public`, target and CIDR checks, the limits of 1,024
  ports and 1,024 probes per run, `--rate`, `--workers`, `--timeout` and
  `-4`/`-6`. A profile across a CIDR range multiplies quickly: `common` (50
  ports) reaches the 1,024-probe limit at 21 addresses, so a `/27` is refused
  before anything is scanned.
- With `--banner`, banners are collected from the open ports a profile scan
  found, under the same rules as with `-p` (see
  [Banner collection](#banner-collection)): one new connection per open
  port, sharing the 1,024-connection limit with the scan. With the larger
  profiles across a range, that limit can leave no room for banners. Banner
  collection is an active interaction that the services may log.
- Reports name the profile in every format: a `Profile:` line after the
  start and finish times in the text report (for example
  `Profile:  quick (20 built-in ports)`), a top-level `"scan_profile"` key
  (the name, or `null` without a profile) right after `results` in JSON,
  and the CSV column `scan_profile` (the name, or empty) right after the
  banner columns. The JSON `schema_version` stays `1`.

Limitations: the lists are fixed and cannot be changed, extended or loaded
from a file. They cover a small number of commonly used ports and are not a
complete inventory of any kind of service: a service on another port is not
scanned. A port in a profile says nothing about what is running there. It
may be closed, filtered or used by a different service, and an open port is
reported with its conventional service name only, never as verified (see
[Service names](#service-names)). Choose profiles and targets you are
authorized to scan; a profile does not make any scan safer or more
permitted.

### Host discovery

`--discover` summarizes, for each scanned address, what the TCP results of
the same scan show. It is an interpretation of results already collected,
not a separate probe: it creates no socket, sends nothing, resolves nothing
and never adds a port. The ports given with `-p` or `--profile` are the only
evidence.

```sh
netsentinel --discover --profile quick 192.168.1.10
netsentinel --discover -p 22,80,443 10.0.0.0/29
netsentinel --discover -p 22,443 --format json -o hosts.json 10.0.0.5
```

Every address of every target gets one entry, in scan order (a name that
resolves to two addresses gets two; an unresolved name gets one, with no
address). Each planned port of an address counts as exactly one of: open
(the connection was accepted), closed (refused), filtered (timed out),
error (a local or network error, such as "no route to host" or "too many
open files"), or not tested (no result, because the scan was interrupted).
The classification follows from those counts, first rule that applies:

| Classification | Rule | What it means, and what it does not |
|---|---|---|
| `tcp_responsive` | at least one port open | Something accepted a TCP connection on a tested port. It does not identify the host or its operating system, and the endpoint may be a proxy or other middlebox. |
| `tcp_response_observed` | no port open, at least one closed | A refusal came back. It may come from a firewall, proxy or other middlebox rather than the host. |
| `no_response_observed` | every planned port filtered | Every tested port timed out, with nothing missing. This is **not** "offline" or "does not exist": filtering, a firewall, or simply unused ports look the same. |
| `inconclusive` | anything else | Nothing was seen, and errors, untested ports or a failed lookup leave the evidence incomplete. |

Errors, untested ports and unresolved targets are never counted as
timeouts, so they can never produce `no_response_observed`. Each entry also
lists its gaps: `unresolved`, `probe_error`, `not_tested`. An address with
an open or closed port keeps that classification even if it has gaps.

Reports, only with `--discover` (without it every format is unchanged):

- **Text:** a "Host discovery" section at the end, with each address's
  classification and evidence (`1 open (22), 19 closed; 20/20 ports tested`),
  a count per classification and notes on what the classifications cannot
  show.
- **JSON:** a top-level `host_discovery` object, after every other key, with
  `counts` (per classification) and `hosts`, one object per address:
  `target`, `address`, `classification`, `ports_planned`, `ports_tested`,
  `open`, `closed`, `filtered`, `error`, `not_tested`, `open_ports`,
  `complete` and `gaps`. `schema_version` stays `1`.
- **CSV:** one extra last column, `host_classification`, holding the
  classification of each row's target and address. The counts and gaps are
  only in the text and JSON reports. An address with no result at all (only
  possible after Ctrl+C) has no CSV row, so it appears only in text and JSON.
  Still one report, one file.

Safety and limits are exactly those of the scan: the same target checks,
`--allow-public` rule, 64-target and 1,024-connection limits, rate limit,
workers and timeouts. A scan over the connection limit is refused before
any connection, so no host is ever left half-scanned by the limit. With
`--banner`, banner connections never change a port result, so they never
change a classification; skipped banners do not either. After Ctrl+C the
report covers every planned address: probes that did not run are counted as
not tested, so an interrupted host is `inconclusive` unless something
already answered. If Ctrl+C arrives during banner collection the port
results, and so the classifications, are complete.

Limitations: only TCP connect results are used; there is no ICMP, ARP or
UDP. Few ports mean little evidence: `no_response_observed` after three
ports says much less than after fifty. A timeout can also come from a slow
network or a `--timeout` that is too short (on Windows a refusal takes about
2 s; see below). The classification is about addresses, not machines: two
addresses of one machine are two entries, and one address can front many
machines.

### Error categories

Every error in a report gets a category that says what kind of failure its
error codes show. The category is worked out when the report is written,
from the error information already recorded; nothing is probed or looked
up again, and the raw error (type, message, `errno`, `winerror`) is always
kept next to it. The message text is never used: Windows may translate it.

| Category | Errors it covers | Recorded evidence used |
|---|---|---|
| `resolution_failed` | a target that gave no usable address | NetSentinel's `ResolutionError` |
| `resolution_timeout` | a lookup that did not finish within `--dns-timeout` | `ResolutionTimeout` |
| `resolution_capacity` | a lookup not started because every lookup slot was busy | `ResolutionCapacityError` |
| `permission_denied` | this computer refused the attempt (local firewall or policy) | `EACCES`, `EPERM`, `WSAEACCES` |
| `local_resources` | this computer ran out of sockets, buffers or memory | `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, `WSAEMFILE`, `WSAENOBUFS` |
| `address_unavailable` | this computer cannot use the address or its family | `EADDRNOTAVAIL`, `EAFNOSUPPORT` and their `WSA` forms |
| `host_unreachable` | the host was reported unreachable, possibly by a router or firewall | `EHOSTUNREACH`, `EHOSTDOWN` and their `WSA` forms |
| `network_unreachable` | no route to the network, or a local network down | `ENETUNREACH`, `ENETDOWN` and their `WSA` forms |
| `connection_refused` | a refused connection (in practice a banner read: refused probes are `closed` results, not errors) | `ECONNREFUSED`, `WSAECONNREFUSED` |
| `connection_reset` | a connection reset or aborted, by the peer or on the way | `ECONNRESET`, `ECONNABORTED` and their `WSA` forms |
| `other` | anything else: missing, unrecognised or contradictory codes | — |

- **How codes are read.** Error numbers differ between systems (no route to
  host is 113 on Linux, 65 on macOS and 10065 on Windows), so `errno` is
  turned into its symbolic name with the running system's own table
  (Python's `errno.errorcode`), and `winerror` with a fixed table of
  Microsoft's Winsock numbers. If the two codes give different categories,
  the result is `other`. Lookup errors are recognised by NetSentinel's own
  error class name, which is never translated.
- **Deliberately `other`.** Timeouts (a banner connection that timed out),
  `EADDRINUSE`, `EINVAL` and any code not in the table are `other`, as is
  an error recorded without a code. A category is never guessed.
- **Cautious meaning.** `host_unreachable` and `network_unreachable` report
  what the network stack was told, often by a router or firewall; they do
  not prove that a host is down. The local categories (`permission_denied`,
  `local_resources`, `address_unavailable`) say nothing about the target.
- **Text:** when there is at least one error, an "Errors by cause" section
  follows the banner section (and comes before host discovery). It counts
  the categories of port errors, failed lookups and banner errors on
  separate lines, then explains each category shown in one fixed sentence.
  Reports without errors are unchanged.
- **JSON:** each error object (`error` and `banner_error`) ends with
  `"category"`. The top-level `error_counts` has three objects, `port`
  (results with status `error`), `resolution` (results with status
  `unresolved`) and `banner` (banner errors), each listing every category
  that source can have, zeros included, in a fixed order. `port` and
  `resolution` add up to the `error` and `unresolved` counts; a banner error
  belongs to an `open` result, so no error is counted twice.
- **CSV:** `error_category` (the category of the row's `error_type`, empty
  when there is no error) and `banner_error_category` (empty when there is
  no banner error).

### Service names

Each `open` result is given the name of the service conventionally used on
its port number, from a built-in table of about 50 common TCP ports (for
example `22` → `ssh`, `25` → `smtp`, `80` → `http`, `443` → `https`, `3306`
→ `mysql`, `5432` → `postgresql`). The table is part of NetSentinel: it does
not use the operating system's services file or the network, so the same
port gives the same name on every system. Each port has one name.

- The name is an **inference from the port number only**. Nothing is sent
  to the port and no reply is read, so the application listening there is
  not verified: any program can use any port, and a conventional port may
  run something else entirely.
- Only `open` results get a name. `closed`, `filtered`, `error` and
  `unresolved` results never do. An open port that is not in the table has
  no name.
- Looking up names creates no connection and changes no other part of a
  result; scan limits, the rate limit and the number of connections are
  the same as without it.
- Text reports show a `SERVICE` column (empty when there is no name) and,
  when any name is shown, the line "Service names are inferred from the
  port number only; the application on the port was not verified."
- JSON results have `"service"` (the name or `null`) and `"service_basis"`
  (`"port"` when there is a name, otherwise `null`). CSV has the same two
  columns, empty when there is no name.

`--banner` (below) can show what a service says about itself, but it does
not change the service name: names always come from the port number.

### Banner collection

With `--banner`, after the scan has finished, NetSentinel opens **one new
TCP connection** to each `open` port and reads whatever the service sends on
its own, such as `SSH-2.0-OpenSSH_9.6` or `220 mail.example ESMTP`. It is off
by default.

- **Nothing is sent.** No request, no protocol greeting and no TLS
  handshake: the connection only reads. Services that wait for the client
  to speak first (HTTP, HTTPS and most TLS services) therefore send nothing
  and are reported as `timeout`.
- **It is still an active network interaction.** Each open port receives a
  second, real connection. Services, firewalls and intrusion-detection
  systems may log it; an SSH server, for example, may log a connection that
  sent no identification, and tools such as fail2ban can block the scanning
  host after repeated attempts. Only use it on systems you are authorized to
  test.
- **Reports may contain sensitive information.** Banners can reveal host
  names, software versions and other internal details; treat report files
  accordingly.
- **Bounded reading.** Reading stops at the first line feed (kept, with
  everything before it, including a `\r`), after 1,024 bytes, when the
  service closes the connection, or 2 seconds after connecting, whichever
  comes first. The 2 seconds is one deadline for the whole read, so a
  service that sends a byte now and then cannot keep it going. The
  connection itself uses `--timeout`.
- **Only planned addresses.** Banner connections go only to the resolved
  addresses the scan already checked against the safety policy; nothing is
  resolved again.
- **Same limits.** Banner connections are created through the same rate
  limiter as the probes (`--rate` continues without a gap or a burst) and
  run **one at a time**, whatever `--workers` says. They count toward the
  same limit of 1,024 connections per run: a scan of `N` probes leaves
  `1024 - N` banner connections. Open ports beyond that are marked
  `skipped`, and a notice on stderr says how many. A scan that already
  uses all 1,024 probes collects no banners.
- **Time.** Each open port can take up to `--timeout` plus 2 seconds. With
  many open ports this adds up (for example 50 open ports at the defaults
  could take up to about 4 minutes); a notice on stderr says how many ports
  will be read.
- **Port states never change.** A port that closed between the scan and its
  banner connection stays `open`, with banner status `error`.
- **Not verified.** A banner is whatever the service chose to send. It is
  evidence, not proof: any program can claim to be anything.

Banner statuses:

| Status | Meaning |
|---|---|
| `received` | At least one byte was read (`banner_truncated` is true if reading stopped at 1,024 bytes without a line feed). |
| `no_data` | Connected; the service closed the connection without sending anything. |
| `timeout` | Connected; nothing arrived within 2 seconds. |
| `error` | The new connection failed (for example refused), or failed before any byte arrived. |
| `skipped` | Not attempted: the 1,024-connection limit was reached. |
| `interrupted` | Not attempted or not finished, because of Ctrl+C. |
| `not_requested` | Shown for `open` results when `--banner` was not given. |

Closed, filtered, error and unresolved results have no banner status
(`null` in JSON, an empty cell in CSV).

Banners are untrusted data from the network and are always escaped the same
way: printable ASCII is kept, `\` becomes `\\`, and every other byte becomes
an escape such as `\r`, `\n`, `\x1b` or `\xe9`. No terminal control character
from a banner can reach your terminal, a JSON consumer or a spreadsheet, and
the exact bytes can always be recovered from the escaped text. Banner
content is never written to the log, even with `-v`.

- **Text:** a "Banners" section after the summary lists each open port as
  `address:port  status  banner`, showing at most the first 100 bytes of
  each banner (followed by `...`). Without `--banner` the text report is
  unchanged.
- **JSON:** each result has `banner_status`, `banner` (the escaped text, or
  `null`), `banner_bytes` (the number of bytes read), `banner_truncated`
  and `banner_error` (with `errno`, `winerror` and `category`). The
  top-level `banner_interrupted` (always present, see below) is the only
  top-level key about banners.
- **CSV:** the six `banner_*` columns; the banner cell also gets the
  formula guard. A banner error's `errno` and `winerror` are only in JSON;
  its category is in `banner_error_category`.

Ctrl+C during banner collection keeps every port result and every banner
read so far, marks the rest `interrupted`, prints the report and exits with
`130`. The report and the stderr message say that banner collection did not
finish and that the port results are complete; in JSON, `interrupted` and
`banner_interrupted` are both `true`. If the scan itself is interrupted, no
banner is read, open ports are marked `interrupted` and
`banner_interrupted` is `false`: the per-result `banner_status` is the same
in both cases, so only `banner_interrupted` tells them apart.

With `--workers` above 1 and a low `--rate`, Ctrl+C during banner
collection may take effect only when the current wait for the rate limit
ends, which is at most `1/rate` seconds (10 s at `--rate 0.1`); this has
not been verified on every operating system. On Windows a Ctrl+C during a
connection or a read may also wait for that step's own timeout.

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

Install the package in editable mode with the development tools, at the
exact versions CI uses:

```powershell
python -m pip install -e ".[dev]" -c .github/ci-constraints.txt
python -m ruff check .
python -m ruff format --check .
python -m mypy --strict
python -m pytest
```

Without the constraints file pip installs the newest tool releases, which
may report different results from CI.

To check the package build as CI does, install the pinned build tools, build
the sdist and wheel into `dist/` and point the packaging tests at them:

```powershell
python -m pip install -c .github/ci-constraints.txt build hatchling
python -m build --no-isolation --outdir dist .
$env:NETSENTINEL_DIST_DIR = "dist"
python -m pytest tests/test_packaging.py
```

The packaging tests check the files in the sdist and wheel (including
`py.typed`) and their metadata, then install the wheel into a fresh virtual
environment without network access and run `netsentinel` and
`python -m netsentinel` from outside the checkout. Without
`NETSENTINEL_DIST_DIR` those tests are skipped.

The unit tests use fake sockets and fake DNS. Tests marked `loopback` open
real sockets bound only to `127.0.0.1` and `::1` (IPv6 tests are skipped when
`::1` is unavailable); skip them with `python -m pytest -m "not loopback"`.
No test contacts a LAN or public address.

Continuous integration (`.github/workflows/ci.yml`) runs Ruff lint, the Ruff
format check, strict mypy, the package build and the full test suite with
branch coverage, including the packaging tests above, on Linux, macOS and
Windows with Python 3.13. It uses a read-only token, no
repository secrets, actions pinned to commit SHAs, and the exact tool
versions in `.github/ci-constraints.txt`. CI runs no scans: like the local
suite, it uses only fakes and the loopback addresses.

The original interactive script, `scanner.py`, is kept at the repository root
as it was before Phase 1. It predates NetSentinel and has none of its
safeguards (no validation, timeout or target policy); use `netsentinel`
instead.
