# Network Scanner

A Python TCP network scanner built for learning cybersecurity fundamentals.

## Project Goals

- Learn socket programming
- Understand TCP/IP networking
- Practice secure coding
- Build a professional GitHub portfolio

## Status

🚧 Project setup completed.

Phase 1 (package foundation) of **NetSentinel** is in progress: the scanner is
being rebuilt as the `netsentinel` package under `src/`.

## Responsible use

Only scan systems you own or are explicitly authorized to test. By default
NetSentinel scans only loopback, RFC 1918 private IPv4 and IPv6 unique-local
addresses. Public addresses require `--allow-public`. Unspecified, multicast,
broadcast, reserved, link-local, CGNAT and documentation addresses are always
refused, as is any hostname whose DNS answers mix public and private addresses.

## Requirements

- Python 3.13 or newer
- No runtime dependencies (standard library only)

## Usage

From a source checkout (no installation needed):

```powershell
$env:PYTHONPATH = "src"
python -m netsentinel -p 22,80,443 127.0.0.1
python -m netsentinel -4 -p 1-1024 --format json -o report.json localhost
python -m netsentinel --help
```

```text
netsentinel [-h] [--version] -p PORTS [--timeout SEC]
            [--dns-timeout SEC] [-4 | -6] [--allow-public]
            [--format {text,json}] [-o FILE] [--force] [--show-closed]
            [-v] TARGET [TARGET ...]
```

- `-p/--ports` is required: `80`, `22,80,443` or `1-1024`. At most 1,024
  ports per run, and at most 1,024 probes (addresses x ports) in total, so a
  dual-stack `localhost` with `-p 1-1024` needs `-4` or `-6`.
- `--timeout` is the per-connection timeout (default 3 s, range 0.05-30 s).
- `--dns-timeout` bounds hostname resolution (default 5 s, range 0.05-30 s).
- Hostnames are resolved once; every unique address is scanned, and the
  scanner connects only to those resolved addresses.
- Every IPv4 and IPv6 answer is checked against the safety policy *before*
  `-4`/`-6` is applied: one unsafe answer refuses the whole run before any
  connection, even if the flag would have hidden it.
- Hostnames must be fully qualified (`host.example`, trailing dot allowed) or
  `localhost`; single-label names such as `printer` are rejected. Targets are
  compared case-insensitively, ignoring a trailing dot and IP spelling, so
  duplicates are scanned once.
- `-o FILE` writes the report inside `./reports` (created if missing).
  Relative names are taken relative to it. Paths outside it, `..`, UNC and
  device paths, Windows device names, alternate data streams and symlinks or
  junctions are refused. An existing report is only overwritten with
  `--force`. All of this is checked before scanning.
- Ctrl+C during scanning prints or writes the results completed so far,
  marked as interrupted, and exits with `130`.

Port states: `open` (connection accepted), `closed` (connection refused),
`filtered` (no answer before the timeout), `error` (other socket error, with
its error code) and `unresolved` (the hostname could not be resolved).

On Windows a refused connection takes about 2 seconds to be reported (the
SYN is retried). The 3 s default leaves room for this; with `--timeout` below
about 2 s, closed ports on Windows may appear as `filtered`. Windows Defender
Firewall may also silently drop probes, which then appear as `filtered`.

Exit codes: `0` scan completed, `1` internal error, `2` usage or validation
error, `3` safety refusal, `4` no target could be resolved, `130` interrupted.

Phase 1 scans sequentially. CIDR ranges, concurrency, rate limiting and CSV
output are planned for later phases.

## Development

```powershell
python -m pip install -e ".[dev]"
python -m pytest
```

The unit tests use fake sockets and fake DNS. Tests marked `loopback` open
real sockets bound only to `127.0.0.1` and `::1` (IPv6 tests are skipped when
`::1` is unavailable); skip them with `python -m pytest -m "not loopback"`.
No test contacts a LAN or public address.

The original interactive script, `scanner.py`, is kept at the repository root
as it was before Phase 1. It predates NetSentinel and has none of its
safeguards (no validation, timeout or target policy); use `netsentinel`
instead.