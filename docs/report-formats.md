# NetSentinel report formats

This document is the contract for the three report formats NetSentinel
writes: `text` (the default), `json` and `csv` (`--format`). It describes
`schema_version` 1.

The contract is enforced by tests:

- `tests/golden/` holds approved reference reports, rendered from fixed scan
  results, that the reports must match byte for byte;
- `src/netsentinel/report.schema.json` is a JSON Schema (draft 2020-12) for
  the JSON report. It is installed with the package, so a program can load
  it with
  `importlib.resources.files("netsentinel").joinpath("report.schema.json")`;
- `tests/test_report_contract.py` checks the reports against both, checks
  that a report with a key removed, renamed, retyped or added fails the
  schema, and checks that the schema's lists of values (statuses,
  categories, classifications, profiles) equal the code's.

## Rules shared by every format

- **ASCII only.** Every character outside printable ASCII is escaped, and a
  backslash is doubled, so an escape is never ambiguous: a non-ASCII error
  message such as `Zugriff verweigert ü` appears as `Zugriff verweigert \xfc`.
  Banner bytes are escaped the same way (`\r`, `\n`, `\t`, `\xNN`), so no
  control character from the network reaches a terminal, a JSON consumer or
  a spreadsheet.
- **LF line endings** (`\n`), including the last line, in files and on
  stdout. (On Windows, writing to a console or pipe may still translate them;
  report files always contain LF.)
- **Deterministic.** A report depends only on the scan results, the
  NetSentinel version and, for text, `--show-closed`. Results are always in
  scan order: target order as given, then address, then port.
- **Where reports go.** Without `-o` the report is written to stdout and
  nothing else is: notices, warnings and errors go to stderr. With `-o FILE`
  stdout stays empty and stderr names the file. If the file cannot be
  written after the scan, the error goes to stderr and the complete report
  to stdout instead (exit code `1`, or `130` for an interrupted scan).
- **Interrupted scans** (Ctrl+C, exit code `130`) still produce a complete,
  valid report of the results collected so far, marked as interrupted.
- **Exit codes:** `0` scan completed, `1` internal error (or the report file
  could not be written), `2` usage or validation error, `3` safety refusal,
  `4` no target could be resolved, `130` interrupted. Exit codes `2`, `3`
  and `4` mean nothing was scanned and no report is written.
- **Platform differences.** `errno` numbers are those of the system that
  ran the scan (no route to host is 113 on Linux, 65 on macOS, 10065 on
  Windows), and so are error messages, which the operating system may
  translate. `winerror` is set only on Windows. Error categories are derived
  from these codes, never from the message text.

## Text

For people, not programs: its layout may be improved in any release. Parse
JSON or CSV instead. Its current structure, pinned by the reference files:

1. A header: `NetSentinel <version> - TCP connect scan`, `Started:` and
   `Finished:` (ISO 8601, UTC), then `Profile:  <name> (<n> built-in ports)`
   when `--profile` was used, then an `INTERRUPTED: ...` line for an
   interrupted scan (a different line if only banner collection was
   interrupted).
2. A table with the columns `TARGET`, `ADDRESS`, `PORT`, `STATUS`,
   `SERVICE` and `DETAIL`, padded to the widest cell, with `-` for a missing
   address or port and the error message plus codes (`[errno N, winerror N]`)
   as the detail. Closed ports are left out unless `--show-closed` is given.
   With no row to show, the table is replaced by `No results to show.`
3. `Summary:` with the count of every status, then `Not shown: N closed`
   when closed ports were hidden, then the service-name note when a shown
   row has a service name.
4. Optional sections, each after a blank line and only when there is
   something to show, in this order: banners (each shown banner cut to 100
   bytes, with a note when one was cut), errors by cause, host discovery
   (`--discover`).

## JSON

One object, indented by 2 spaces, keys in the order below, ending with a
newline. `null` means "not applicable" or "no value"; a key is never left
out, except `host_discovery`.

### Top-level keys

| Key | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Always `1` for this format. |
| `tool` | string | Always `"netsentinel"`. |
| `version` | string | The NetSentinel version that wrote the report. |
| `started_at` | string | ISO 8601 date and time, UTC (`+00:00`). |
| `finished_at` | string | ISO 8601 date and time, UTC (`+00:00`). |
| `interrupted` | boolean | `true` if the scan was interrupted; the results are partial. |
| `counts` | object | Number of results per status: `open`, `closed`, `filtered`, `error`, `unresolved`. |
| `results` | array | One result object per probe and per unresolved target, in scan order. |
| `scan_profile` | string or null | `quick`, `web`, `common` or `infrastructure` with `--profile`, otherwise `null`. |
| `banner_interrupted` | boolean | `true` if banner collection was interrupted after every port was scanned (only together with `interrupted`). |
| `error_counts` | object | Error categories counted by where the error happened: `port`, `resolution` and `banner`, each an object with a count for every category it can have. |
| `host_discovery` | object | Only with `--discover`: `counts` (per classification) and `hosts` (one object per scanned address and per unresolved target). |

### Result objects

| Key | Type | Meaning |
|---|---|---|
| `target` | string | The target as given (hostname, address or CIDR range). |
| `address` | string or null | The address probed; `null` for an unresolved target. |
| `port` | integer or null | The TCP port; `null` for an unresolved target. |
| `status` | string | `open`, `closed` (refused), `filtered` (timed out), `error` or `unresolved`. |
| `elapsed_ms` | number or null | Probe duration in milliseconds, rounded to 3 decimals; `null` for an unresolved target. |
| `error` | object or null | For `error` and `unresolved` results: `type`, `message`, `errno`, `winerror` (integers or `null`) and `category`. |
| `service` | string or null | The service conventionally used on an open port's number; inferred, not verified. |
| `service_basis` | string or null | `"port"` when `service` is set, otherwise `null`. |
| `banner_status` | string or null | For open ports: `not_requested` without `--banner`, otherwise `received`, `no_data`, `timeout`, `error`, `skipped` or `interrupted`. `null` for other statuses. |
| `banner` | string or null | The bytes received, escaped to printable ASCII; `null` if nothing was received. |
| `banner_bytes` | integer or null | Number of bytes received (before escaping); `null` when no banner was collected for this result. |
| `banner_truncated` | boolean or null | `true` if reading stopped at the 1,024-byte limit; `null` when no banner was collected for this result. |
| `banner_error` | object or null | For `banner_status` `error`: the same shape as `error`. |

Error categories: `resolution_failed`, `resolution_timeout`,
`resolution_capacity` (lookups), `permission_denied`, `local_resources`,
`address_unavailable`, `host_unreachable`, `network_unreachable`,
`connection_refused`, `connection_reset` (sockets) and `other`.

Host objects (`host_discovery.hosts`): `target`, `address` (or `null`),
`classification` (`tcp_responsive`, `tcp_response_observed`,
`no_response_observed`, `inconclusive`), the counts `ports_planned`,
`ports_tested`, `open`, `closed`, `filtered`, `error` and `not_tested`,
`open_ports` (sorted), `complete` and `gaps` (`unresolved`, `probe_error`,
`not_tested`).

### Compatibility policy

- Within `schema_version` 1, new keys may be added: at the end of the
  top-level object (as `scan_profile`, `banner_interrupted`, `error_counts`
  and `host_discovery` were) or at the end of a result or error object (as
  the service, banner and `category` keys were). Consumers must ignore keys
  they do not know. The shipped schema is updated with every addition; it is
  strict, so it describes exactly what this version writes.
- Existing keys keep their names, order, types and meaning.
- Removing, renaming or redefining a key, or changing its type, increases
  `schema_version`.

Known deviation (F-07, open):

- *Current behaviour:* if a custom or unusual exception's `errno` or
  `winerror` is a boolean, the JSON report writes it as `true` or `false`.
  No standard-library error does this. The schema allows only an integer or
  `null` there, so such a report fails validation. The CSV report refuses
  the value, and no CSV report is written.
- *Planned fix (a later phase, not yet made):* record a boolean code as
  `null`, so every report matches the schema. The tests pin the current
  behaviour until then.

## CSV

A header row, then one row per result, in scan order. Closed ports are
always included and there are no metadata rows. Fields are quoted only when
needed (standard `csv` quoting); lines end with `\n`.

| # | Column | Content |
|---|---|---|
| 1 | `target` | As in JSON. |
| 2 | `address` | Empty for an unresolved target. |
| 3 | `port` | Empty for an unresolved target. |
| 4 | `status` | As in JSON. |
| 5 | `elapsed_ms` | Exactly 3 decimals (`1.500`); empty for an unresolved target. |
| 6 | `error_type` | The error's `type`; empty without an error. |
| 7 | `error_message` | The error's message. |
| 8 | `errno` | An integer, or empty. |
| 9 | `winerror` | An integer, or empty. |
| 10 | `service` | As in JSON; empty for none. |
| 11 | `service_basis` | `port` when `service` is set. |
| 12 | `banner_status` | As in JSON; empty for results other than open. |
| 13 | `banner` | The escaped banner; empty if nothing was received. |
| 14 | `banner_bytes` | For an open port with banner collection: the byte count (`0` if nothing was received); otherwise empty. |
| 15 | `banner_truncated` | For an open port with banner collection: `true` or `false`; otherwise empty. |
| 16 | `banner_error_type` | For a banner error. |
| 17 | `banner_error_message` | For a banner error. |
| 18 | `scan_profile` | The profile name on every row, or empty. |
| 19 | `error_category` | The error's category, or empty. |
| 20 | `banner_error_category` | The banner error's category, or empty. |
| 21 | `host_classification` | Only with `--discover`: the classification of the row's address. |

An empty cell means "no value" in every column. A text cell whose first
character (after spaces) could start a spreadsheet formula (`=`, `+`, `-`,
`@`) is prefixed with `'`. If any value cannot be written safely, no CSV
report is produced at all.

Columns are only ever added at the end, before `host_classification`, which
stays last; existing columns keep their names, order and meaning.
