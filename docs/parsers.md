# Parsers

Each parser turns one evidence format into events. A parser never executes,
opens or follows anything it reads: paths, commands and names are only text.

| Name | Reads | Notes |
|---|---|---|
| `auditd` | `/var/log/audit/audit.log` | Records of one event are joined by their serial. `ausearch -i` text, the enriched form (fields after a `0x1d` byte) and a `node=` prefix are read. Hex-encoded arguments and `proctitle` are decoded. |
| `authlog` | syslog `auth.log` / `secure` | RFC 3164, RFC 3339-stamped and RFC 5424 lines |
| `journald` | `journalctl -o json` | A `MESSAGE` that is not UTF-8 arrives as an array of byte values; it is read |
| `zeek` | `conn.log`, `dns.log` | JSON lines, and TSV with its `#fields` header |
| `files` | JSON lines from a file monitor | `ts`, `host`, `op`, `path`, `new_path`, `pid`, `uid`, `user`, `exe`, `cmd`, `sha256`, `size`, `mode` |
| `backups` | a snapshot catalog | A JSON array, or one object per line: `id`, `host`, `asset`, `time`, `verdict`, `notes` |
| `ioc` | indicators | A STIX 2.1 bundle or a CSV with `type,value,label` |

`inquest ingest` picks the parser from the first line when none is named.

## What every parser gives

- A stable **ID** from the file's digest, the line, the position within the
  line and the raw text.
- The **raw text** the event came from, kept for citations. An audit event
  keeps all of its records.
- Counts per file: lines read, events, lines that said nothing an
  investigation uses (**ignored**), and lines that did not parse
  (**skipped**, with the first few as examples). Nothing is dropped silently.

## Times

All times are UTC. A file can carry its own zone: timestamps with no zone
(classic syslog) are read in the zone given for the source. Syslog lines
carry no year, so a year hint is taken, and the year moves forward when the
months run backwards by more than six, which is how a file that crosses
the new year reads. A line a little out of order does not move it. Times
outside 1970 to 2100 are refused.

## Identities

The audit log writes numeric user IDs and the auth log writes names. An event
keeps what its source said: `UID` and `AUID` may hold a number or a name.
Resolving one to the other happens when events are analysed, not when they
are parsed, so a parse never depends on another file.

## Limits

A line over 64 KiB is counted and skipped. A document read whole (`backups`,
`ioc`) is limited to 32 MiB. Any one text field is cut at 4 KiB. An event
keeps at most 8 KiB of raw text. Every list read from a record (answers,
fields) is bounded.

## Things the log formats cannot settle

- **sudo** logs the working directory and the command as free text, in one
  line separated by ` ; `. A directory or command that contains ` ; USER=` or
  `COMMAND=` can confuse the reading. Inquest takes the first `COMMAND=`.
- **sshd** user names are free text and can contain `from x port n`. The
  source address is taken from the last such phrase, which sshd writes itself.
- A `node=` prefix and a hostname in a syslog line are trusted as written.
