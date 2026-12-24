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

## Free text inside log lines

Evidence is written in part by whoever an attacker can get to log text: user
names, working directories, command lines, certificate IDs. Parsers read a
line only in a way that text inside one field cannot change, and mark what
they cannot settle.

- **sudo** writes `user : [reason ; ]TTY=t ; PWD=p ; USER=u ; [ENV=e ; ]COMMAND=c`.
  PWD and the command are free text. A line is read only when it matches
  that order and each separator (` ; TTY=`, ` ; PWD=`, ` ; USER=`,
  ` ; COMMAND=`) appears exactly once, and ` ; ENV=` at most once. Failure
  reasons are read only before `TTY=`. Any other line that looks like a sudo
  command line gets `ambiguous=yes` and no command, no target user and no
  outcome: it is not taken as a clean sudo. Such a line is itself a sign that
  someone shaped the log.
- **sshd** user names are free text, and so is a certificate's ID after a
  key's fingerprint. A login line has exactly one `from address port n`. If
  the user or the text after the fingerprint reads like another (a " from "
  and a " port " in it), the line has two possible readings, whatever its
  outcome: the event is marked `ambiguous=yes`, its address and port are left
  empty, and the address that was read is kept as `src_claimed`. The user is
  marked `odd_user=yes`. The same goes for the PAM failure line when the user
  contains " from ". A line shaped like this is a sign of forgery, so a
  finding about it can use `src_claimed`, but no rule counts it as evidence
  of where a login came from. A user text that has only "from" in it still
  has one reading. The PAM auth failure line is read from its first
  `logname=` field and takes everything after `user=` as the name. Lines
  about closed, reset or invalid connections are not read at all.
- **Paths** in the audit log are cleaned (`/tmp/../etc/shadow` is
  `/etc/shadow`). A name relative to the working directory is joined with the
  `CWD` record. A name used with a directory descriptor other than `AT_FDCWD`
  (`openat`, `unlinkat`, `renameat`, `fchmodat`) is relative to that
  directory, not the working directory: it is joined with the `PARENT`
  record's name when that is absolute, and otherwise left as written, with
  `path_unresolved=yes` and `path_relative_to_fd=yes`. Rules that match
  paths must treat an unresolved path conservatively: match it by its last
  element as well. Symbolic links are not followed.
- **Audit records** are grouped by their host (`node=`), time and serial, so
  records of two hosts that share a time and a serial stay apart.

## What stays ambiguous

- A `node=` prefix and the hostname in a syslog line are trusted as written.
- The `CWD` record is trusted for the calls that use the working directory.
- sudo cannot be read when PWD and the command both contain separators: the
  line is marked, not guessed.
- A line forged to look like a clean login, with no free text in it that
  could be told from the real fields, cannot be told from a real one.
