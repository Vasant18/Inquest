# Detections

`detect.Run` applies fixed rules to a case's events and its graph. No model is
involved and the same events always give the same findings, whatever order
they come in. Each finding says what was seen, which events show it (oldest
and newest kept when there are more than 50), the graph nodes it is about, a
severity, a stage, an ATT&CK technique, and a confidence.

## The rules

| Rule | Sees | Technique | Severity |
|---|---|---|---|
| `brute-force-then-login` | 10 or more failed logins from one address within 10 minutes, then a login from it within an hour | T1110 | high |
| `login-from-indicator` | a login from an address on the indicator list | T1078 | high |
| `first-seen-login` | a user with at least three logins in the baseline logs in from an address they never used, other than a host in the inventory | T1078 | medium, 0.5 |
| `webserver-shell` | a shell or network tool started by a web server, or by the user a web server runs as | T1190 | high |
| `privilege-escalation` | a user who never used sudo in the baseline does; a program runs as root for another user without being a setuid program meant for it | T1548 | medium or high |
| `exec-from-writable` | a program run from `/tmp`, `/var/tmp`, `/dev/shm`, or a hidden directory in a home | T1059 | medium; high when hidden |
| `download-and-run` | a file fetched with curl or wget is made executable and run within 30 minutes | T1105 | high |
| `persistence` | a cron file, systemd unit, authorized key, shell startup file, preload library or init script is changed; an account is created; an account joins an admin group | T1053, T1543, T1098, T1546, T1574, T1037, T1136 | high |
| `credential-access` | `/etc/shadow`, private SSH keys or cloud and tool credentials read by a program that has no business with them | T1003, T1552 | high or medium |
| `defense-evasion` | a logging service stopped, audit turned off, a log or history file removed, or a command that does one of these | T1070, T1562 | high |
| `indicator-traffic` | a connection, a lookup, a file hash, a file or program name, or a command matching an indicator | T1071, T1105 | high or medium |
| `beaconing` | 8 or more connections to a destination new since the baseline, at gaps that vary by no more than 25% of their mean | T1071 | medium |
| `large-egress` | 50 MiB or more to one outside address, new since the baseline, within an hour | T1048 | high |
| `archive-and-upload` | an archiver (`tar`, `zip`, `7z`, `rar`…) reads 10 or more files and creates an archive, and within 30 minutes a transfer tool (`curl`, `scp`, `rclone`…) whose command line names it connects, within 5 minutes, to an outside address the host did not use in the baseline | T1560 | medium, 0.7 |
| `mass-file-change` | one program changes 50 or more files in two minutes, and 20 are renamed to new extensions, or a ransom note is created, or nearly all are deleted | T1486, T1485 | critical or high |
| `backup-verdict` | the backup system marked snapshots suspect or infected | T1486 | high or medium |
| `lateral-movement` | a host that already shows compromise logs in to another host | T1021 | high |
| `ambiguous-log-line` | log lines whose free text reads like part of another line (see parsers) | T1070 | medium |

`lateral-movement` runs after the others. A host counts as compromised from
the time of its earliest finding that is high severity, or medium with
confidence of 0.6 or more. Backup verdicts and ambiguous log lines do not
count, so an ordinary login between two hosts is not lateral movement just
because one of them has a noisy log.

## The baseline

Rules that ask whether something is new read what was normal first. By default
that is the first day of the case, or a third of it if the case is shorter
than three days; `Config.BaselineUntil` sets it. It records the addresses
each user logged in from, who used sudo, who ran programs from writable
directories (five or more runs means a developer's usual build, but never a
hidden directory), and which destinations each host talked to.
Indicators have no date and are left out of the case's span.

## Programs that are allowed to do something

Some programs read `/etc/shadow` or rotate logs legitimately, and the rules
leave them alone. An attacker can call a program `sshd` or `logrotate` and run it
from `/tmp`, so a name counts only when the program is in a system directory
(`/usr`, `/bin`, `/sbin`, `/lib`). A name from a source that gives no path is
taken as it is.

## Unresolved paths

A path the parser could not make absolute is matched by its last element, and
only against patterns that name a file: `shadow` matches `/etc/shadow`, but
`notes.txt` does not match `/etc/cron.d/*`. A finding that rests on one has a
confidence of 0.5.

## Limits on what a hostile log can cost

A log is written by whoever is being investigated, so no rule's work is left to
the data.

- Every rule reads events in time order and finds its neighbours by binary
  search, not by scanning; a test per rule feeds it a log built to be slow
  (hundreds of thousands of events) and requires seconds, not minutes.
- A rule that fires more than `MaxFindings` times (1,000 by default) has its
  strongest findings reported, with the earliest finding of the rule and of
  every host, and one more low-severity finding (`limited=yes`) saying how many
  were left out. **Only the report is cut.** `detect.Analyse` returns every
  finding as well, and lateral movement, incident assembly, onset, principals
  and the blast radius all read that list, so a flood of cheap findings cannot
  push the one that matters out of a conclusion. `detect.Run` returns the
  report.
- `mass-file-change` writes up at most 200 bursts per program, and says so when
  it stops. `archive-and-upload` checks at most 2,000 archiver runs per host,
  reads at most 5,000 events for one run, looks at 500 uploaders per archive
  and 1,000 events per uploader, reads the first 4 KiB and 128 words of a
  command line word by word, and follows an uploader's children three
  generations and 63 processes deep. Each cut is a finding (`limited=yes`),
  never silent, and a cut is never taken as "no match":
  - **A command line too long to read word by word, or cut by the parser**
    (it ends `…[N more bytes]`), is searched as plain text for the archive's
    path and its base name, up to 64 KiB. If part of it could not be read at
    all, the upload is taken to name the archive, because that cannot be ruled
    out. These matches carry `command_line_cut=yes` and a lower confidence
    (0.6), and the report counts the command lines that were cut.
  - **When an uploader has more children than there is room for,** the ones
    that opened a connection are kept first, and the cut is reported; so is a
    family whose last generation had children of its own.

## How `archive-and-upload` reads a command line

The upload tool is recognised by the file it ran, the first word of its command
line (a multi-call binary or a symlink answers to that) and the kernel's short
name, so a renamed binary still counts if any of them gives it away. A shell
given `-c`, or an interpreter run on a script whose name is a tool's, is an
indirect match at lower confidence (0.6 against 0.7).

The command line is split as a shell would split it (quotes, backslashes), and
each word is read as a file name, also after an `=` or `@` and after a
one-letter option (`-T/tmp/x`). Relative names are resolved against the
process's working directory and cleaned, so `./x.tgz`, `../tmp/x.tgz` and
`/tmp/./x.tgz` are the archive; a file of the same name in another directory is
not. When the archive's own path could not be made absolute, its last element is
compared instead. The connection may come from the uploader or from a process
it started (`scp` starts `ssh`) within five minutes.

Still not caught: a name built by the shell (`$HOME/x.tgz`, a glob, process
substitution), an upload done by a library inside a script that is not named
for a tool, an uploader the log shows only as a daemon that was already
running (nothing in its command line names the archive), and anything where the
log has no `execve` for the upload.

## What the rules do not catch

- Slow attacks: a password-guessing run below the threshold, or spread over
  many addresses; beacons whose gaps vary by more than a quarter.
- A program renamed and run from outside a system directory is not matched by
  a rule that looks for `curl`, `wget`, `cat` or a package manager by name.
- Encryption in place, with no rename, no note and no volume of writes that
  stands out from a deploy.
- Anything that leaves no event: execution needs `execve` in the audit log,
  and file rules need file events from the audit log or a file monitor.
- Data copied by a legitimate user to a legitimate place, which is what an
  insider does. `archive-and-upload` catches the common shape (pack, then send
  to somewhere new) but not a copy to a USB disk or to a destination the host
  has used before, and it needs the audit log to say which process connected.
- Compromise before the baseline ends is part of the baseline.
