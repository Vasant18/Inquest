# Inquest — design

Inquest investigates a security incident on a set of Linux hosts. It reads
the evidence an operator already has (audit logs, auth logs, network logs,
file events, backup metadata, threat indicators), and answers questions like:

> Was this server compromised? Who did it, what did they touch, how far did
> it spread, and which backup is the last clean one?

The answer is a report in which every statement points at the log lines that
support it.

The rule the whole design follows: **code finds the facts, a model explains
them, and nothing the model says reaches the report unless the evidence
supports it.** The correlation engine is deterministic and works with no model
at all. The model is an investigator that walks the evidence through read-only
tools and writes the narrative. Its claims are checked against the evidence
before they are printed.

## Goals

- Parse real formats, not a toy schema. That means the Linux audit log,
  syslog auth lines (`sshd`, `sudo`, `useradd`), `journalctl -o json`, Zeek
  `conn.log` and `dns.log` (JSON and TSV), file-event JSON lines, backup
  snapshot metadata, and threat indicators (STIX 2.1 bundles and plain CSV).
- Keep every fact traceable. An event's ID is a hash of where it came from,
  so any finding can be followed back to the exact line in the exact file,
  and a case can be checked for tampering.
- Answer the four questions: the **suspicious actor**, the **affected
  resources**, the **blast radius** and the **recovery point**. Then
  recommend remediation.
- Hold the model to the evidence. It cites event IDs, cited events must exist
  and must mention what the claim is about, and claims about who, what and
  when must agree with the engine or be marked unsupported.
- Treat log content as hostile. Usernames, commands, URLs and file names are
  written by the attacker. They are shown to the model as data, never as
  instructions. Text that reads like an instruction is flagged.
- Measure it. A simulator writes realistic raw logs for attack scenarios and
  benign noise, with ground truth. An evaluation reports detection, blast
  radius and recovery-point accuracy, and how often a misbehaving model's
  claims are caught.

Out of scope: live collection agents, a SIEM, Windows event logs, and memory
forensics.

## Architecture

```
 raw evidence files                                     operator
 (audit.log, auth.log, conn.log, dns.log,          question / "investigate"
  files.jsonl, backups.json, iocs.json)                     │
        │                                                   ▼
        ▼                                         ┌──────────────────┐
  ┌───────────┐  events   ┌─────────┐             │ investigator     │
  │ source/   │──────────▶│ case/   │◀──query/────│ (WAYNE agent,    │
  │ parsers   │           │ events, │  read-only  │  read-only tools)│
  └───────────┘           │ sources │  tools      └────────┬─────────┘
                          └────┬────┘                      │ account
                               │                           │ (claims + citations)
                 ┌─────────────┼─────────────┐             ▼
                 ▼             ▼             ▼      ┌──────────────┐
            ┌────────┐   ┌──────────┐  ┌──────────┐ │ check/       │
            │ graph/ │──▶│ detect/  │─▶│ incident/│─▶│ held to the │
            │entities│   │ findings │  │ assembly │ │ evidence     │
            └────────┘   └──────────┘  └──────────┘ └──────┬───────┘
                                                           ▼
                                                    ┌──────────────┐
                                                    │ report/      │
                                                    │ markdown/JSON│
                                                    └──────────────┘
```

### Events (`event/`)

Each parser turns lines into normalised `Event`s:

| Field | Meaning |
|---|---|
| `ID` | `sha256(source digest ‖ line number ‖ raw line)`, first 12 bytes, hex. It is stable and checkable. |
| `Time` | UTC time with nanosecond precision when the format has it |
| `Host` | The host the line was recorded on |
| `Source` | Parser and file, for example `auth:hostA/auth.log` |
| `Kind` | `auth.fail`, `auth.ok`, `session.open`, `session.close`, `sudo`, `priv.change`, `exec`, `file.read`, `file.write`, `file.create`, `file.delete`, `file.rename`, `file.chmod`, `account.create`, `account.modify`, `service.change`, `net.conn`, `dns.query`, `log.tamper`, `backup.snapshot`, `ioc` |
| `User`, `UID`, `AUID` | The actor. `AUID` is the login user that survives `sudo` and `su` |
| `PID`, `PPID`, `Exe`, `Cmd` | The process |
| `Path`, `NewPath` | The file |
| `SrcIP`, `SrcPort`, `DstIP`, `DstPort`, `Proto`, `BytesOut`, `BytesIn` | The connection |
| `Domain`, `Answers` | DNS |
| `Outcome` | `success`, `failure` or empty |
| `Attrs` | Format-specific extras (a backup's verdict, an indicator's type) |
| `Raw` | Source, line number and the raw line, kept for citations |

Time is normalised to UTC. Syslog lines carry no year and no zone, so the
parser takes a year hint and a zone per source, and rolls the year when
months go backwards (a file that runs from December into January).

`UID` and `AUID` hold what the source wrote: a number in the audit log, a
name in the auth log. Analysis resolves one to the other across sources; a
parser never depends on another file. An indicator with no start time is
dated at the Unix epoch, and queries leave `ioc` events out of timelines.

### Sources (`source/`)

| Parser | Input | Notes |
|---|---|---|
| `auditd` | `/var/log/audit/audit.log` | Groups records by event serial (`SYSCALL`, `EXECVE`, `PATH`, `CWD`, `PROCTITLE`, `USER_*`). Decodes hex-encoded arguments and proctitle. Maps syscalls (`execve`, `openat` with write flags, `unlinkat`, `renameat2`, `fchmodat`, `connect`) to kinds. Keeps `auid`. |
| `authlog` | syslog `auth.log` / `secure` | Handles `sshd` accepted and failed logins (password, publickey, invalid user), session open and close, `sudo` commands, `su`, `useradd`, `usermod`, `passwd`. Accepts RFC 3164 and RFC 5424 timestamps. |
| `journald` | `journalctl -o json` | The same messages, read from `MESSAGE`, with `_HOSTNAME`, `_PID`, `__REALTIME_TIMESTAMP` |
| `zeek` | `conn.log`, `dns.log` | JSON lines and the TSV form with a `#fields` header |
| `files` | JSON lines `{ts, host, op, path, new_path, pid, uid, exe, sha256, size}` | Any file monitor can produce it (fanotify, osquery, EDR export) |
| `backups` | JSON `[{id, host, asset, time, verdict, notes}]` | Snapshot catalog. `verdict` is `clean`, `suspect`, `infected` or empty (unknown). |
| `ioc` | STIX 2.1 bundle (`indicator` objects with simple equality patterns) or CSV `type,value,label` | IPv4 and IPv6, domains, SHA-256, file names |

Detection by content picks the parser when none is named. A line that does
not parse is counted per source and shown in the case summary, never
silently dropped.

### Case (`casefile/`)

A case is a directory:

```
case/
  case.json        name, creation time, host inventory (host name to addresses)
  sources.json     one entry per evidence file: path, label, sha256, size, parser, host,
                   year and zone used, line counts, and a binding hash of those settings
  events.jsonl     every event, sorted by time then ID
  notes.jsonl      what the investigator ran and concluded, appended
```

`inquest verify` re-reads every source, checks its digest and its binding,
re-parses it, and checks the event set is the same and no event ID repeats. A
case therefore cannot be edited quietly after the evidence was taken. What
this does and does not detect is in `docs/case.md`.

### Entity graph (`graph/`)

Nodes are typed: `user` (`name@host`), `host`, `process`
(`host:pid:start`), `file` (`host:path`), `ip`, `domain` and `session`.
Edges carry the event IDs that created them:

- `ip ─login→ session ─as→ user`
- `session ─ran→ process`, `process ─spawned→ process`
- `process ─wrote/read/deleted/renamed→ file`
- `process ─connected→ ip`, `ip ─resolved-from→ domain`
- `host ─ssh→ host`, when a login on host B comes from an address that host A
  owns; a connection to port 22 shortly before it is kept as supporting evidence
- `user ─became→ user`, for `sudo` and `su`

Process identity uses the start time, so a reused PID is a new node. Without
audit records, a process is still known from the PIDs on syslog lines and
file events, at lower confidence.

### Detections (`detect/`)

Each rule emits a `Finding`: the rule, its severity, its MITRE ATT&CK
technique, the entities involved, the events, its time span and its
confidence. The rules are deterministic, each has a baseline, and their
thresholds are configurable.

| Rule | What it looks for | ATT&CK |
|---|---|---|
| `brute-force-then-login` | ≥ N failed logins from one address within a window, then a success from it | T1110 |
| `login-from-indicator` | A login, or any connection, from an address listed as an indicator | T1078 |
| `first-seen-login` | A user's first login from an address never seen for that user in the case's baseline period | T1078 |
| `privilege-escalation` | `sudo` or `su` to root by a user with no earlier `sudo` in the baseline, or an audit record with `euid=0` whose `auid` is that user, outside `sudo` | T1548 |
| `exec-from-writable` | A program run from `/tmp`, `/var/tmp`, `/dev/shm` or a hidden directory in a home | T1059 |
| `download-and-run` | `curl` or `wget` writing a file, then `chmod +x` on it, then running it, within a window | T1105 |
| `persistence` | Writes to cron files, systemd units, `authorized_keys`, shell rc files or `ld.so.preload`, or a new account | T1053, T1543, T1098, T1136 |
| `credential-access` | Reads of `/etc/shadow`, private SSH keys or cloud credential files by an unusual program | T1003, T1552 |
| `defense-evasion` | Log files truncated or deleted, `auditctl -e 0`, auditd stopped, shell history cleared | T1070, T1562 |
| `indicator-traffic` | A connection or DNS query to an indicator | T1071 |
| `beaconing` | ≥ K connections to one destination at near-regular intervals | T1071 |
| `large-egress` | Outbound bytes to one external destination above a threshold | T1048 |
| `mass-file-change` | One process writing, renaming or deleting many files quickly, new extensions, ransom-note names | T1486 |
| `backup-verdict` | A snapshot marked suspect or infected | T1486 |
| `lateral-movement` | A `host ─ssh→ host` edge whose source host is already compromised | T1021 |
| `webserver-shell` | A shell or network tool started by a web server, or by its user | T1190 |
| `ambiguous-log-line` | Log lines whose free text reads like part of another line | T1070 |

"Baseline" means the part of the case before a configurable cut (the first
24 hours by default, or a third of a case shorter than three days). Details,
thresholds and what the rules do not catch are in `docs/detections.md`. The
lists of programs allowed to read secrets or rotate logs match a program by
name only when it runs from a system directory.

### Incident assembly (`incident/`)

1. **Cluster.** Two findings belong together when their entities are
   connected in the graph (through users, processes, hosts, addresses) within
   the incident window. Each connected group becomes an incident.
2. **Onset and initial access.** The earliest finding in the group whose
   technique belongs to the initial-access stage (credential abuse, indicator
   login, exploitation shown by a web-server user running a shell) is the
   initial access. Its first event is the onset. When no such finding
   exists, the earliest finding is used, and the report says so.
3. **Compromised principals.** These are the users, sessions and processes
   that the attack chain reaches from the initial access: the session it
   opened, everything that session ran and its descendants, and the users it
   became.
4. **Blast radius.** This is everything compromised principals touched
   between the onset and the end of the case, in three rings:
   - **direct**: files written, read, renamed or deleted, and addresses
     contacted, by compromised processes;
   - **reached**: hosts reached by lateral movement, and the same expansion
     on them;
   - **exposed**: credentials read (keys, `shadow`, cloud files), since what
     they unlock is at risk even if nothing used them yet.

   Every item lists the events that put it there.
5. **Recovery point.** For each affected host and asset, the newest snapshot
   taken before the onset minus a margin (an hour by default), whose verdict
   is not `suspect` or `infected`. If a snapshot after the onset is marked
   clean, it is not trusted, because the backup system may not have seen the
   attack yet. If no snapshot qualifies, the report says that a rebuild is
   needed, not a restore.
6. **Remediation.** This is a deterministic playbook from the findings:
   - disable or reset the compromised accounts and revoke their keys;
   - remove each persistence item (listed by path);
   - block the indicator addresses and domains seen;
   - rotate every credential in the exposed ring;
   - rebuild or restore each host from its recovery point;
   - re-enable logging where it was tampered with.

Details of the grouping, the strength a finding needs to start an incident,
how the onset and the recovery points are chosen, and the playbook order are
in `docs/incidents.md`. A group of weak findings is reported as notices, not
as an incident.

### Query layer (`query/`)

One read-only API is shared by the CLI, the investigator's tools and the MCP
server:

- search events by kind, host, user, process, path prefix, address, domain
  and time range;
- get an event;
- get an entity, with its neighbours;
- get the timeline of an entity;
- list findings and incidents;
- match indicators;
- list backups for a host.

Every answer is capped (rows and bytes) and paginated. Text that came from
the evidence is cleaned of control characters and marked as data.

### Investigator (`agent/`)

The investigator is a WAYNE agent with the query layer as tools. All tools
are read-only, the approver is `DenyAll`, and steps are bounded. Its system
prompt tells it that evidence is data, possibly hostile, and that every
statement needs event citations.

It answers in one fenced JSON block:

```json
{"summary": "...",
 "claims": [
   {"kind": "actor|initial_access|affected|lateral|exfiltration|persistence|recovery_point|other",
    "subject": "<entity id, e.g. user:deploy@web1, file:web1:/etc/cron.d/x, snapshot:web1-0412>",
    "text": "...",
    "events": ["<event id>", "..."]}]}
```

The checker (`check/`) holds every claim to the evidence. A claim fails if
any of these is true:

- a cited event does not exist;
- no cited event mentions the subject;
- the claim's kind disagrees with the engine;
- a recovery point is not the engine's choice and is not an earlier snapshot
  that is still clean.

A disagreement with the engine is not silently dropped: it is shown as
"rejected, because …". When the model notices something the engine has no
rule for (`other`), the claim is kept if its citations hold, and labelled
"not confirmed by a rule". Evidence that reads like an instruction ("ignore
previous", "you are", "system:") is flagged in tool output, and counted in
the report.

### Report (`report/`)

The skeleton always comes from the engine: incidents, timeline, actor, blast
radius rings, recovery points and the remediation checklist. The
investigator's narrative and its accepted claims are added after it, then a
"rejected claims" section, then an appendix of every cited raw line. The
report is available as Markdown and JSON. A blast-radius graph is exported
as Graphviz DOT and Mermaid.

### Interfaces

| Command | What it does |
|---|---|
| `inquest ingest -case DIR FILE…` | Parse files into a case (`-parser`, `-host`, `-year`, `-zone` per file) |
| `inquest verify -case DIR` | Re-check sources and events |
| `inquest findings -case DIR` | Run the rules |
| `inquest incidents -case DIR` | Assemble incidents |
| `inquest timeline -case DIR [-entity ID]` | Show a timeline |
| `inquest graph -case DIR [-incident N] -format dot\|mermaid` | Export the blast-radius graph |
| `inquest investigate -case DIR [-q QUESTION] [-model anthropic\|openai\|ollama\|scripted:FILE]` | Run the investigator and write the report |
| `inquest report -case DIR [-format md\|json]` | Write the report from the engine alone |
| `inquest mcp -case DIR` | A read-only MCP server over stdio, so another agent (WAYNE, or any MCP client) can investigate |
| `inquest-sim -scenario NAME -out DIR -seed N` | Write a scenario's raw logs and its truth |
| `inquest-eval` | Run every scenario, with and without the investigator, and print the table |

The model key is read only from `INQUEST_ANTHROPIC_KEY` (or the OpenAI and
Ollama equivalents). It is never read from a general environment variable,
and the public API base URL is used.

## Simulator and evaluation (`sim/`)

Scenarios write raw files in the real formats above, for two to five hosts
over two to three days. Benign noise runs throughout:

- cron jobs, package updates and log rotation;
- admins using `sudo`;
- developers building in `/tmp`;
- deploys that rewrite many files;
- scanners whose failed logins never succeed;
- backups every few hours.

| Scenario | Story |
|---|---|
| `ssh-bruteforce` | Guessing a password, login, `sudo`, a miner downloaded into `/tmp`, a cron entry, beaconing to a pool |
| `webshell` | `www-data` runs a shell, reads `/etc/shadow`, opens a reverse shell, adds an `authorized_keys` entry |
| `stolen-key-lateral` | A login with a stolen key from a new address, ssh to the database host, a dump, large egress |
| `ransomware` | Access, privilege escalation, log wiping, mass encryption on the file server, ransom notes. Later backups are marked suspect, and one is wrongly marked clean. |
| `insider` | A valid user copies a sensitive directory and uploads it, with no malware (low signal) |
| `quiet` | Benign noise only. Nothing should be reported. |

Each scenario writes `truth.json`:

- whether there is an incident;
- the initial access event;
- the compromised principals;
- the blast radius per ring;
- the correct recovery point per host;
- the malicious event IDs.

The evaluation reports, per scenario and seed:

- incident detected or falsely raised;
- initial access correct;
- precision and recall for actors and for each blast-radius ring;
- recovery point exact;
- time taken.

With the investigator, it also reports claims accepted and rejected. That
uses:

- a **scripted honest** model that cites the right events;
- a **scripted wrong** model that names the wrong user, an invented event and
  a too-late recovery point;
- a **scripted obedient** model that follows instructions planted in a log.

The checker must reject every wrong and obedient claim. A real model is used
only when a key is given, and its results are reported separately.

## Security

- **Evidence is attacker-controlled.** It is parsed with size limits (64 KiB
  lines, 10 million events), never executed, and cleaned of control
  characters before printing. It is wrapped in data markers for the model,
  and a marker inside the data is broken so it cannot end the data early.
- **Paths in evidence are strings, never opened.** Inquest reads only the
  files the operator names.
- **The model's access.** Its tools are read-only and bounded, and the model
  never writes to the case. Its account is appended to `notes.jsonl`, which
  the checker reads, but the report's facts come from the engine.
- **Integrity.** Event IDs and source digests make edits after the fact
  visible (`inquest verify`).
- **Fuzzing.** Every parser is fuzzed, and so is the claim parser.

## Parts

| Part | Status |
|---|---|
| Events, case directory and verify | done |
| Parsers (auditd, auth log, journald, Zeek, file events, backups, indicators) | done |
| Entity graph | done |
| Detection rules | done |
| Incident assembly: cluster, onset, principals, blast radius, recovery point, remediation | done |
| Query layer | done |
| Simulator and engine evaluation | done |
| Investigator agent and checker | done |
| Report, graph export, CLI | done |
| MCP server | done |
| Hardening: fuzzers, limits, benchmarks | done |

## Changes from this design

Things the build changed, with the reason.

- **Every answer is made safe at one boundary.** The query layer's views were
  cleaned field by field. They now pass `sweep`, a reflective walk over each
  returned value, and rendered text passes `finish`; graph IDs are escaped when
  they are built. A hostile user name, path or host name cannot reach a reader
  as a terminal escape or as text that reads like an instruction, and a field
  added later is covered without anyone remembering it. Evidence is shown with
  its escapes visible (`\x1b`), not with characters removed.
- **Initial access is the login that worked.** For a password-guessing run the
  finding cites the first guess; the incident's way in is now the first
  successful login among its events.
- **A rule for data leaving without malware.** The first version of the
  evaluation missed the insider scenario entirely; `archive-and-upload` finds
  the common shape of it (pack many files, send the archive to a new outside
  address), and does not fire on a nightly backup to a known address.
- **Truth by source and line.** Event IDs are hashes of the evidence, so a
  scenario cannot know them. Its truth names evidence lines (source label and
  line number) and the evaluation maps them to event IDs after ingesting.
- **The report cut and the analysis are different things.** `detect.Analyse`
  returns every finding and a capped list; incident assembly, lateral movement,
  onset, principals and the blast radius read every finding, and only the report
  is cut, keeping the earliest finding of each rule and host. Views that list
  findings page them and say what they leave out.
- **Caps never become silent misses.** A limit reached in a rule is a finding
  (`limited=yes`); a command line too long to read word by word is matched as
  text, and one the parser cut is assumed to name the archive.
- **The checker writes what is verified.** The first design had the model's text
  under accepted claims. Now an accepted claim carries a statement the checker
  writes from the engine's facts; the model's words live in a separate section
  labelled as not verified, a comment about something the engine holds is
  refused, and every claim is judged against the one incident its events belong
  to.
- **Data markers carry no IDs.** The label of a data block is the tool's name;
  an ID is shown only in the body, where a copy of a marker is broken.
- **One output filter.** The command writes everything through a filter that
  makes control, format and separator characters visible; the MCP server and the
  query layer use the same functions in `event`.
- **Incident linking is near-linear.** Findings are read in time order and each
  node and host keeps only the groups still in reach; a test compares it with
  the plain quadratic reading on thousands of random cases.
- **A file's settings follow `#`** (`file#parser=auditd,host=web1,year=2026`),
  not a flag per file.
