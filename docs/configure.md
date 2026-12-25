# Configuration

Inquest has no configuration file. Everything is a flag, a per-file option or an
environment variable, and the rules' thresholds are fixed (listed at the end).

## Commands and flags

| Command | Flags | Does |
|---|---|---|
| `ingest` | `-case DIR`, `-name NAME`, `-hosts FILE`, then one or more `FILE[#options]` | parse files into a case; creates it when `DIR/case.json` is absent |
| `verify` | `-case DIR` | re-read every evidence file and compare; exit 1 on a problem |
| `findings` | `-case DIR`, `-rule R`, `-host H`, `-entity ID`, `-incident ID`, `-stage S`, `-min-severity S`, `-limit N` | a page of findings, strongest first |
| `incidents` | `-case DIR`, `-id INC` | the incidents, or one in full |
| `timeline` | `-case DIR`, `-entity ID`, `-after T`, `-before T`, `-limit N` (default 50), `-cursor C` | events, oldest first |
| `graph` | `-case DIR`, `-incident INC`, `-format dot\|mermaid` (default `dot`) | one incident's blast radius |
| `report` | `-case DIR`, `-format md\|json` (default `md`), `-title T` | the engine's report; needs no model |
| `investigate` | `-case DIR`, `-q QUESTION`, `-model SPEC`, `-steps N`, `-format md\|json`, `-out FILE` | run the investigator, check what it says, write the report |
| `mcp` | `-case DIR` | serve the case over MCP on stdin and stdout |
| `version` | | print the version (`--version` and `-version` do the same) |

`inquest-sim -scenario NAME -out DIR [-seed N]` writes a simulated incident
(`ssh-bruteforce`, `webshell`, `stolen-key-lateral`, `ransomware`, `insider`,
`quiet`) with its truth. `inquest-eval [-scenario NAME] [-seeds N] [-v]` scores the
engine on them.

Times (`-after`, `-before`) are RFC 3339, such as `2026-03-02T06:00:00Z`; Inquest shows every time in UTC.

## Per-file options on `ingest`

A file is `PATH` or `PATH#option,option`:

| Option | Meaning | Default |
|---|---|---|
| `parser=NAME` | `auditd`, `authlog`, `journald`, `zeek`, `files`, `backups`, `ioc` | chosen from the first line of the file |
| `host=NAME` | the host the file came from, used for events whose lines do not name one (a syslog line names its own host; an audit record may carry `node=`) | empty. Give it for every file |
| `year=YYYY` | the year of the file's first line, for syslog lines that carry none | the year the case was created |
| `zone=NAME` | a time zone for timestamps that carry none (`Europe/Berlin`, `America/New_York`) | `UTC` |

Always quote a file with options in the shell: `'auth.log#parser=authlog,year=2026'`.

## The host inventory

`-hosts FILE` is a JSON object of host name to addresses, read when the case is
created:

```json
{"web1": ["10.0.0.11"], "db1": ["10.0.0.12"], "files1": ["10.0.0.14"]}
```

It tells the rules which addresses are your own servers, so a login from one is
not "a login from an address never seen before", and an ordinary hop between two
servers is not lateral movement by itself.

## Environment variables

Used only by `investigate`. Model keys are read only from these names, never from
`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, so a key meant for another tool is not
used by accident.

| Variable | Use |
|---|---|
| `INQUEST_ANTHROPIC_KEY` | the key for `-model anthropic` |
| `INQUEST_OPENAI_KEY` | the key for `-model openai` |
| `INQUEST_MODEL` | the model name (needed for `openai` and `ollama`; optional for `anthropic`) |
| `INQUEST_OPENAI_BASE` | another OpenAI-compatible base URL, for `-model openai` |
| `INQUEST_OLLAMA_URL` | the address of a local server for `-model ollama`, such as `http://localhost:11434/v1` |

`-model scripted:FILE` replays a recorded JSON list of turns and needs nothing. A
model is optional: `report` and every other command work without one.

**A hosted model sees your log text.** With `anthropic` or `openai`, what the
investigator reads (user names, addresses, commands, paths) is sent to the
provider. Use `ollama` against a server you run, or no model, for logs that must
not leave the building.

## Exit status

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | a problem: `verify` found a change, a file could not be read, a bad argument |
| 2 | usage: no command, or an unknown one |

## What is fixed: the rules' thresholds

These are compiled in ([detections](detections.md) has the full rules). A settings
file is planned ([roadmap](roadmap.md)).

| Rule | Threshold |
|---|---|
| `brute-force-then-login` | 10 failed logins from one address within 10 minutes, then a login from it within an hour |
| `download-and-run` | a fetched file made executable and run within 30 minutes |
| `mass-file-change` | 50 file changes by one program in 2 minutes, with 20 renames, or a ransom note, or nearly all deleted |
| `beaconing` | 8 or more connections to a new destination, gaps varying by no more than 25% of their mean |
| `large-egress` | 50 MiB or more to one outside address, new since the baseline, within an hour |
| `archive-and-upload` | an archiver reading 10 or more files, then an upload to a new address within 30 minutes |
| baseline | the first day of the case, or a third of it if the case is shorter than three days |
| findings kept per rule in the report | 1,000 (every finding still feeds the incident) |
