# Operating Inquest

Inquest runs when you run it and keeps nothing between runs except the case
folders you make. This page is about doing that well: routines, upgrades, what
to do when something looks wrong, and how to use it from an AI assistant.

## Health

There is nothing to monitor: no process, no port, no schedule. What can go wrong
is the evidence, and the commands tell you:

- `inquest ingest` prints, for each file, how many lines it read, how many events
  it made, how many lines **said nothing it uses** (ignored) and how many **did
  not parse** (skipped, with the first few shown). Nothing is dropped silently.
- `inquest verify` says whether the evidence and the events still match what was
  ingested, and exits 1 if not.
- `inquest report` says how many findings the list leaves out (the cap) and, after
  `inquest investigate`, which model claims it rejected and why. Log lines shaped
  to fool a parser appear as findings of their own.

## A routine that keeps you ready

An investigation tool you have never run is one you will fumble on the bad day.
Once a quarter, on an ordinary afternoon:

1. Simulate an incident and read the report as if it were real:

   ```sh
   sh examples/drill.sh ransomware /tmp/drill       # about a second
   less /tmp/drill/report.md
   ```

   The script simulates the scenario, ingests it, verifies the case and writes the
   report; `/tmp/drill/evidence/truth.json` is what the simulator knows to be
   true. Try the other scenarios too (`webshell`, `stolen-key-lateral`, `insider`,
   and `quiet`, which must give no incident).

2. Rehearse the collection on one real, healthy server: run
   `collect-evidence.sh`, copy the archive off, ingest it, and read what the
   engine thinks of a quiet day. A healthy server should give **no incident**. If
   it does, the findings say why, and that is worth knowing before the real one.
3. Check you can get from the report's recovery point to an actual restore: the
   snapshot it names exists in your backup system.
4. `inquest-eval` prints how the engine scores on the built-in scenarios; after an
   upgrade, the table should not get worse ([evaluation](evaluation.md)).

Keep a **baseline** in mind: the rules that ask "is this new?" compare with the
first day of the case (or a third of a short case). If you can, include a quiet
week of logs from before the incident, so what was normal is on record.

## Upgrading

Replace the binary. The case format carries no version number yet, so nothing
promises that a case from one release is read by the next: keep the old binary
beside the new one until you have run `verify` on your cases with the new one.
Re-ingesting from the evidence files always works.

## When something looks wrong

| You see | It means | Do |
|---|---|---|
| `N problems` from `verify`, "cannot be read" | the case remembers the evidence at the path where it was ingested, and the file is not there | put the evidence back at that path (in a container, mount the same folders as when you ingested) |
| `verify` says a file's digest or binding changed | the evidence file was edited, replaced or re-ingested with other settings | use the original copy; if the file really changed, that is a finding in itself |
| a time that is hours off | the wrong zone for a syslog file | re-ingest with `zone=` set to the host's own zone (`date +%z` on the host) |
| every syslog event in the wrong year | the file's year differs from the case's creation year | re-ingest with `year=` |
| many "skipped" lines in `ingest` | a format the parser does not know, or a truncated file | look at the examples it prints; pass `parser=` if it chose the wrong one |
| "0 events" from a file | an empty file, or the audit log without `execve` records | check the audit rules are on (`auditctl -l`): no execve means no process evidence |
| an incident with no way in named | the earliest finding is used when no login can be tied to it | read the findings; the report says so |
| nothing found on a host you believe was hit | slow, quiet or log-less activity ([what the rules do not catch](detections.md#what-the-rules-do-not-catch)) | ask for more logs: the audit log on that host, the network sensor's, the backup catalog |
| `INQUEST_ANTHROPIC_KEY is not set` | `-model anthropic` needs its own variable | set it, or use `-model ollama`, or no model |

## Using it from an AI assistant

`inquest mcp -case DIR` speaks MCP over stdin and stdout, so an assistant that
supports MCP servers can ask a case questions: the overview, events, entities
and their links, findings, incidents, the backups, an indicator lookup, the
report and a graph. Every tool is read-only, every answer is cleaned and marked
as data, and no port is opened. Register it the way your assistant registers a
stdio server, for example:

```json
{"mcpServers": {"inquest": {"command": "inquest", "args": ["mcp", "-case", "/cases/acme-2026-03"]}}}
```

The assistant reads log text, which an attacker may have written. Inquest wraps
what it returns as data and flags text that reads like an instruction, but the
assistant's own safeguards still apply. If the assistant is hosted, the case's
text goes to its provider.

## Backing up and retiring cases

- A case is a folder: copy it, archive it, or put it in a backup. To keep it with
  its evidence, keep the evidence folder at the same path, or re-ingest from the
  evidence on the other side.
- When the review is over, delete the case and the evidence copy, or archive both
  into encrypted storage. Nothing else on the machine holds the logs.

## Working on the code

[RUNNING.md](../RUNNING.md) lists the commands, the fuzzers and the benchmarks;
[CONTRIBUTING.md](../CONTRIBUTING.md) is for changes.
