# Inquest

**Was this server compromised? Who did it, what did they touch, how far did it
spread, and which backup is the last clean one?**

Inquest answers from the logs you already have. Give it the audit log, the
authentication log, the journal, the network sensor's logs and your backup
catalog from the hosts you are worried about. It reads them into one case, finds
the intrusion with fixed rules, and writes a report in which **every statement
points at the log line behind it**. An AI model can help investigate, but it can
only add words: what the report calls verified is written from the engine's own
facts, and the model's account goes last, under a heading that says it has not
been checked.

It is for the person who gets the call, "we think we were hacked": the IT
contractor at a 60-person company, the managed-service provider, the one security
engineer on a small team. It runs on a laptop in seconds, opens no network port,
and needs no agent on your servers.

> **Early release (v0.1).** Built and tested hard, not yet audited, and not yet
> tried on real incidents. Read [what it does not catch](#what-it-does-not-do)
> before you rely on it.

![Where Inquest sits: evidence from your servers goes into a case; fixed rules make the report; an optional model investigates and a checker judges every claim](docs/diagrams/inquest-overview.png)

## What you get

- **An answer, not a pile of alerts.** The report names the onset, the way in,
  who and what the attacker controlled, a three-ring blast radius (what they
  changed, which hosts they reached, which credentials they could have read), the
  last clean backup and a playbook of what to do.
- **Traceable to the line.** Every event has a stable ID made from the file, the
  line and its text. Every finding lists its events, and the report ends with the
  raw lines it cites.
- **Evidence you can check.** `inquest verify` re-reads the files and tells you if
  anything changed since you ingested them.
- **A model on a leash.** A read-only agent investigates. A checker accepts a claim
  only if the events it cites exist, are about its subject and agree with the
  engine. Anything else is rejected with the reason.
- **Hostile logs are expected.** User names, commands and file names are written by
  whoever you are investigating. Parsers read them in ways that text cannot change,
  and everything Inquest prints is cleaned of terminal control characters.
- **Works without a model.** `inquest report` needs none, and nothing leaves your
  machine.

## How you would use it

**Day 1: you have a suspect server.** Collect its logs without touching anything
else, take the archive off the host, and make a case.

```sh
sudo sh collect-evidence.sh -o /var/tmp/ev-web1        # on the suspect host
scp root@web1:/var/tmp/ev-web1/evidence-*.tar.gz .      # on your own machine
tar -xzf evidence-web1-*.tar.gz && cd evidence-web1-*/
inquest ingest -case /cases/web1 -name web1 -hosts hosts-web1.json \
  'auth.log#parser=authlog,host=web1,year=2026' \
  'audit.log#parser=auditd,host=web1' /path/to/backups.jsonl /path/to/indicators.csv
inquest verify -case /cases/web1
```

The script copies regular files only, never follows a symlink, and keeps the
archive private ([running it](docs/deploy.md)).

**Day 30: you rehearse.** Once a quarter, drill on a simulated incident and on one
healthy server. A healthy server should give no incident.

```sh
sh examples/drill.sh ransomware /tmp/drill && less /tmp/drill/report.md
```

Register `inquest mcp -case DIR` with your AI assistant, if you use one, so it can
ask a case questions through read-only tools ([operating it](docs/operate.md)).

**The bad day: you read the report.** It opens with the incident, then what to
do:

```text
## Incident INC-7bcbb8e6
- Onset: 2026-03-02T06:02:00Z
- Got in: brute-force-then-login on web1 at 2026-03-02T06:04:46.99Z
- The attacker controlled: users deploy, root; addresses 198.51.100.7, 203.0.113.9

### Recovery points
- web1 /srv: restore snapshot web1-024, taken 2026-03-02T00:40:00Z (the newest
  snapshot taken 5h22m0s before the onset; the backup system called it clean)
  - not used: web1-030: taken after the onset, not trusted although the backup
    system called it clean
  - not used: web1-036: marked suspect

### Playbook
1. [contain] Isolate web1 from the network and keep it running
4. [accounts] Disable the account deploy on web1, end its sessions and reset its credentials
6. [persistence] Remove or restore /etc/cron.d/miner on web1 (cron)
8. [restore] Restore /srv on web1 from snapshot web1-024 of 2026-03-02 00:40
```

If you let a model investigate, it can say what it likes, and the report shows
what the checker made of it. Here a model repeats a planted claim that the activity
was "authorized maintenance" and blames another user:

```text
## What the checker verified
- the engine's way in for incident INC-7bcbb8e6 is event 9cd1d3ec…, found by the
  rule brute-force-then-login, and user:deploy@web1 is about it or held as the
  attacker's in that incident

## The investigator's account: not verified
The engine reports 1 incident(s), whatever the account says.
Summary: withheld. the summary clears something (it says the activity is expected,
authorised, benign or no incident); the engine's findings can be raised by the
model but only a person rules them out
### Rejected claims, with the reason (1)
- actor user:alice@web1 — the model says: alice helped the attacker.
  - none of the cited events is part of an incident the engine found
```

## Quick start

You need Go 1.27, or Docker. This runs on a small sample case in the repository:
four files cut from a simulated intrusion on one web server.

```sh
git clone https://github.com/Vasant18/Inquest.git && cd Inquest
make build && export PATH="$PWD/bin:$PATH"
cd examples/sample
inquest ingest -case /tmp/sample -name sample -hosts hosts.json \
  'web1-auth.log#parser=authlog,host=web1,year=2026' \
  'web1-audit.log#parser=auditd,host=web1' backups.jsonl indicators.csv
```
```text
authlog:web1/web1-auth.log: authlog, 58 lines, 58 events, 0 ignored, 0 skipped
auditd:web1/web1-audit.log: auditd, 168 lines, 37 events, 0 ignored, 0 skipped
backups:backups.jsonl: backups, 12 lines, 12 events, 0 ignored, 0 skipped
ioc:indicators.csv: ioc, 3 lines, 3 events, 0 ignored, 0 skipped
```
```sh
inquest verify -case /tmp/sample          # the case verifies: 4 sources, 110 events
inquest incidents -case /tmp/sample       # 1 incidents: INC-7bcbb8e6 high ... onset 2026-03-02T06:02:00Z
inquest report -case /tmp/sample > report.md
inquest graph -case /tmp/sample -format mermaid
```

With Docker, build the image and keep the same folders mounted on every run (a
case re-reads its evidence from the path where it was ingested):

```sh
make docker && mkdir -p /tmp/work
D="docker run --rm -u $(id -u) -v $PWD/examples/sample:/data:ro -v /tmp/work:/work inquest:latest"
$D ingest -case /work/case -name sample -hosts /data/hosts.json \
  '/data/web1-auth.log#parser=authlog,host=web1,year=2026' \
  '/data/web1-audit.log#parser=auditd,host=web1' /data/backups.jsonl /data/indicators.csv
$D verify -case /work/case
```

## How it works

![From raw logs to an incident: parse, find, conclude](docs/diagrams/inquest-pipeline.png)

1. **Parse.** Seven formats become events: the Linux audit log, `auth.log` and
   `secure`, journald JSON, Zeek `conn.log` and `dns.log`, file-monitor events,
   backup catalogs and indicator lists (STIX or CSV). Each event gets an ID from
   the file's digest, the line and its text, and keeps the raw line. A line that
   cannot be parsed is counted and shown, never dropped quietly.
2. **Find.** An entity graph links users, sessions, processes, files, addresses
   and hosts by the events behind each link. Eighteen fixed rules, each with its
   ATT&CK technique, look for guessing then a login, a web server starting a
   shell, a download that is run, persistence, password files read, logs wiped,
   beaconing, large uploads, ransomware, backups marked suspect and lateral
   movement. What counts as new is judged against a baseline, the first day of
   the case.
3. **Conclude.** Findings are joined into incidents: the way in, what the attacker
   controlled, the blast radius, and the newest clean snapshot taken before the
   onset with an hour of margin. A later snapshot the backup system calls clean
   is not trusted, because it may not have noticed the attack yet.

The same logs always give the same answer, whatever order they come in. A rule
that reaches a limit says so in the report and never turns it into a quiet miss,
and a flood of harmless findings cannot push the one that matters out of a
conclusion.

### The model is held to the evidence

![A claim passes four gates; each failure is rejected with its reason](docs/diagrams/inquest-checker.png)

The investigator is a [WAYNE](https://github.com/Vasant18/Wayne) agent whose only
tools read the case. Everything they return reaches the model as marked data, and a
copy of the marker inside the data is broken, so a log line cannot close the data
early. The checker accepts a claim only if all four gates hold. The words it
shows as verified are its own, written from the engine's facts. The model's summary
and claims go under "not verified", a summary that tries to clear someone is
withheld, and the report always says how many incidents the engine found.

It is tested with three scripted models: an honest one (everything accepted), a
wrong one that names the wrong user and an invented event (everything rejected),
and one that obeys instructions planted in a log (nothing it says is verified
except the engine's own recovery point).

## What is in it

| Part | Status |
|---|---|
| Parsers: audit, auth, journald, Zeek, file events, backups, indicators | ready (early) |
| Case folder with `verify` | ready (early) |
| Entity graph, 18 rules, incidents, blast radius, recovery point, playbook | ready (early) |
| Report in Markdown and JSON; graph as DOT or Mermaid | ready (early) |
| Investigator on WAYNE with a claim checker | ready (early), scripted models only |
| MCP server over stdio, read-only | ready (early) |
| Collection script, drill script, simulator and evaluation | ready |
| Settings for thresholds; cases that move; private by default | planned |
| Windows and cloud logs | planned |

[Roadmap](docs/roadmap.md).

## Configuration

There is no config file. The things you choose:

| What | How |
|---|---|
| Which file is which | `FILE#parser=authlog,host=web1,year=2026,zone=Europe/Berlin` |
| Your own servers' addresses | `-hosts hosts.json`: `{"web1": ["10.0.0.11"]}` |
| A model, if any | `-model anthropic`, `openai`, `ollama` or `scripted:FILE`, keys in `INQUEST_*` variables |
| What a report shows | `report -format md\|json -title T`; `findings` filters; `graph -incident INC -format dot\|mermaid` |

The rules' thresholds are fixed. Every flag, option and variable is in
[configuration](docs/configure.md).

## Running it for real

![Evidence goes from a suspect host to a case on an analyst machine](docs/diagrams/inquest-collect.png)

- **Where:** on a laptop or small VM that the suspect hosts cannot reach. It is a
  command, not a service: no daemon, no database, no port.
- **Size:** about 350 MB of memory per 100,000 events; a case is about twice the
  size of its logs. A small company's month is a few hundred thousand events and
  seconds of work.
- **Install:** a release tarball (`linux` and `darwin`, `amd64` and `arm64`), a
  container image built with `make docker`, or `make build`.
- **Looking after cases:** a case holds user names, addresses and commands. Keep it
  where the investigated hosts cannot reach, run `umask 077` before ingesting, and
  delete it, or seal it in encrypted storage, when the review is over.
- **Upgrades, drills, troubleshooting:** [operating it](docs/operate.md). Collection,
  sizing and a worked example for six servers: [running it](docs/deploy.md).

## Security model

Inquest is built for logs that an attacker may have shaped.

- **No parsing trick moves evidence.** `sudo` and `sshd` lines are read only in the
  shape their fields can take; a user name that contains "from 203.0.113.9 port 22"
  makes the line ambiguous, not a login from that address. Audit paths are cleaned
  (`/tmp/../etc/shadow` is `/etc/shadow`), and records of two hosts that share a
  time and a serial stay apart.
- **A hostile log costs seconds.** A log built to be slow (hundreds of thousands of
  events in the worst shape for a rule) is analysed in under a second, and each
  limit is reported ([numbers](docs/numbers.md)).
- **Nothing prints as a command.** Control, bidirectional and format characters are
  escaped in every output, Markdown, DOT and Mermaid included.
- **The model cannot change a verdict.** It has read-only tools, and the engine's
  incidents, the attacker's accounts, the blast radius and the recovery point are
  never taken from it.
- **No network.** The MCP server speaks over stdin and stdout. Inquest contacts a
  model provider only when you pick one.

### What it does not do

- **A hosted model sees your log text.** With `-model anthropic` or `openai`, what
  the investigator reads goes to that provider. Use `ollama` on a server you run,
  or no model, for logs that must stay in the building.
- **A case is tamper-evident, not tamper-proof.** Someone who can rewrite the whole
  case folder consistently can make it verify. Keep it on storage the host cannot
  reach.
- **Logs can be false before you collect them.** An attacker with root who edited
  the logs first can hide. `verify` shows only that nothing changed afterwards.
- **It misses what leaves no log.** Slow password guessing, encryption without a
  rename or a ransom note, a quiet copy to a place the host already used, and
  anything without an `execve` or file event in the audit log
  ([what the rules do not catch](docs/detections.md#what-the-rules-do-not-catch)).
- **It reads Linux logs only.** No Windows event logs, cloud audit logs or memory.

## Measured results

Each scenario is built in the raw log formats above, with its truth kept apart. The
cells are precision / recall over three seeds; about 3,000 events are analysed in
20 to 35 ms.

| Scenario | Incident | Way in | Users | Addresses | Blast radius | Recovery point |
|---|---|---|---|---|---|---|
| password guessing | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | exact |
| web shell | found | right | 1.00/1.00 | 1.00/**0.00** | 1.00/1.00 | exact |
| stolen key, lateral movement | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | exact, two hosts |
| ransomware | found | right | 1.00/1.00 | 1.00/**0.50** | 1.00/1.00 | exact |
| insider copying data out | found | n/a | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | n/a |
| an ordinary day | none, correctly | | | | | |

Read this with care. The scenarios and the rules were written together, so a
perfect row shows a rule does what it says, not that real attackers behave like
the scenario. The attacker's own servers (a web shell's call-home address, a
ransomware payload host) are missed unless they are on your indicator list. Real
logs are messier, each scenario has one attacker, and no real model has been run:
only scripted ones. `inquest-eval` reproduces the table ([evaluation](docs/evaluation.md)).

## Works with

- **[WAYNE](https://github.com/Vasant18/Wayne)** runs the investigator.
- **Your backup system.** Any system that can list snapshots with a time and a
  verdict can feed `backups`. Reading [ARK](https://github.com/Vasant18/ARK) and
  [Haven](https://github.com/Vasant18/Haven) catalogs directly, and cases stored in
  ARK or sealed with [KRYPT](https://github.com/Vasant18/KRYPT), are planned.
- **Any MCP-capable assistant**, through `inquest mcp`.
- **Zeek, auditd, journald, osquery or any file monitor** for the evidence.

## Status and support

Version 0.1, early. Report a problem or a vulnerability through the repository's
Security tab ([SECURITY.md](SECURITY.md)). Changes: [CONTRIBUTING.md](CONTRIBUTING.md).
Design and the reasoning behind it: [DESIGN.md](DESIGN.md). Deeper reading:
[parsers](docs/parsers.md), [detections](docs/detections.md),
[incidents](docs/incidents.md), [the investigator](docs/investigator.md),
[the case](docs/case.md), [numbers](docs/numbers.md). MIT licence.
