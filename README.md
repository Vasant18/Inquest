# Inquest

> Was this server compromised? Who did it, what did they touch, how far did it
> spread, and which backup is the last clean one?

Inquest answers from the logs you already have. It reads them into one case,
finds the intrusion with fixed rules, and writes a report in which every
statement points at the log lines behind it. A model can help investigate, but
it can only add words. It cannot change what the report says is verified.

## The answer

This is the start of a real report, from a simulated ransomware intrusion on four
hosts (`inquest-sim -scenario ransomware`):

```text
## Incident INC-2d93377a
- Onset: 2026-03-02T06:02:00Z
- Got in: brute-force-then-login on files1 at 2026-03-02T06:04:28.56Z, event 2580914c61f9dae12f174730
- The attacker controlled: users user:deploy@files1, user:root@files1;
  addresses 198.51.100.99; 1 sessions and 6 processes

### Recovery points
- files1 /srv/files: restore snapshot files1-024 (the newest snapshot taken
  5h32m0s before the onset; the backup system called it clean)
  - not used: files1-030: taken after the onset, not trusted although the backup system called it clean
  - not used: files1-036: marked suspect

### Playbook
...
2. [contain]  Block 198.51.100.99 at the perimeter
3. [accounts] Disable the account deploy on files1, end its sessions and reset its credentials
5. [restore]  Restore /srv/files on files1 from snapshot files1-024 of 2026-03-02 00:30
...
```

The report goes on with the blast radius in three rings (what the attacker
changed, the hosts they reached, the credentials they could have read), the
findings behind it, and an appendix of every raw log line it cites.

![Evidence files go through the engine to the report; the model reads through the query layer and is judged by the checker](docs/diagrams/inquest-architecture.svg)

## What it reads

| Evidence | Format |
|---|---|
| Linux audit log | `audit.log`, including hex-encoded arguments, joined by event |
| Authentication log | syslog `auth.log` / `secure`: `sshd`, `sudo`, `su`, PAM, account changes |
| journald | `journalctl -o json` |
| Network | Zeek `conn.log` and `dns.log`, as JSON or TSV |
| Files | JSON lines from any file monitor |
| Backups | a snapshot catalog with the backup system's verdicts |
| Indicators | a STIX 2.1 bundle, or a CSV of `type,value,label` |

Each event gets an ID from the file's digest, the line and the text, so any
finding leads back to one line in one file. `inquest verify` re-reads the files
and says if the case no longer matches them.

## The model is held to the evidence

Log text is written by the attacker: user names, commands, file names. So the
model never decides anything the evidence cannot show.

- **The engine finds the facts.** Rules find the intrusion, the way in, who the
  attacker controlled, what they touched and the recovery point. They run
  without a model.
- **The model proposes.** It is a read-only agent. Everything it reads arrives
  as marked data, and a copy of the marker inside the data is broken, so evidence
  cannot close the data early.
- **The checker judges every claim.** A claim is accepted only if the events it
  cites exist, are about its subject and agree with the engine for the same
  incident. Anything else is rejected, with the reason.
- **Verified statements are the checker's words.** It writes them from the
  engine's facts. The model's own text goes last, under a heading that says it
  is not verified. A summary that tries to clear an attacker is withheld, and the
  report still says how many incidents the engine found.

![A claim passes four gates in turn; each failure is rejected with its reason](docs/diagrams/inquest-checker.svg)

Evidence is never executed or opened, only read. Every control character is shown
escaped, and a limit that is reached says so in the report: a cap never turns into
a quiet miss. The model's tests use scripted models: an honest one, a wrong one,
and one that obeys instructions planted in a log. The checker accepts the first,
rejects the second, and verifies nothing the third says beyond the engine's own
recovery point.

## How well it works

Each scenario is built in the raw log formats above, with its truth kept apart.
Cells are precision/recall over three seeds; about 3,000 events are analysed in
20 to 35 ms.

| Scenario | Incident | Way in | Users | Addresses | Blast radius | Recovery point |
|---|---|---|---|---|---|---|
| password guessing | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | exact |
| web shell | found | right | 1.00/1.00 | 1.00/**0.00** | 1.00/1.00 | exact |
| stolen key, lateral movement | found | right | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | exact, two hosts |
| ransomware | found | right | 1.00/1.00 | 1.00/**0.50** | 1.00/1.00 | exact |
| insider copying data out | found | n/a | 1.00/1.00 | 1.00/1.00 | 1.00/1.00 | n/a |
| an ordinary day | none, correctly | | | | | |

What this does not show:

- The scenarios and the rules were written together, so a perfect row means a
  rule does what it says. It does not show that real attackers behave like the
  scenario.
- The attacker's own servers are missed unless they are on the indicator list: the
  web shell's call-home address, and the ransomware payload host.
- Real logs are messier than simulated ones, and each scenario has one attacker.
- A real model has not been run, only the scripted ones.
- Logs have no proof of integrity before collection. An attacker who can rewrite
  them first can hide.

## Run it

Go 1.27, the standard library only, plus the [WAYNE](https://github.com/Vasant18/Wayne)
module beside it (`../wayne`) for the investigator.

```sh
go test -short ./...                       # about ten seconds
go build -o inquest ./cmd/inquest && go build -o inquest-sim ./cmd/inquest-sim

./inquest-sim -scenario ransomware -seed 1 -out ev
./inquest ingest -case case -name demo -hosts ev/hosts.json \
  'ev/files1/audit.log#parser=auditd,host=files1,year=2026,zone=UTC' \
  'ev/files1/auth.log#parser=authlog,host=files1,year=2026' \
  ev/zeek/conn.log ev/backups.jsonl ev/indicators.csv
./inquest verify -case case
./inquest incidents -case case
./inquest report -case case > report.md
./inquest graph -case case -format mermaid
./inquest mcp -case case                   # read-only, over stdio, for another agent
```

Inquest opens no network port. To let a model investigate, use
`inquest investigate -case case -model anthropic` with `INQUEST_ANTHROPIC_KEY`
set, or `-model scripted:FILE`. [RUNNING.md](RUNNING.md) has the OpenAI and Ollama
options, the fuzzers and the benchmarks.

## More

[DESIGN.md](DESIGN.md) is the architecture and why. The detail is in `docs/`:
[parsers](docs/parsers.md), [detections](docs/detections.md),
[incidents](docs/incidents.md), [the investigator](docs/investigator.md),
[the evaluation](docs/evaluation.md) and [numbers](docs/numbers.md). The diagrams
are in [docs/diagrams](docs/diagrams).
