# Inquest

Inquest investigates an incident from logs. It reads auditd, auth logs,
journald, Zeek, file-monitor events, a backup catalog and indicators into one
case; finds what is wrong with fixed rules; assembles incidents with their
onset, way in, blast radius, recovery points and a playbook; and can let a
model investigate, holding every claim it makes to the evidence.

```sh
inquest ingest -case c -hosts hosts.json audit.log#parser=auditd,host=web1 auth.log#parser=authlog,host=web1,year=2026
inquest incidents -case c
inquest report -case c > report.md
inquest graph -case c -format mermaid
inquest investigate -case c -model scripted:turns.json
inquest mcp -case c            # read-only, over stdio, for another agent
```

## What it does and does not trust

- **Evidence is hostile.** It is parsed with limits, never executed, shown with
  its control characters escaped, and given to a model only as marked data.
- **The model proposes; the engine decides.** Each claim must cite events that
  exist and are about its subject, and agree with the engine's incident. What a
  report calls verified is written by the checker from the engine's facts. The
  model's own words sit in a section labelled as not verified.
- **Nothing is cut silently.** A limit that is reached says so, and the
  report's cut never changes what an incident concludes.
- **It is offline.** No network port, no network call except a model you name.

## Layout

| Package | Role |
|---|---|
| `event`, `casefile`, `source` | events, the case directory, the parsers |
| `graph`, `detect`, `incident` | entity graph, rules, incident assembly |
| `query` | the one read-only, bounded, safe way to look at a case |
| `agent`, `check` | the investigator (read-only tools) and the checker |
| `report`, `mcp`, `cli` | Markdown, JSON, DOT and Mermaid; the MCP server; the command |
| `sim`, `eval` | simulated intrusions with their truth, and the evaluation |

Read `DESIGN.md` for the architecture and why, `RUNNING.md` to run it, and
`docs/` for each part: parsers, detections, incidents, query, investigator,
interfaces, simulator, evaluation and numbers.

## Known limits

- The rules and the scenarios were written by the same people. The evaluation
  shows the rules do what they say, not that real attackers behave like the
  scenarios. See `docs/evaluation.md`.
- Logs carry no proof of their own integrity: an attacker who can rewrite them
  before they are collected can hide. `inquest verify` shows a change made after
  ingest.
- A real model has not been run against it.
