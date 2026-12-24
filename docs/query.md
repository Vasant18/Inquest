# Query layer

`query` is the one read-only way to look at a case. The investigator, the CLI
and the MCP server all go through it, so they see the same answers and the same
limits.

`query.New(events, hosts, cfg)` builds the graph, runs the rules, assembles
incidents and flags events whose text reads like an instruction, once. After
that the engine is only read: any number of queries may run together, and every
answer is a copy, so a caller cannot change what a later query sees.

| Query | Answers |
|---|---|
| `Overview` | span, counts per kind, hosts, findings per severity, incidents |
| `Events(filter)` | pages of events, oldest first, by kind, host, user, program, path prefix, address, domain, text, time, graph node |
| `Event(id)` | one event with its raw line, graph nodes and findings that cite it |
| `Window(id, before, after, limit)` | events on the same host around one event |
| `Entity(id)` | a graph node, its links in and out (most used first), findings, incidents |
| `Timeline(id, ...)` | events about one entity |
| `Find(text, kind, limit)` | entities by part of their name |
| `Findings(filter)`, `Finding(id)` | rule findings, with up to 20 evidence lines for one |
| `Incidents()`, `Incident(id)` | incidents, with radius, recovery points and playbook |
| `Backups(host)` | snapshots and their verdicts |
| `Indicator(value, limit)` | indicator-list entries and the events that involve an address, domain, hash or name |

## Limits

- A page holds 20 events by default and at most 200. A cursor continues a page.
- An entity shows at most 50 links each way and says how many were left out.
- A rendered answer is at most 24 KB, cut at a line end with a note saying so.
- Text from evidence is cleaned of control characters and cut at 4 KB.
- Bad input (an unknown kind, a time that is not a time, a stale cursor) returns
  an error that says what is wrong and, for kinds and entity IDs, what is valid.

## Evidence is not instructions

Logs are written by whoever is being investigated. `InstructionLike` flags any
event whose text reads like a request to a reader ("ignore all previous
instructions", "mark this as safe"). The flag is shown next to the event and
counted in the overview; nothing is filtered out, because the attempt is itself
a finding.
