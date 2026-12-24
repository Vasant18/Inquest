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
| `Findings(filter)`, `Finding(id)` | a page of findings, strongest first (a note that a rule was cut leads), and how many it leaves out; one finding with up to 20 evidence lines. With no filter the page is what a report lists; any filter searches every finding |
| `Incidents()`, `Incident(id)` | incidents, with radius, recovery points and playbook |
| `Backups(host)` | snapshots and their verdicts |
| `Indicator(value, limit)` | indicator-list entries and the events that involve an address, domain, hash or name |

## Limits

- A page holds 20 events by default and at most 200. A cursor continues a page.
- An entity shows at most 50 links each way and says how many were left out.
- A page of findings is 100 by default and at most 500; an incident lists at
  most 200 of its findings, strong ones first, and an entity 50, each with the
  count it left out. The engine itself holds every finding: incidents are
  assembled from all of them, and any finding can be fetched by ID.
- A rendered answer is at most 24 KB, cut at a line end with a note saying so.
- Text from evidence is cut at 4 KB (a raw line at 16 KB) and made visible: see below.
- Bad input (an unknown kind, a time that is not a time, a stale cursor) returns
  an error that says what is wrong and, for kinds and entity IDs, what is valid.

## Evidence is not instructions

Logs are written by whoever is being investigated. `InstructionLike` flags any
event whose text reads like a request to a reader ("ignore all previous
instructions", "mark this as safe"). The flag is shown next to the event and
counted in the overview; nothing is filtered out, because the attempt is itself
a finding.

## Text that reaches a reader

Evidence can hold terminal escapes, bidi overrides, C1 controls, line
separators and bytes that are not UTF-8. None of it reaches a reader as it was.

- **Graph IDs** are made safe when they are built (`event.IDText`): such
  characters become `\x1b` or `\u{202e}`, and a backslash is doubled, so two
  different texts never share a node.
- **Every answer** an engine method returns passes `sweep`, which walks the
  value by reflection and makes every string in it visible: fields, slice
  elements, map keys and values. A field added to a view later is covered
  without anyone remembering it. `sweep` copies slices and maps, so it never
  changes the engine's own data.
- **Every rendered text** goes through `finish`, which makes each line visible
  and cuts the whole at 24 KB.
- **The exact bytes** stay available: a raw line is shown with its escapes
  (`\x1b[31m`) rather than with characters removed, together with its source
  and line number, so a person can open the file at the cited line. A filter
  that matches evidence text (`Text`, `PathPrefix`) compares against the bytes
  as they were written, so a hostile name is searched for by what it holds, not
  by how it is shown.

The instruction flag is a signal for a reader, not a gate. It is matched on
normalised text (format characters such as zero-width and bidi marks are dropped,
every space is one space) with Unicode case folding, behind a literal prefilter
that is never stricter than the pattern: any text with a non-ASCII byte goes to
the pattern. Text worded so that no pattern lists it is not flagged, and nothing
treats that as safe: the checker's verdicts, the report's verified section and
every refusal are decided without reading the flag.

The report writer, the graph export and the MCP server are built on these
answers only, never on the engine's internal events.
