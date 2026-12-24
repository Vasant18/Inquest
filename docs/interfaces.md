# Interfaces

## The command

| Command | What it does |
|---|---|
| `ingest -case DIR [-name N] [-hosts FILE] FILE[#opts]…` | parse files into a case (creating it with the host inventory, or adding to it) |
| `verify -case DIR` | re-read every source, check digests and settings; exit 1 on a problem |
| `findings -case DIR [filters] [-limit N]` | a page of findings, strongest first, and how many it leaves out |
| `incidents -case DIR [-id INC]` | the incidents, or one in full |
| `timeline -case DIR [-entity ID] [-after T] [-before T] [-limit N] [-cursor C]` | events, oldest first |
| `graph -case DIR [-incident INC] -format dot\|mermaid` | one incident's blast radius |
| `report -case DIR [-format md\|json] [-title T]` | the engine's report |
| `investigate -case DIR -model … [-q Q] [-steps N] [-format md\|json] [-out FILE]` | run the investigator, check it, write the report, and record the account in the case's `notes.jsonl` |
| `mcp -case DIR` | serve the case over MCP on stdio |

Everything the command prints passes one filter: control characters (including
DEL and the C1 set), format characters such as bidi overrides, line and paragraph
separators and invalid bytes are written as `\x1b` or `\u{202e}`. A field from a
log, a parser, the case files or the command line cannot reach a terminal as a
control sequence; a test runs every command against a case whose every name and
field is hostile.

## The report

Built only on the query layer's answers and the checker's report. In order: the
engine's incidents (onset, way in, who and what the attacker controlled, the
three rings of the blast radius, recovery points, the playbook), the findings
page with how many it left out, **what the checker verified** (statements the
checker wrote), **the investigator's account, not verified** (the model's own
words with the status of each, rejected claims with their reasons, and a count of
claims that read planted text), and an appendix of every cited raw line.

In Markdown, anything from evidence is in a code span, which cannot start a
heading, a link or a tag; the model's words are escaped. Raw lines are shown with
their control characters escaped, with the file and line, so a person can open
the source at the cited line.

## Graphs

`graph` writes DOT or Mermaid. Node names are made up (`n1`, `n2`…); the text of
evidence appears only inside labels, escaped for the format (backslash and quote
for DOT, numeric entities for every syntax character in Mermaid). A graph shows
the incident's hosts, the attacker's addresses, accounts and sessions, and the
first 30 items of each ring, with the engine's own links between them.

## MCP

`inquest mcp` speaks JSON-RPC 2.0 over stdin and stdout, one message a line
(`initialize`, `ping`, `tools/list`, `tools/call`). It offers the investigator's
read-only tools, plus `report` and `graph`. Every tool is annotated read-only;
every answer is the query layer's cleaned view, wrapped as data; a request is at
most 1 MiB and an answer is cut at about 28 KiB. It opens no port.
