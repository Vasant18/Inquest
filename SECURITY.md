# Security

Inquest is an early release (v0.1) and has not had an independent security audit.

## Reporting a problem

Please report a vulnerability privately through GitHub's "Report a vulnerability"
button on this repository's Security tab (a private advisory), not in a public
issue. Say what you found, the version, and how to reproduce it. You will get an
answer within a week.

## What Inquest is built to withstand

Evidence is written in part by the person being investigated, so every log is
treated as hostile input.

- A parser reads a line only in ways that text inside one field cannot change,
  and marks a line it cannot settle as ambiguous instead of guessing
  ([parsers](docs/parsers.md)).
- A log built to be slow costs seconds, not minutes, and a limit never becomes a
  silent miss ([detections](docs/detections.md)).
- Everything Inquest prints is cleaned of control, bidirectional and format
  characters, so a hostile user name cannot drive a terminal.
- A model's claims are checked against the evidence before they are called
  verified, and its words are kept apart from what the engine found
  ([investigator](docs/investigator.md)).
- It opens no network port. The MCP server speaks over stdin and stdout.

## What it does not cover

- **A hosted model sees your logs.** With `-model anthropic` or `-model openai`,
  what the investigator reads (user names, addresses, commands, file paths) is sent
  to that provider. Use `-model ollama` against a server you run, or no model at
  all (`inquest report` needs none), when the logs must stay in the building.
- **A case is tamper-evident, not tamper-proof.** `inquest verify` shows that the
  evidence files and events still match what was ingested. Someone who can
  rewrite the whole case directory consistently can make it verify. Keep the case
  on storage the investigated host cannot reach ([case](docs/case.md)).
- **Verify says nothing about whether a log is true.** A log an attacker edited
  before collection verifies fine.
- **Slow and quiet attacks are not caught**, and neither is anything that leaves
  no log line ([detections](docs/detections.md#what-the-rules-do-not-catch)).
- Model keys are read only from `INQUEST_ANTHROPIC_KEY` and `INQUEST_OPENAI_KEY`,
  never from the variables other tools read. Do not put a key on a command line.
