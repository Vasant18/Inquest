# Changelog

## v0.1.0

First public release.

- Parsers for the Linux audit log, `auth.log` and `secure`, journald JSON, Zeek
  `conn.log` and `dns.log`, file-monitor events, backup catalogs and indicator
  lists (STIX 2.1 or CSV), each giving events with stable IDs and the raw line
  kept for citations.
- A case directory that `inquest verify` can re-check against the evidence.
- An entity graph of users, sessions, processes, files, addresses and hosts, and
  rules for logins, execution, persistence, credential access, evasion, network
  behaviour, data theft, ransomware, backups and lateral movement.
- Incidents with onset, the way in, what the attacker controlled, a three-ring
  blast radius, recovery points and a playbook.
- The `inquest` command (`ingest`, `verify`, `findings`, `incidents`,
  `timeline`, `graph`, `report`, `investigate`, `mcp`), with `--version`.
- An investigator on WAYNE whose claims are checked against the evidence; its
  words are kept in a section marked not verified.
- A read-only MCP server over stdio.
- `inquest-sim` and `inquest-eval`: simulated incidents with the right answers,
  and a table of how the engine scores on them.
- Release tarballs, a container image, a script that collects the logs from a
  host, and a small sample case.
