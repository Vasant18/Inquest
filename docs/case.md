# The case directory

A case is a directory that holds the evidence an investigation reads and every
event those files gave.

```
case/
  case.json      name, creation time, host inventory (host name to addresses)
  sources.json   one entry per evidence file
  events.jsonl   every event, sorted by time, then ID
  notes.jsonl    what the investigator ran and concluded, appended
```

## What a source entry records

For each file: the path it was read from, its SHA-256 and size, the parser, the
host, the year hint and zone used for timestamps that carry none, its label
(used in every event and citation), and a **binding**.

The binding is a SHA-256 over the file's digest, label, parser, host, year,
zone and the host inventory, each length-prefixed. It is computed when the file
is added.

## An event ID

An event's ID is the first 12 bytes of a SHA-256 over the file's digest, the
line number, the position within the line and the raw text. The same file
always gives the same IDs, and an edited file gives different ones. Two events
in one case never share an ID: `Open` refuses a case that does, and `Add`
refuses a file whose parser would produce one.

## What `inquest verify` checks

It re-reads every evidence file and compares it with what the case holds:

- the file can still be read, and its digest and size are unchanged;
- the binding still matches the recorded settings, so a changed parser, host,
  year, zone, label or inventory is reported even when the events were
  rewritten to match;
- re-parsing gives exactly the events the case holds: none is missing, none is
  edited, none comes from no source;
- no event ID is held twice, and the number of events the case holds equals
  the number the sources give.

## What it does not detect

A case is tamper-evident relative to the settings recorded in it. The binding
is a plain hash, not a signature or a keyed hash. Someone who can rewrite the
whole case directory consistently (the files, the events and the bindings) can
make it verify. Anchoring the case's head hash somewhere the attacker cannot
write, or signing it, would close that; Inquest does not do either.

Verify also does not say that the evidence is true. A log an attacker edited
before it was taken into the case verifies fine. It only says nothing changed
afterwards.
