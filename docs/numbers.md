# Numbers

Measured on an Apple M2, Go 1.27.4, macOS 27.3, one run of
`go test -run NONE -bench . -benchtime 5x -benchmem ./eval`. They are for
orientation, not a promise.

## Speed

| Stage | 3,000 events | 100,000 events |
|---|---|---|
| Entity graph | 2.8 ms | 128 ms |
| Detection rules (all 18) | 3.4 ms | 144 ms |
| Incident assembly | 0.5 ms | 12 ms |
| Everything (`query.New`: graph, rules, incidents, indexes, flags) | 26 ms | 0.95 s |

| Parser, on the simulated logs | Time | Throughput |
|---|---|---|
| auditd (one host, three days) | 3.7 ms | 62 MB/s |
| zeek conn.log | 3.5 ms | 75 MB/s |
| auth log | 0.38 ms | 22 MB/s |
| backup catalog, indicators | 0.27 ms, 5 us | |

| Query (3,000-event case) | Time |
|---|---|
| overview | 70 us |
| one event, in full | 11 us |
| an entity and its links | 9 us |
| a page of 50 events | 0.45 ms |
| an incident | 21 us |
| the whole Markdown report | 0.16 ms |
| a graph | 0.11 ms |
| an MCP tool call, end to end | 45 us |

Memory for the 100,000-event case is about 350 MB allocated over the run.

## What a hostile log costs

Every rule is bounded on a log built to slow it, and each limit is reported when
it is reached (see `docs/detections.md`):

| Log | Before the fix | Now |
|---|---|---|
| 50,000 archiver runs and 50,000 uploads (750,000 events) | minutes | 0.15 s, cut reported |
| 100,000 events, one program deleting at the threshold | 4 min 28 s, 37,600 findings | 0.1 s, 200 bursts and a note |
| 330,000 events of failed and successful logins across months | 42 s | 0.2 s |
| 100,000 downloads of one path, then 100,000 runs of it | 22 s | 0.03 s |
| 100,000 findings on one host (incident assembly) | did not finish in 10 minutes | 20 ms |

The instruction-phrase flag ran a regular expression over every string of every
event, which was 90% of the analysis time; a literal prefilter, proved against
the pattern on 20,000 random strings, made it ten times faster.

## Tests

`go test -short ./...` runs 458 tests (618 with subtests) in about 12 seconds.
`go test ./...` adds the longer stress cases and takes about 25 seconds. With the
race detector on the packages that run concurrently, the tests pass.

## Fuzzers

| Fuzzer | What it holds |
|---|---|
| `source` `FuzzParsers` | every parser: events have valid IDs from their raw text, times in range, bounded fields, no two events at one line and part |
| `agent` `FuzzParseAccount` | the claim parser: bounded size and fields, no panic |
| `query` `FuzzTheWholePipeline` | any events give the same analysis twice and answers that are safe to print |
| `detect` `FuzzShellFields` | the command-line splitter reads at most its limits and says when it cut |
| `mcp` `FuzzServe` | any bytes on stdin give valid JSON lines out |
| `report` `FuzzEscaping` | nothing in a code span leaves it; Markdown, DOT and Mermaid escaping |

Each was run for 20 to 25 seconds at the end of the build without a failure.
