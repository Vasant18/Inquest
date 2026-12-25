# Running

Everything here runs offline once the modules are fetched. Inquest uses the Go
standard library and the tagged [WAYNE](https://github.com/Vasant18/Wayne) module
for the investigator; `go build` fetches it. To work on both together, see
[CONTRIBUTING.md](CONTRIBUTING.md).

```sh
make test                   # go vet, go test -short ./..., and the collection script's tests
go test ./...               # adds the longer stress cases
go test -race -short ./detect ./incident ./query ./mcp ./check ./agent ./report ./cli
sh examples/test-collect.sh # the collection script against a hostile fixture, no root needed
```

The shell tests run under macOS, Debian and busybox. Without `python3` or `perl`
the collection script copies nothing, and the tests then check just that.

## The commands

`sh examples/drill.sh [SCENARIO]` runs all of this on a simulated incident and
writes the report. By hand:

```sh
make build                  # inquest, inquest-sim and inquest-eval in bin/
export PATH="$PWD/bin:$PATH"

inquest-sim -scenario ransomware -seed 1 -out /tmp/ev      # raw logs, hosts.json, truth.json
inquest ingest -case /tmp/case -name demo -hosts /tmp/ev/hosts.json \
  '/tmp/ev/files1/audit.log#parser=auditd,host=files1,year=2026,zone=UTC' \
  '/tmp/ev/files1/auth.log#parser=authlog,host=files1,year=2026' \
  /tmp/ev/zeek/conn.log /tmp/ev/backups.jsonl /tmp/ev/indicators.csv
inquest verify -case /tmp/case
inquest incidents -case /tmp/case
inquest report -case /tmp/case
inquest-eval -seeds 3 -v
```

A file's settings follow `#` and are comma separated: `parser`, `host`, `year`,
`zone`. A parser is chosen from the first line when none is named.

## Investigating with a model

```sh
inquest investigate -case DIR -model scripted:turns.json     # a recorded script, no model
INQUEST_ANTHROPIC_KEY=… inquest investigate -case DIR -model anthropic
INQUEST_OPENAI_KEY=… INQUEST_MODEL=… inquest investigate -case DIR -model openai
INQUEST_OLLAMA_URL=http://localhost:11434/v1 INQUEST_MODEL=… inquest investigate -case DIR -model ollama
```

Keys are read only from these names, never from `ANTHROPIC_API_KEY` or
`OPENAI_API_KEY`, and the public API URLs are used. No real model has been run
for this repository; the tests use a scripted one.

## Fuzzing and benchmarks

```sh
go test -run=NONE -fuzz=FuzzParsers -fuzztime=60s ./source
go test -run=NONE -fuzz=FuzzParseAccount -fuzztime=60s ./agent
go test -run=NONE -fuzz=FuzzTheWholePipeline -fuzztime=60s ./query
go test -run=NONE -fuzz=FuzzServe -fuzztime=60s ./mcp
go test -run NONE -bench . -benchmem ./eval
```

Inquest opens no network ports. Its MCP server talks over stdin and stdout.
