# Running

Everything here is offline and uses the Go standard library, plus the
`wayne` module beside this one (`../wayne`).

```sh
go vet ./...
go test -short ./...        # unit tests; the longer evaluation is skipped
go test ./...               # includes the evaluation
```

Parsers are fuzzed:

```sh
go test -run=NONE -fuzz=FuzzParsers -fuzztime=60s ./source
```

Inquest opens no network ports. Its MCP server talks over stdin and stdout.
