# Contributing

Inquest is Go 1.27. Besides the standard library it uses
[WAYNE](https://github.com/Vasant18/Wayne) for the investigator agent.

```sh
make test               # go vet and go test -short ./...
go test ./...           # adds the longer stress cases
go test -race -short ./detect ./incident ./query ./mcp ./check ./agent ./report ./cli
```

[RUNNING.md](RUNNING.md) lists the commands, the simulator and the fuzzers.
Inquest opens no network ports.

## Working with a local WAYNE

`go.mod` depends on a tagged WAYNE release, so a fresh clone builds. To change
WAYNE and try the change in Inquest, put the repositories side by side and use a
workspace file that is not committed:

```sh
cd ~/src                       # Inquest and Wayne cloned here
cd Inquest && go work init . ../Wayne
```

`go.work` is in `.gitignore`.

## Changes

- Small and focused, with a test that fails without the change.
- A rule or a parser comes with a hostile case: text in the log written to
  fool it.
- Describe what changed and why in the commit subject, in plain words.
- Security issues: see [SECURITY.md](SECURITY.md).
