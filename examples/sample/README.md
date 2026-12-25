# A small sample case

Four files cut from a simulated intrusion on one web server: a password-guessing
run, a login, a download, a miner run from `/tmp`, a `sudo` to root and a cron
file. Try it:

```sh
inquest ingest -case /tmp/sample -name sample -hosts hosts.json \
  'web1-auth.log#parser=authlog,host=web1,year=2026' \
  'web1-audit.log#parser=auditd,host=web1' \
  backups.jsonl indicators.csv
inquest verify -case /tmp/sample
inquest report -case /tmp/sample
```

Addresses are from the documentation ranges (RFC 5737) and the names are made up.
