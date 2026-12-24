# Simulator

`inquest-sim -scenario NAME -out DIR -seed N` writes a scenario's raw logs in the
formats real systems write, and `truth.json`, what really happened.
`inquest-eval` runs every scenario through the whole path (ingest, graph,
rules, incidents) and scores the result against the truth.

## What is written

Three days (2026-03-01 to 03-03) on four hosts. The first day is the baseline,
and every attack starts after it.

| File | Format |
|---|---|
| `HOST/audit.log` | auditd: `SYSCALL`, `EXECVE`, `CWD`, `PATH`, `SOCKADDR`, `PROCTITLE`, `USER_START`, `USER_END`, `EOE`, hex arguments for text with spaces |
| `HOST/auth.log` | syslog with RFC 3339 stamps: sshd, sudo, PAM sessions, cron, systemd |
| `zeek/conn.log` | Zeek JSON, one record per connection |
| `backups.jsonl` | a snapshot catalog: id, host, asset, time, verdict, notes |
| `indicators.csv` | `type,value,label`, with decoys and, for some scenarios, the attacker's infrastructure |

Every file is in time order. The attacker's lines are interleaved with the
noise, as in a real log.

## Benign noise, every day

Hourly cron on every host; `logrotate` renaming and deleting logs; the web
server starting with a worker that runs as `www-data`; an administrator who logs
in, uses `sudo apt update` and logs out; a developer who builds and runs a program
six times from `/tmp/build`; a deploy that writes 80 files in 80 seconds; an
operator who logs in three times a day; a scanner whose failed logins (three
bursts of 14) never succeed; time-service traffic every ten minutes; a nightly
database backup that packs 30 files and uploads the archive to a known address.
Each of these is something a rule could mistake for an attack.

## Scenarios

| Scenario | Story | Hosts |
|---|---|---|
| `ssh-bruteforce` | 13 to 17 guesses, a login as `deploy`, a miner downloaded into a hidden directory, made executable and run, 12 beacons to a pool on the indicator list, `sudo` to root, `/etc/shadow` read, a cron entry | web1 |
| `webshell` | the web server's worker starts a shell, reads `/etc/passwd`, uses `sudo` to read `/etc/shadow`, opens a reverse shell with `nc`, appends a key to root's `authorized_keys` | web1 |
| `stolen-key-lateral` | a key login from an address on the indicator list, the private key read, an `ssh` hop to the database host, a dump, a 120 MiB upload | web1, db1 |
| `ransomware` | 14 to 17 guesses on the file server, `sudo`, logging stopped and logs removed, an encryptor downloaded and run, 240 files renamed across 8 directories with a note in each | files1 |
| `insider` | a valid user, from his usual address, packs a customer directory and uploads it (22 MiB, no malware) | app1 |
| `quiet` | noise only | none |

After an attack the catalog has a snapshot every six hours per host. The first
one taken after the attack began is marked clean, though it holds the damage; the
next are marked suspect, and in the ransomware scenario infected.

## Truth

`truth.json` is written by the same code that writes the attacker's actions, so
it does not depend on what the engine finds.

- `incident`, and `initial_access` (the line of the login or the process that
  let the attacker in; absent for the insider, who never got in);
- `onset` per host: the first attacker line on it;
- `users` and `addresses` the attacker controlled, as graph node IDs. Addresses
  are the sources of logins and the attacker's servers that were contacted;
- `direct`, `reached` and `exposed`: the three rings of the blast radius;
- `recovery`: for each affected host and asset, the newest snapshot taken at
  least an hour before the host's first attacker line, or `rebuild`;
- `unsafe_snapshots`: snapshots that hold damage whatever the catalog says;
- `malicious`: every line an attacker wrote, as the source label and line number.

## Reproducible

The same scenario and seed give byte-identical files. The seed changes noise
times, ports, how many guesses are made and the timing between attacker steps,
not the structure of a scenario.
