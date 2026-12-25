# Running Inquest

Inquest is a command, not a service. There is no daemon, no database and no
network port. You run it on a machine of your own, point it at copies of the
logs from the hosts you are investigating, and it writes a case folder and a
report. Everything below is about the three questions that come first: where to
run it, how to get the logs to it, and how to look after what it makes.

## Where to run it

Run it on an **analyst machine**: a laptop, a workstation or a small VM that is
not one of the hosts under investigation and that those hosts cannot reach. An
attacker who still has a foothold on a server must not be able to read your
findings or change your case.

| | |
|---|---|
| Systems | Linux or macOS, `amd64` or `arm64`. A container works too. |
| Memory | about 350 MB per 100,000 events; a 3,000-event case needs about 30 MB |
| Disk | a case is about twice the size of the logs it came from |
| Time | 100,000 events are analysed in about a second ([numbers](numbers.md)) |
| Network | none. Only an investigation with a hosted model (`-model anthropic` or `openai`) talks out, and then it sends log text to that provider |

A small company with six servers and a firewall produces a few hundred megabytes
of audit and authentication logs a month. That is a few hundred thousand events:
an analysis that takes seconds, on any laptop.

## Install

**A release tarball** (the usual way):

```sh
curl -LO https://github.com/Vasant18/Inquest/releases/download/v0.1.0/inquest-v0.1.0-linux-amd64.tar.gz
curl -LO https://github.com/Vasant18/Inquest/releases/download/v0.1.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing    # on macOS: shasum -a 256 -c, ignoring the lines for files you did not download
tar -xzf inquest-v0.1.0-linux-amd64.tar.gz
sudo install inquest-v0.1.0-linux-amd64/inquest /usr/local/bin/
inquest --version
```

Tarballs exist for `linux` and `darwin`, each for `amd64` and `arm64`. A tarball
holds `inquest`, `inquest-sim`, `inquest-eval`, the examples and the licence.

**A container**, if you would rather not install anything. The image is built
from the repository; it is not published to a registry:

```sh
git clone https://github.com/Vasant18/Inquest.git && cd Inquest
make docker                       # builds inquest:latest, about 40 MB
docker run --rm -u "$(id -u)" -v "$PWD/cases:/work" inquest:latest version
```

**From source**, with Go 1.27 or later: `make build` writes `bin/`.

## Getting the logs to Inquest

### The easy way: the collection script

`examples/collect-evidence.sh` copies what Inquest reads from a Linux host into
one private folder. Run it on the suspect host as root and take the archive off:

```sh
sudo sh collect-evidence.sh -o /var/tmp/ev-web1       # on the suspect host
scp root@web1:/var/tmp/ev-web1/evidence-*.tar.gz .    # on your machine
```

- It collects the audit log and its rotations, `auth.log` or `secure` and their
  rotations, the journal as JSON for the last 14 days (`-d N` changes that), and
  Zeek's `conn.log` and `dns.log` if they are on the host. It writes the host's
  time zone, its addresses (as a host inventory entry) and a checksum of every
  file next to them.
- It **changes nothing** on the host. It does not follow symlinks: each log is
  opened once without following one and checked on the open handle, so an
  attacker who controls a log directory cannot make it read other files as root.
  It needs `python3` or `perl` for that; with neither it copies nothing and says
  so.
- The output folder must not exist yet. It is created with mode 700, the archive
  has mode 600, and the script refuses a name that already exists, even as a
  symlink. Pick a root-owned place (`/root`, `/var/tmp`) or a mounted disk.
- **The evidence can hold secrets and personal data**: user names, addresses,
  command lines, now and then a password typed at a prompt. Handle the archive
  as you would a backup of the host's logs, and delete the copy on the host when
  you have the one you need. Do not unpack it there.

### By hand

| Evidence | Where it is | How to take it |
|---|---|---|
| Audit log | `/var/log/audit/audit.log` and `audit.log.1`, `.2`… | copy them (as root) |
| Authentication log | `/var/log/auth.log*` (Debian, Ubuntu) or `/var/log/secure*` (Red Hat family) | copy them; gunzip rotated `.gz` files |
| Journal | systemd's journal | `journalctl -o json --since "-14days" > journal.json` |
| Network | Zeek, on a sensor | copy `conn.log` and `dns.log` (JSON or the default TSV with its `#fields` line) |
| File changes | a file monitor, if you run one | JSON lines: `ts`, `host`, `op`, `path`, `new_path`, `pid`, `uid`, `user`, `exe`, `cmd`, `sha256`, `size`, `mode` |
| Backups | your backup system | a JSON array or one JSON object per line: `id`, `host`, `asset`, `time`, `verdict` (`clean`, `suspect`, `infected`), `notes` |
| Indicators | threat intelligence you have | a STIX 2.1 bundle, or a CSV with `type,value,label` (`ip`, `domain`, `url`, `sha256`, `file`) |

Write down the host's **time zone** (`date +%z`, `timedatectl`) and its **host
inventory**: the name and addresses of each of your servers, as
`{"web1": ["10.0.0.11"], "db1": ["10.0.0.12"]}`. Inquest uses the inventory to tell a
login from one of your own hosts from a login from outside.

### What it cannot read

Windows event logs, macOS unified logs, cloud audit logs (CloudTrail and the
like), memory images and disk images. Inquest reads the Linux sources above and
nothing else yet ([roadmap](roadmap.md)).

## Handling a case

A case is a folder that holds the events from every file you add and the
fingerprint of each file. Make one per investigation:

```sh
inquest ingest -case /cases/acme-2026-03 -name "web1 March" -hosts hosts.json \
  'ev-web1/auth.log#parser=authlog,host=web1,year=2026,zone=Europe/Berlin' \
  'ev-web1/audit.log#parser=auditd,host=web1' \
  ev-web1/journal.json ev-db1/auth.log backups.jsonl indicators.csv
inquest verify -case /cases/acme-2026-03
```

- You can add files to a case later with the same command; the inventory
  (`-hosts`) is read only when the case is created.
- **Year and zone matter for syslog lines**, which carry neither. The year
  defaults to the year the case was created, so when you ingest last year's
  `auth.log` in January, give `year=`. The zone defaults to UTC; give the host's
  own with `zone=`. A wrong zone moves every event by hours.
- **Keep the evidence where it was when you ingested it.** A case records the
  path of each file and `inquest verify` re-reads it from there. In a container,
  mount the same folders on every run (`-v $PWD/ev:/data:ro` each time).
- To combine the inventories of several hosts into one file, merge the JSON
  objects: `jq -s add hosts-*.json > hosts.json`.

## Looking after cases

A case holds user names, addresses, commands and file paths from your servers.
Treat it as sensitive.

- **Where.** Keep cases on the analyst machine or on storage the investigated
  hosts cannot reach. Never in a share a suspect host mounts.
- **Who can read.** `case.json`, `sources.json` and `events.jsonl` are created
  with mode 600. The case folder, and `notes.jsonl` (what `inquest investigate`
  records), follow your umask, which is usually world-readable: run
  `umask 077` before `inquest ingest`, or `chmod 700` the case folder. A case that
  is private without this care is on the [roadmap](roadmap.md).
- **How long.** Keep a case as long as the incident review and any legal or
  insurance obligation needs it, then delete the folder and the evidence copy.
  `inquest` itself keeps nothing elsewhere: no cache, no history, no logs.
- **Encryption.** Put cases on an encrypted disk, or archive them into an
  encrypted backup when the review is over (KRYPT and ARK are built for that).
- **Integrity.** `inquest verify` shows that the evidence and the events still
  match what was ingested. It is tamper-evident, not tamper-proof; see
  [case](case.md). For a case that may go to a court or an insurer, record the
  checksums of the evidence files somewhere that cannot be edited.

## A worked example: six servers

A 60-person company runs a web server, an application server, a database, a file
server, a mail relay and a firewall. The IT contractor is called about a
suspicious login on the web server.

1. From the contractor's laptop, `ssh` to the web server and run the collection
   script; do the same on the application and database servers, which the web
   server talks to. Copy the three archives off. Nothing is unpacked on the
   servers.
2. On the laptop: unpack each archive into its own folder, merge the three
   `hosts-*.json` files, and ingest every log into one case. Add the backup
   system's catalog and the company's list of known-bad addresses.
3. `inquest verify`, then `inquest report > report.md`.
4. The report says the web server was entered by password guessing at 06:04, the
   attacker became `root`, installed a cron job and read the password hashes, and
   that the database server was never touched. It names the last clean snapshot of
   the web server's data and the credentials to reset.
5. The contractor restores from that snapshot, resets what the playbook lists,
   and keeps the case folder for the insurer.

The whole analysis, from the moment the archives are on the laptop, takes
minutes.
