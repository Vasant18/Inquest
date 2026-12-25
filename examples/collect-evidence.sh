#!/bin/sh
# Collect the logs Inquest reads from this Linux host into one folder.
# Read-only: it copies files and runs read-only commands, and changes nothing.
# Run as root so the audit log can be read.
#
#   sudo sh collect-evidence.sh [DAYS]      DAYS of journal to export (default 14)
#
# It writes ./evidence-HOSTNAME-DATE/ and a .tar.gz of it. Copy the archive to
# the machine where you run inquest; do not unpack it on the suspect host.
set -u
DAYS="${1:-14}"
HOST="$(hostname -s 2>/dev/null || hostname)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="evidence-$HOST-$STAMP"
mkdir -p "$OUT" || exit 1

note() { printf '%s\n' "$*" >>"$OUT/collection.txt"; }
say()  { printf 'collect: %s\n' "$*"; }

note "host: $HOST"
note "collected_utc: $STAMP"
note "timezone_offset: $(date +%z)"
note "timezone_name: $(cat /etc/timezone 2>/dev/null || readlink /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||')"
note "kernel: $(uname -sr)"
[ "$(id -u)" -eq 0 ] || say "not root: the audit log will probably be unreadable"

copy() { # copy SRC... : each readable file, gunzipped if rotated, into $OUT/NAME
  for f in "$@"; do
    [ -f "$f" ] || continue
    base="$(basename "$f")"
    case "$f" in
      *.gz) gzip -dc "$f" >"$OUT/${base%.gz}" 2>/dev/null && say "$f" || say "could not read $f" ;;
      *)    cp "$f" "$OUT/$base" 2>/dev/null && say "$f" || say "could not read $f" ;;
    esac
  done
}

# The audit log and its rotations, oldest last: audit.log, audit.log.1, ...
copy /var/log/audit/audit.log /var/log/audit/audit.log.[0-9]*
# Authentication: Debian and Ubuntu write auth.log, Red Hat family writes secure.
copy /var/log/auth.log /var/log/auth.log.[0-9]* /var/log/secure /var/log/secure-[0-9]*

# The journal as JSON lines, for hosts that keep their logs only there.
if command -v journalctl >/dev/null 2>&1; then
  if journalctl -o json --no-pager --since "-${DAYS}days" >"$OUT/journal.json" 2>/dev/null; then
    say "journal, last $DAYS days"
  else
    rm -f "$OUT/journal.json"; say "journalctl failed"
  fi
else
  say "no journalctl on this host"
fi

# Zeek lives on a sensor, not usually here; copy it if it is.
for d in /opt/zeek/logs/current /var/log/zeek/current /usr/local/zeek/logs/current; do
  [ -f "$d/conn.log" ] && { cp "$d/conn.log" "$OUT/zeek-conn.log"; [ -f "$d/dns.log" ] && cp "$d/dns.log" "$OUT/zeek-dns.log"; say "zeek from $d"; break; }
done

# This host's name and addresses, as one entry of Inquest's host inventory.
ADDRS="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sed 's/.*/"&"/' | paste -sd, -)"
printf '{"%s": [%s]}\n' "$HOST" "$ADDRS" >"$OUT/hosts-$HOST.json"

# What was taken, with checksums, so the copy can be shown to be unchanged.
( cd "$OUT" && for f in *; do
    [ "$f" = SHA256SUMS ] && continue
    [ -f "$f" ] && { sha256sum "$f" 2>/dev/null || shasum -a 256 "$f"; }
  done ) >"$OUT.sums" 2>/dev/null && mv "$OUT.sums" "$OUT/SHA256SUMS"
tar -czf "$OUT.tar.gz" "$OUT" && say "wrote $OUT.tar.gz ($(ls "$OUT" | wc -l | tr -d ' ') files)"
