#!/bin/sh
# Collect the logs Inquest reads from this Linux host into one private folder.
#
#   sudo sh collect-evidence.sh -o DIR [-d DAYS]
#
#   -o DIR   where to put the evidence. DIR must not exist: it is created with
#            mode 700 and the script refuses a name that already exists, even
#            as a symlink. Choose a root-owned place (/root, /var/tmp) or a mounted
#            disk, not a folder another user can write to.
#   -d DAYS  days of the journal to export (default 14).
#
# It writes DIR/evidence-HOST-TIME/ and DIR/evidence-HOST-TIME.tar.gz (mode 600).
# Copy the archive to the machine where you run inquest; do not unpack it on the
# suspect host. The evidence can hold secrets and personal data (user names,
# addresses, command lines, sometimes passwords typed into a prompt): keep it
# private and delete the copy on the host when you are done.
#
# The script only copies regular files and runs read-only commands. It does not
# follow symlinks, so a log directory that someone else controls cannot make it
# read other files as root. A file name it does not recognise is skipped.
#
# Log locations can be moved for testing with INQUEST_COLLECT_AUDIT_DIR,
# INQUEST_COLLECT_LOG_DIR and INQUEST_COLLECT_ZEEK_DIRS (colon separated).
set -u
umask 077

AUDIT_DIR="${INQUEST_COLLECT_AUDIT_DIR:-/var/log/audit}"
LOG_DIR="${INQUEST_COLLECT_LOG_DIR:-/var/log}"
ZEEK_DIRS="${INQUEST_COLLECT_ZEEK_DIRS:-/opt/zeek/logs/current:/var/log/zeek/current:/usr/local/zeek/logs/current}"

say()  { printf 'collect: %s\n' "$*"; }
die()  { printf 'collect: %s\n' "$*" >&2; exit 1; }
usage() { die "usage: sh collect-evidence.sh -o DIR [-d DAYS]"; }

TARGET=""
DAYS=14
while [ $# -gt 0 ]; do
  case "$1" in
    -o) [ $# -ge 2 ] || usage; TARGET="$2"; shift 2 ;;
    -d) [ $# -ge 2 ] || usage; DAYS="$2"; shift 2 ;;
    *) usage ;;
  esac
done
[ -n "$TARGET" ] || usage
case "$DAYS" in ''|*[!0-9]*) die "-d wants a number of days" ;; esac

# Create the output folder. No -p, so an existing name (a folder, a file or a
# symlink planted at that path) is refused instead of followed or reused.
if [ -e "$TARGET" ] || [ -L "$TARGET" ]; then
  die "$TARGET already exists: choose a name that does not"
fi
PARENT="$(dirname -- "$TARGET")"
[ -d "$PARENT" ] || die "$PARENT is not a folder"
PARENT="$(cd "$PARENT" && pwd -P)" || die "cannot enter $PARENT"
BASE="$(basename -- "$TARGET")"
case "$BASE" in ''|.|..) die "choose a folder name, not '$BASE'" ;; esac
mkdir -m 700 -- "$PARENT/$BASE" || die "could not create $PARENT/$BASE"
ROOT="$PARENT/$BASE"
{ [ -d "$ROOT" ] && [ ! -L "$ROOT" ]; } || die "$ROOT is not a plain folder"

HOST="$(hostname -s 2>/dev/null || hostname)"
HOST="$(printf '%s' "$HOST" | tr -c 'A-Za-z0-9._-' '_')"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
NAME="evidence-$HOST-$STAMP"
OUT="$ROOT/$NAME"
mkdir -m 700 -- "$OUT" || die "could not create $OUT"

note() { printf '%s\n' "$*" >>"$OUT/collection.txt"; }
note "host: $HOST"
note "collected_utc: $STAMP"
note "timezone_offset: $(date +%z)"
note "timezone_name: $(cat /etc/timezone 2>/dev/null || readlink /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||')"
note "kernel: $(uname -sr)"
[ "$(id -u)" -eq 0 ] || say "not root: the audit log will probably be unreadable"

# A name we will write into the evidence folder: letters, digits, dot, dash and
# underscore only, and not starting with a dot. Anything else is skipped.
plain_name() {
  case "$1" in ''|.*|*[!A-Za-z0-9._-]*) return 1 ;; esac
  return 0
}

# copy_from DIR PATTERN...: copy each regular, non-symlink file in DIR that
# matches a pattern. DIR itself must not be a symlink or sit behind one.
copy_from() {
  dir="$1"; shift
  [ -d "$dir" ] || return 0
  if [ -L "$dir" ]; then say "skipped $dir: it is a symlink"; return 0; fi
  real="$(cd "$dir" && pwd -P)" || return 0
  want="$(printf '%s' "$dir" | sed 's:/*$::')"
  if [ "$real" != "$want" ]; then say "skipped $dir: its path goes through a symlink (it resolves to $real)"; return 0; fi
  for pat in "$@"; do
    for f in "$dir"/$pat; do
      { [ -e "$f" ] || [ -L "$f" ]; } || continue
      base="${f##*/}"
      if ! plain_name "$base"; then say "skipped a file in $dir: unusual name"; continue; fi
      if [ -L "$f" ]; then say "skipped $f: it is a symlink"; continue; fi
      if [ ! -f "$f" ]; then say "skipped $f: not a regular file"; continue; fi
      case "$base" in
        *.gz) dest="${base%.gz}" ;;
        *)    dest="$base" ;;
      esac
      if ! plain_name "$dest"; then say "skipped $f: unusual name"; continue; fi
      if [ -e "$OUT/$dest" ] || [ -L "$OUT/$dest" ]; then say "skipped $f: $dest was already collected"; continue; fi
      case "$base" in
        *.gz) gzip -dc <"$f" >"$OUT/$dest" 2>/dev/null || { rm -f "$OUT/$dest"; say "could not read $f"; continue; } ;;
        *)    cp -P -- "$f" "$OUT/$dest" 2>/dev/null || { rm -f "$OUT/$dest"; say "could not read $f"; continue; } ;;
      esac
      say "$f"
    done
  done
}

# The audit log and its rotations.
copy_from "$AUDIT_DIR" "audit.log" "audit.log.[0-9]*"
# Authentication: Debian and Ubuntu write auth.log, the Red Hat family secure.
copy_from "$LOG_DIR" "auth.log" "auth.log.[0-9]*" "secure" "secure-[0-9]*"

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

# Zeek runs on a sensor, not usually here; copy it if it is.
printf '%s\n' "$ZEEK_DIRS" | tr ':' '\n' | while IFS= read -r d; do
  [ -n "$d" ] || continue
  if [ -L "$d" ]; then say "skipped $d: it is a symlink"; continue; fi
  [ -d "$d" ] || continue
  found=0
  for z in conn.log dns.log; do
    f="$d/$z"
    if [ -L "$f" ]; then say "skipped $f: it is a symlink"; continue; fi
    [ -f "$f" ] || continue
    cp -P -- "$f" "$OUT/zeek-$z" 2>/dev/null && { say "$f"; found=1; }
  done
  [ "$found" = 1 ] && break
done

# This host's name and addresses, as one entry of Inquest's host inventory.
ADDRS="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sed 's/.*/"&"/' | paste -sd, -)"
printf '{"%s": [%s]}\n' "$HOST" "$ADDRS" >"$OUT/hosts-$HOST.json"

# What was taken, with checksums, so the copy can be shown to be unchanged. The
# list is built first and written once, inside the private folder.
SUMS="$(cd "$OUT" && for f in *; do
  [ -f "$f" ] && [ ! -L "$f" ] || continue
  sha256sum -- "$f" 2>/dev/null || shasum -a 256 -- "$f"
done)"
printf '%s\n' "$SUMS" >"$OUT/SHA256SUMS"

ARCHIVE="$ROOT/$NAME.tar.gz"
tar -czf "$ARCHIVE" -C "$ROOT" "$NAME" || die "could not write $ARCHIVE"
chmod 600 "$ARCHIVE"
say "wrote $ARCHIVE ($(ls "$OUT" | wc -l | tr -d ' ') files); it can hold secrets, keep it private"
