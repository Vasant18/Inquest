#!/bin/sh
# Tests for collect-evidence.sh against a fixture tree with symlinks and odd names.
# Needs no real /var/log and no root:   sh examples/test-collect.sh
set -u
HERE="$(cd "$(dirname "$0")" && pwd -P)"
SCRIPT="$HERE/collect-evidence.sh"
T="$(mktemp -d)" || exit 1
T="$(cd "$T" && pwd -P)"
trap 'rm -rf "$T"' EXIT
FAILS=0

ok()   { printf 'ok    %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILS=$((FAILS + 1)); }
check() { if [ "$2" = 0 ]; then ok "$1"; else fail "$1"; fi; }
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
private() { case "$(mode "$1")" in ?00) return 0 ;; *) return 1 ;; esac; }

# The fixture: the log directories an attacker might control.
SECRET="SECRET-MARKER-$$"
printf '%s\n' "$SECRET" >"$T/secret.txt"
mkdir -p "$T/audit" "$T/log" "$T/zeek" "$T/zeekother" "$T/victim"
printf 'type=SYSCALL msg=audit(1:1): fake\n' >"$T/audit/audit.log"
ln -s "$T/secret.txt" "$T/audit/audit.log.1"
printf 'Mar  1 00:00:00 h sshd[1]: Accepted password for alice from 192.0.2.1 port 1 ssh2\n' >"$T/log/auth.log"
printf 'rotated one\n' >"$T/log/auth.log.1"
printf 'rotated two\n' | gzip -c >"$T/log/auth.log.2.gz"
ln -s "$T/secret.txt" "$T/log/auth.log.3"
ln -s "$T/secret.txt" "$T/log/secure"
NL="$(printf '\nx')"
printf 'odd name\n' >"$T/log/auth.log.7$NL"
mkdir "$T/log/auth.log.5"
mkfifo "$T/log/auth.log.6"
printf 'zeek conn\n' >"$T/zeek/conn.log"
ln -s "$T/secret.txt" "$T/zeek/dns.log"
printf '%s\n' "$SECRET" >"$T/zeekother/conn.log"
ln -s "$T/zeekother" "$T/zeeklink"

export INQUEST_COLLECT_AUDIT_DIR="$T/audit" INQUEST_COLLECT_LOG_DIR="$T/log"
export INQUEST_COLLECT_ZEEK_DIRS="$T/zeeklink:$T/zeek"

HAVE_OPENER=0
{ command -v python3 >/dev/null 2>&1 || command -v perl >/dev/null 2>&1; } && HAVE_OPENER=1
if [ "$HAVE_OPENER" = 0 ]; then
  sh "$SCRIPT" -o "$T/closed" >"$T/closed.txt" 2>&1
  check "with neither python3 nor perl the script succeeds but copies no log" $?
  [ ! -e "$T/closed"/evidence-*/audit.log ] && [ ! -e "$T/closed"/evidence-*/auth.log ]; check "no log was copied" $?
  grep -q "no log can be opened safely" "$T/closed.txt"; check "and it says why" $?
  echo "all passed (only the fail-closed case ran: no python3 or perl here)"
  exit 0
fi

# 1. A normal run.
OUT="$T/out"
sh "$SCRIPT" -o "$OUT" >"$T/run.txt" 2>&1
check "a normal run succeeds" $?
EV="$(ls -d "$OUT"/evidence-*/ 2>/dev/null | head -1)"; EV="${EV%/}"
ARCH="$(ls "$OUT"/evidence-*.tar.gz 2>/dev/null | head -1)"
[ -d "$EV" ] && [ -f "$ARCH" ]; check "the evidence folder and its archive are inside the folder asked for" $?

# 2. Permissions: nothing readable by anyone else.
private "$OUT"; check "the output folder is mode 700" $?
private "$EV"; check "the evidence folder is mode 700" $?
BAD=0
for f in "$EV"/* "$ARCH"; do private "$f" || BAD=1; done
check "every collected file and the archive are closed to group and others" $BAD
[ "$(mode "$ARCH")" = 600 ]; check "the archive is mode 600" $?

# 3. Symlinks and odd names are not followed or collected.
grep -rq "$SECRET" "$OUT"; [ $? -ne 0 ]; check "the secret behind a symlink is nowhere in the output" $?
tar -xzOf "$ARCH" 2>/dev/null | grep -q "$SECRET"; [ $? -ne 0 ]; check "nor in the archive" $?
[ -f "$EV/audit.log" ] && [ -f "$EV/auth.log" ] && [ -f "$EV/auth.log.1" ]; check "regular logs are collected" $?
[ "$(cat "$EV/auth.log.2" 2>/dev/null)" = "rotated two" ]; check "a rotated .gz is decompressed under its plain name" $?
[ ! -e "$EV/audit.log.1" ] && [ ! -e "$EV/auth.log.3" ] && [ ! -e "$EV/secure" ]; check "symlinked logs are skipped" $?
[ "$(ls "$EV" | grep -c 'auth.log.7')" = 0 ]; check "a file name with a newline in it is skipped" $?
[ ! -e "$EV/auth.log.5" ] && [ ! -e "$EV/auth.log.6" ]; check "a directory and a named pipe that match a log name are skipped without hanging" $?
[ -f "$EV/zeek-conn.log" ] && [ ! -e "$EV/zeek-dns.log" ]; check "Zeek: the real directory is used, a symlinked file is skipped" $?
grep -q "skipped .*symlink" "$T/run.txt"; check "the output says what was skipped and why" $?

# 4. The checksum list is inside the private folder and is correct.
( cd "$EV" && { sha256sum -c SHA256SUMS >/dev/null 2>&1 || shasum -a 256 -c SHA256SUMS >/dev/null 2>&1; } ); check "SHA256SUMS is inside the evidence folder and verifies" $?
[ ! -e "$OUT/SHA256SUMS" ] && [ -z "$(ls "$T" | grep -i sums)" ]; check "no checksum or temporary file is left outside it" $?

# 5. A predictable or planted path is refused, never followed or reused.
sh "$SCRIPT" -o "$OUT" >"$T/again.txt" 2>&1; [ $? -ne 0 ]; check "an existing folder is refused" $?
ln -s "$T/victim" "$T/plant"
sh "$SCRIPT" -o "$T/plant" >"$T/plant.txt" 2>&1; [ $? -ne 0 ]; check "a symlink planted at the output name is refused" $?
[ -z "$(ls -A "$T/victim")" ]; check "and nothing was written through it" $?
ln -s "$T/does-not-exist" "$T/dangling"
sh "$SCRIPT" -o "$T/dangling" >/dev/null 2>&1; [ $? -ne 0 ] && [ ! -e "$T/does-not-exist" ]; check "a dangling symlink is refused and not created through" $?

# 5b. A log directory that is itself a symlink is not read.
mkdir -p "$T/logother"
printf '%s\n' "$SECRET" >"$T/logother/auth.log"
ln -s "$T/logother" "$T/loglink"
INQUEST_COLLECT_LOG_DIR="$T/loglink" sh "$SCRIPT" -o "$T/out2" >"$T/out2.txt" 2>&1
grep -rq "$SECRET" "$T/out2"; [ $? -ne 0 ]; check "a symlinked log directory is skipped, its files are not collected" $?
grep -q "skipped .*loglink" "$T/out2.txt"; check "and the output says so" $?

# 5c. A file swapped for a symlink after it was checked and before it is opened.
# The test copy of the script pauses once before the first open and the fixture
# is swapped while it waits.
inject() { awk -v pat="$1" -v line="$2" '{ if (!done && index($0, pat) > 0) { print line; done = 1 } print }' "$SCRIPT"; }
mkdir -p "$T/r/audit" "$T/r/log"
printf 'type=SYSCALL msg=audit(1:1): fake\n' >"$T/r/audit/audit.log"
printf 'auth line\n' >"$T/r/log/auth.log"
printf 'auth one\n' >"$T/r/log/auth.log.1"
inject 'if ! safe_cat "$dir" "$base"' '[ -e "$INQUEST_TEST_READY" ] || { : >"$INQUEST_TEST_READY"; sleep 2; }' >"$T/race.sh"
INQUEST_COLLECT_AUDIT_DIR="$T/r/audit" INQUEST_COLLECT_LOG_DIR="$T/r/log" INQUEST_COLLECT_ZEEK_DIRS="$T/none" \
  INQUEST_TEST_READY="$T/ready" sh "$T/race.sh" -o "$T/raceout" >"$T/race.txt" 2>&1 &
RACE=$!
n=0; while [ ! -e "$T/ready" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
for f in "$T/r/audit/audit.log" "$T/r/log/auth.log" "$T/r/log/auth.log.1"; do
  ln -s "$T/secret.txt" "$f.swap" && mv -f "$f.swap" "$f"
done
wait "$RACE"
[ -e "$T/ready" ]; check "the race test reached the point between the check and the open" $?
grep -rq "$SECRET" "$T/raceout"; [ $? -ne 0 ]; check "a file swapped for a symlink in that window is not read" $?
grep -q "skipped .*audit.log" "$T/race.txt"; check "and the output says it was skipped" $?

# 5d. Anything but a regular file or a folder in the output stops the run.
inject 'ODD="$(find' 'ln -s /etc/hosts "$OUT/evil"' >"$T/odd.sh"
sh "$T/odd.sh" -o "$T/oddout" >"$T/odd.txt" 2>&1; [ $? -ne 0 ]; check "a link found in the output stops the run" $?
[ -z "$(ls "$T/oddout"/*.tar.gz 2>/dev/null)" ]; check "and no archive is written" $?

# 5e. A link in the archive is caught and the archive is deleted.
inject 'ARCHIVE="$ROOT/$NAME.tar.gz"' 'ln -s /etc/hosts "$OUT/late-link"' >"$T/late.sh"
sh "$T/late.sh" -o "$T/lateout" >"$T/late.txt" 2>&1; [ $? -ne 0 ]; check "a link that gets into the archive fails the run" $?
[ -z "$(ls "$T/lateout"/*.tar.gz 2>/dev/null)" ]; check "and the archive is deleted" $?
grep -q "output_check" "$T"/out/evidence-*/collection.txt; check "the manifest records that the output was checked" $?

# 6. Bad arguments change nothing.
sh "$SCRIPT" >/dev/null 2>&1; [ $? -ne 0 ]; check "no -o is refused" $?
sh "$SCRIPT" -o "$T/x" -d abc >/dev/null 2>&1; [ $? -ne 0 ] && [ ! -e "$T/x" ]; check "a bad -d is refused before anything is created" $?
sh "$SCRIPT" -o "$T/missing/deeper/out" >/dev/null 2>&1; [ $? -ne 0 ] && [ ! -e "$T/missing" ]; check "a missing parent is refused, not created" $?

if [ "$FAILS" -ne 0 ]; then printf '%s checks failed\n' "$FAILS"; exit 1; fi
echo "all passed"
