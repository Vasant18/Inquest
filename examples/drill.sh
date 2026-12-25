#!/bin/sh
# Rehearse an investigation on a simulated incident, in about a second.
#
#   sh drill.sh [SCENARIO] [DIR]
#
# SCENARIO is one of ssh-bruteforce, webshell, stolen-key-lateral, ransomware,
# insider, quiet (default ransomware). DIR is a new folder for the evidence, the
# case and the report (default a fresh folder under /tmp). It needs inquest and
# inquest-sim on the PATH, or in the same folder as this script's parent.
set -eu
SCENARIO="${1:-ransomware}"
HERE="$(cd "$(dirname "$0")" && pwd -P)"
for tool in inquest inquest-sim; do
  if ! command -v "$tool" >/dev/null 2>&1 && [ -x "$HERE/../bin/$tool" ]; then PATH="$HERE/../bin:$PATH"; fi
  command -v "$tool" >/dev/null 2>&1 || { echo "drill: $tool is not on the PATH" >&2; exit 1; }
done
DIR="${2:-$(mktemp -d /tmp/inquest-drill.XXXXXX)}"
[ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ] && { echo "drill: $DIR is not empty" >&2; exit 1; }
mkdir -p "$DIR"
EV="$DIR/evidence"
inquest-sim -scenario "$SCENARIO" -out "$EV"

set --
for dir in "$EV"/*/; do
  host="$(basename "$dir")"
  [ -f "$dir/audit.log" ] && set -- "$@" "$dir/audit.log#parser=auditd,host=$host,year=2026,zone=UTC"
  [ -f "$dir/auth.log" ]  && set -- "$@" "$dir/auth.log#parser=authlog,host=$host,year=2026,zone=UTC"
  [ -f "$dir/conn.log" ]  && set -- "$@" "$dir/conn.log#parser=zeek"
done
[ -f "$EV/backups.jsonl" ]  && set -- "$@" "$EV/backups.jsonl"
[ -f "$EV/indicators.csv" ] && set -- "$@" "$EV/indicators.csv"

inquest ingest -case "$DIR/case" -name "drill: $SCENARIO" -hosts "$EV/hosts.json" "$@" >/dev/null
inquest verify -case "$DIR/case"
inquest incidents -case "$DIR/case" | cut -c1-200
inquest report -case "$DIR/case" >"$DIR/report.md"
echo "drill: the report is $DIR/report.md; what the simulator knows to be true is $EV/truth.json"
