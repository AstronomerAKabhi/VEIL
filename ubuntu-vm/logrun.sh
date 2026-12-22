#!/usr/bin/env bash
# logrun.sh — run a command, print its output, and append a timestamped
# record (command + output + exit code) to ~/test-log.md
CMD="$*"
TS="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
{
  printf '\n## [%s] $ %s\n' "$TS" "$CMD"
  printf '```text\n'
} >> "$HOME/test-log.md"
eval "$CMD" 2>&1 | tee -a "$HOME/test-log.md"
RC=${PIPESTATUS[0]}
printf '```\n(exit code: %d)\n' "$RC" >> "$HOME/test-log.md"
exit "$RC"
