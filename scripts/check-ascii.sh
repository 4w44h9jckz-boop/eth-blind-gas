#!/usr/bin/env bash
# Fail if a tracked text file holds a character outside printable ASCII,
# tab and newline.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
status=0
while IFS= read -r f; do
  case "$f" in
    *.md|*.txt|*.py|*.sh|*.yml|*.yaml|*.toml|*.json|*.sol|*.yul|*.rs|*.ts|*.js|*.tex|LICENSE) ;;
    *) continue ;;
  esac
  if LC_ALL=C grep -n -P '[^\x09\x0a\x20-\x7e]' "$f" >/dev/null; then
    LC_ALL=C grep -n -P '[^\x09\x0a\x20-\x7e]' "$f" | sed "s|^|$f:|" | head -5
    status=1
  fi
done < <(git ls-files)
if [ "$status" -eq 0 ]; then echo "check-ascii: clean"; else echo "check-ascii: non-ASCII found"; fi
exit "$status"
