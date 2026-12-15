#!/usr/bin/env bash
# The checks CI runs on every pull request. Pass a git range, such as
# origin/main..HEAD, to also check the commit messages in it.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
scripts/check-ascii.sh
if [ "$#" -ge 1 ]; then
  python3 scripts/check-names.py --git-log "$1"
else
  python3 scripts/check-names.py
fi
