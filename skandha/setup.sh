#!/usr/bin/env bash
# Builds skandha twice from the commit the patches here were written against:
# <out>/base as it is, and <out>/patched with patches/*.patch applied and the
# admission vectors copied in for its tests. <out> defaults to target/skandha.
#
#   skandha/setup.sh [out]
#
# Needs git, bun and node. Nothing is pushed anywhere.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
url=https://github.com/4w44h9jckz-boop/skandha
commit=0ebb0c1c0609fc487b50ebe7d8dcdb1bb8d0ef33
out=${1:-$root/target/skandha}

mkdir -p "$out"
if [ ! -d "$out/repo/.git" ]; then
  git clone -q --no-checkout "$url" "$out/repo"
fi
git -C "$out/repo" cat-file -e "$commit^{commit}" 2>/dev/null ||
  git -C "$out/repo" fetch -q origin develop
for tree in base patched; do
  if [ ! -d "$out/$tree" ]; then
    git -C "$out/repo" worktree add -q --detach "$out/$tree" "$commit"
  fi
  # Each run starts from the commit, so the patched tree holds exactly the
  # patches as they are now.
  git -C "$out/$tree" reset -q --hard "$commit"
done
git -C "$out/patched" apply --index "$here"/patches/*.patch
mkdir -p "$out/patched/packages/executor/test/fixtures"
cp "$root/vectors/admission-4337.json" "$out/patched/packages/executor/test/fixtures/"
mkdir -p "$out/patched/packages/framepool/test/fixtures"
if [ -f "$root/vectors/frames-run.json" ]; then
  cp "$root/vectors/frames-run.json" "$out/patched/packages/framepool/test/fixtures/"
fi

for tree in base patched; do
  (cd "$out/$tree" && bun install && bun run build)
done
echo "built $out/base and $out/patched at $commit"
