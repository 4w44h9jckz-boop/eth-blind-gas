#!/usr/bin/env bash
# Builds the local EIP-8141 chain of Phase 4: lambdaclass/ethrex, branch
# eip-8141-proof-frames at a696cc0d (2026-11-26), with patches/*.patch
# applied, into <out>/src/target/release-fast/ethrex. <out> defaults to
# target/ethrex.
#
#   frames/setup.sh [out]
#
# Needs git and the Rust toolchain the client pins (rust-toolchain.toml,
# 1.97.1), which rustup installs on first use. The build takes about half an
# hour on four cores. Nothing is pushed anywhere.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
url=https://github.com/lambdaclass/ethrex
commit=a696cc0dca8c5d0378ccb1ef85ff4c62005f7ef5
out=${1:-$root/target/ethrex}

mkdir -p "$out"
if [ ! -d "$out/src/.git" ]; then
  git init -q "$out/src"
  git -C "$out/src" remote add origin "$url"
fi
git -C "$out/src" cat-file -e "$commit^{commit}" 2>/dev/null ||
  git -C "$out/src" fetch -q --depth 1 origin "$commit"
# Each run starts from the commit, so the tree holds exactly the patches as
# they are now.
git -C "$out/src" checkout -q -B eth-blind-gas "$commit"
git -C "$out/src" reset -q --hard "$commit"
git -C "$out/src" -c user.name=eth-blind-gas -c user.email=noreply@example.invalid \
  am -q --committer-date-is-author-date "$here"/patches/*.patch
(cd "$out/src" && cargo build --profile release-fast -p ethrex --bin ethrex)
echo "built $out/src/target/release-fast/ethrex at $commit with $(ls "$here"/patches | wc -l) patches"
