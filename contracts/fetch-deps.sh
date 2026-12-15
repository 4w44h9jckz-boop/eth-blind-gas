#!/usr/bin/env bash
# Fetches the contracts' dependencies at pinned tags into lib/, and checks
# each against its commit. Nothing under lib/ is committed: the EntryPoint is
# GPL-3.0 and is compiled for tests only; the paymaster imports the MIT
# IPaymaster, BasePaymaster and UserOperationLib from the same checkout.
set -euo pipefail
cd "$(dirname "$0")"
fetch() {
  local dir=$1 url=$2 tag=$3 commit=$4
  if [ ! -d "lib/$dir/.git" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "$url" "lib/$dir"
  fi
  local got
  got=$(git -C "lib/$dir" rev-parse HEAD)
  if [ "$got" != "$commit" ]; then
    echo "lib/$dir is at $got, expected $commit ($tag)" >&2
    exit 1
  fi
  echo "lib/$dir at $tag ($commit)"
}
fetch account-abstraction https://github.com/eth-infinitism/account-abstraction v0.9.0 b36a1ed52ae00da6f8a4c8d50181e2877e4fa410
fetch openzeppelin-contracts https://github.com/OpenZeppelin/openzeppelin-contracts v5.1.0 69c8def5f222ff96f2b5beff05dfba996368aa79
fetch forge-std https://github.com/foundry-rs/forge-std v1.18.0 429be6ed31a005436cf769b5919680a53d3cefac
