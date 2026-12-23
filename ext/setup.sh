#!/usr/bin/env bash
# Builds the external code Phases 7 and 8 run, at pinned commits, and puts
# four binaries in target/ext/bin/:
#
#   ypir-run  YPIR's benchmark (R3), github.com/menonsamir/ypir
#   oprf      Pool's benchmark (R4's PRF), github.com/tremblaythibaultl/ot-pq-oprf
#   r4        ext/r4/r4.cpp: Pool's PRF inside one purchase of a 0x05 ticket
#   r4s       ext/r4s: Sylvanite's PRF inside one purchase (Phase 8), on
#             note 000005 of github.com/anthropics/crypto-notes
#
# `ext/setup.sh r4s` builds only the last, which needs git, cargo and
# network access to github.com and crates.io.
#
# Sources are cloned, and built, under EXT_WORK (default target/ext/work).
# A step whose output is already there is skipped, so a second run only
# rebuilds what changed. Needs git, cmake, a C++20 compiler, python3, rustup
# (YPIR pins its own nightly in rust-toolchain.toml) and network access to
# github.com and to the hosts libOTe's build.py fetches Boost and libsodium
# from. See ext/README.md.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=${EXT_WORK:-$ROOT/target/ext/work}
BIN=$ROOT/target/ext/bin
JOBS=${JOBS:-$(nproc)}
mkdir -p "$W" "$BIN"

LIBOTE_REV=e05696d14ec617debdec7aa7750c75d0fd89d34c
POOL_REV=80e2e396e5fa883bd34f4b8262149f1a8d5108f0
YPIR_REV=a73e550a469605c2fa23945a4d96c20fb2f4a839
NOTES_REV=a9d52cd52f439085d5bcb306a8c318cd258878e9

# Sylvanite (decisions/0031 on the branch plan): a blobless, sparse clone of
# its note's folder only, linked where ext/r4s/Cargo.toml looks for it, and
# the driver built with this repository's toolchain, not the note's nightly.
if [ ! -d "$W/crypto-notes/.git" ]; then
    git clone --quiet --filter=blob:none --sparse --no-checkout \
        https://github.com/anthropics/crypto-notes "$W/crypto-notes"
    git -C "$W/crypto-notes" sparse-checkout set notes/000005-pq-voprf
fi
git -C "$W/crypto-notes" checkout --quiet "$NOTES_REV"
test "$(git -C "$W/crypto-notes" rev-parse HEAD)" = "$NOTES_REV"
ln -sfn "$W/crypto-notes/notes/000005-pq-voprf" "$ROOT/target/ext/sylvanite"
(cd "$ROOT/ext/r4s" && CARGO_TARGET_DIR="$W/r4s-target" cargo build --release --locked)
cp "$W/r4s-target/release/r4s" "$BIN/r4s"
if [ "${1:-all}" = r4s ]; then
    echo "built: $BIN/r4s"
    exit 0
fi

clone() {
    local url=$1 dir=$2 rev=$3
    if [ ! -d "$W/$dir/.git" ]; then
        git clone --quiet "$url" "$W/$dir"
    fi
    git -C "$W/$dir" checkout --quiet "$rev"
    test "$(git -C "$W/$dir" rev-parse HEAD)" = "$rev"
}

clone https://github.com/osu-crypto/libOTe libOTe "$LIBOTE_REV"
clone https://github.com/tremblaythibaultl/ot-pq-oprf pool "$POOL_REV"
clone https://github.com/menonsamir/ypir ypir "$YPIR_REV"

# libOTe with the components Pool's CMakeLists.txt asks for, and Silent OT,
# whose variant Pool's paper quotes. The first call builds the dependencies
# and libOTe; the second installs libOTe itself.
if [ ! -f "$W/otprefix/lib/cmake/libOTe/libOTeConfig.cmake" ]; then
    (cd "$W/libOTe" &&
        python3 build.py -DENABLE_MR_KYBER=ON -DENABLE_IKNP=ON -DENABLE_SOFTSPOKEN_OT=ON \
            -DENABLE_SILENTOT=ON -DENABLE_KOS=ON -DENABLE_KKRT=ON -DLIBOTE_STD_VER=20 \
            -DENABLE_MOCK_OT=OFF --boost --sodium --par="$JOBS" --install="$W/otprefix" &&
        python3 build.py --install="$W/otprefix")
fi

# Pool's benchmark, unchanged, and the R4 driver, both against that libOTe.
cmake -S "$W/pool" -B "$W/pool/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$W/otprefix" >/dev/null
cmake --build "$W/pool/build" -j "$JOBS"
cp "$W/pool/build/oprf" "$BIN/oprf"
cmake -S "$ROOT/ext/r4" -B "$W/r4-build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$W/otprefix" >/dev/null
cmake --build "$W/r4-build" -j "$JOBS"
cp "$W/r4-build/r4" "$BIN/r4"

# YPIR's benchmark, with the toolchain, lock file and CPU flags it ships
# (rust-toolchain.toml, Cargo.lock, .cargo/config.toml: target-cpu=native).
(cd "$W/ypir" && CARGO_TARGET_DIR="$W/ypir-target" cargo build --release --locked --bin run)
cp "$W/ypir-target/release/run" "$BIN/ypir-run"

echo "built: $BIN/ypir-run $BIN/oprf $BIN/r4 $BIN/r4s"
