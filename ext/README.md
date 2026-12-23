# External code for Phases 7 and 8

Phase 7 runs three programs that are not written in this repository's
languages, and Phase 8 one that is written beside its workspace.
`ext/setup.sh` builds them, at pinned commits, into `target/ext/bin/`, and
`contracts/measure7.py` and `contracts/measure8.py` run them.

| Binary | What it is | Source | Licence |
| --- | --- | --- | --- |
| `ypir-run` | YPIR's own benchmark, for R3 | `github.com/menonsamir/ypir` at `a73e550a469605c2fa23945a4d96c20fb2f4a839`, with spiral-rs at `6929441` as its `Cargo.lock` pins it | MIT |
| `oprf` | Pool's own benchmark, for R4's PRF | `github.com/tremblaythibaultl/ot-pq-oprf` at `80e2e396e5fa883bd34f4b8262149f1a8d5108f0`, unchanged | MIT |
| `r4` | Pool's PRF inside one purchase of a `0x05` ticket | `ext/r4/r4.cpp`, here, derived from Pool's `main.cpp` at the same commit | MIT, Pool's notice kept |
| `r4s` | Sylvanite's PRF inside one purchase of a `0x05` ticket (Phase 8) | `ext/r4s/src/main.rs`, here, on Sylvanite's crates: note 000005 of `github.com/anthropics/crypto-notes` at `a9d52cd52f439085d5bcb306a8c318cd258878e9` | Apache-2.0; Sylvanite MIT or CC0 |

Pool and the R4 driver link libOTe (`github.com/osu-crypto/libOTe` at
`e05696d14ec617debdec7aa7750c75d0fd89d34c`, MIT) with the components Pool's
`CMakeLists.txt` asks for: IKNP, KKRT and MR-Kyber, with Silent OT added
because the variant Pool's paper quotes uses it. libOTe's `build.py` fetches
Boost and libsodium itself.

## Building

```bash
ext/setup.sh
```

It needs git, cmake, a C++20 compiler, python3, rustup and network access
to github.com and to the hosts that libOTe's `build.py` fetches from. YPIR
pins its own nightly toolchain (`nightly-2024-02-07`) and
`-C target-cpu=native`; its README asks for AVX-512. Sources and builds go
under `target/ext/work`, or `EXT_WORK` if set. A second run rebuilds only
what changed.

`ext/setup.sh r4s` builds only `r4s`, which needs git, a stable Rust
toolchain and network access to github.com. It clones that note's folder
alone, without its history's blobs, and builds `ext/r4s` against it with
the toolchain this repository uses (`decisions/0031` on the branch
`plan`).

Each binary can also be named by an environment variable, which
`measure7.py`, `measure8.py` and `ticket-hash` read first: `YPIR_RUN`,
`POOL_OPRF`, `POOL_R4` and `SYLVANITE_R4`.

## The R4 driver

`r4 K A INDICES OUT [one]` runs one purchase for a key of `K` trees of
`2^A` leaves: Pool's preprocessing for each PRF key, then one request and
one response carrying the 16 rows of each of the buyer's `K` masks. With
`one` it uses one PRF key for all trees, the choice `ticket-hash` makes
(`decisions/0029` on the branch `plan`), and otherwise one per tree. It
writes the issuer's mask for every entry to `OUT`, `K * 2^A * 18` bytes,
and prints a JSON report on stdout. `ticket-hash r4` and
`ticket-hash issue ... r4` run it, and do the rest of the purchase in Rust
(`crates/ticket-hash/src/pool.rs`).

It follows Pool's `main.cpp` for the preprocessing (IKNP, then KKRT) and
for the online phase. It differs in four ways, each stated at the top of
`r4.cpp` and in `docs/spec/10-hash-ticket.md`, section 5:

- the random oracle that maps an entry and a row to Pool's input is a
  16-byte Blake2b seeding AES-CTR. `main.cpp` asks Blake2b for 964 bytes,
  more than the 64 that Blake2b gives, and its `Final` then copies 964 bytes
  out of a 64-byte buffer;
- every message, the server's correction bits included, crosses a socket,
  so its bytes are counted rather than computed by a formula;
- every row is checked against the PRF computed in the clear by a test that
  the release build keeps. `main.cpp` checks with an `assert`, which its
  release build removes;
- a run serves one purchase, $16 k$ rows, rather than a benchmark's loop.

Both parties run in one process and talk over localhost on port `R4_PORT`,
default 1213. Not audited: for the experiment only.

## The Sylvanite driver

`r4s` does Sylvanite's part of a purchase, for either of its suites:
V192, one input a request, and B192, 31 inputs a request.

- `r4s purchase SUITE K A INDICES OUT SEED` generates the issuer's key from
  a 56-byte seed, evaluates the PRF in the clear on every entry, one key for
  all trees, on input `be32(c) || be32(i)` with an empty tag, and writes
  each entry's mask, the first 18 bytes of the output, to `OUT`. It then
  validates the key as the buyer does, and carries the buyer's requests and
  the issuer's answers over a localhost socket whose bytes it counts. Every
  output is checked against the key's evaluator. `ticket-hash r4s` and
  `ticket-hash issue ... r4s` run it and do the rest of the purchase in Rust
  (`crates/ticket-hash/src/sylv.rs`).
- `r4s view SUITE K A INDICES_A INDICES_B SESSIONS LEAK` writes the
  buyer's requests under two fixed sets of indices, for the issuer's-view
  test. With `LEAK` set to 1, each request starts with its first index, as
  a control.
- `r4s alter SUITE TRIALS` has the issuer alter its answer in four ways in
  turn, and counts how many altered answers the buyer accepts. Some
  requests, one in 25 on four threads, are also answered honestly, as a
  control.

It uses Sylvanite's public interface, and for `alter` its core crate's
server steps, so that an answer can be changed after it is computed. Not
audited: for the experiment only.
