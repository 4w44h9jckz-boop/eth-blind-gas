# 0028: R4 run end to end by a C++ driver beside Pool

Date: 2026-12-16. Taken when the owner asked for every Phase 7 experiment to
be run, R4 included, after `0026`'s notes.

1. **C++ joins the toolchain, for one driver.** `CLAUDE.md` names Rust,
   Foundry, TypeScript and Python. Pool is C++ on libOTe, and its
   preprocessing (IKNP, then KKRT, over MR-Kyber base transfers) has no Rust
   counterpart pinned anywhere public. Writing one would measure a new
   implementation, not Pool. So `ext/r4/r4.cpp` on the working branch is
   derived from Pool's `main.cpp` at `80e2e39` (MIT, its notice kept), links
   the same libOTe at `e05696d`, and does only Pool's part. The rest of the
   purchase stays in Rust (`crates/ticket-hash/src/pool.rs`), which runs the
   driver as a process and checks what it returns against the leaf hashes.
   External sources stay out of the repository: `ext/setup.sh` fetches them
   at pinned commits and builds into `target/ext/`.
2. **The driver uses its own random oracle.** `main.cpp` asks cryptoTools'
   Blake2b for $2 n = 964$ bytes. Blake2b gives at most 64, and cryptoTools'
   `blake2b_final` copies the requested length out of the 64-byte state
   array, so the rest is whatever follows it in memory. The driver hashes a
   domain tag, the tree, the leaf and the row with a 16-byte Blake2b, and
   seeds cryptoTools' AES-CTR generator with it for the 964 bytes. The cost
   is local computation on both sides and changes no byte on the wire.
   Reporting the over-read upstream is a post, and so left to the owner.
3. **Bytes are counted on a socket, not computed.** Every message of the
   online phase, and the server's correction bits, crosses a localhost
   socket. A row's request is 482 values of 12 bits and one byte, 724 bytes,
   and its response 16 bytes: 740 a row against Pool's formula of 739.5.
   Pool's paper also counts 256 bits of session values per mask; the driver
   sends nothing beyond the rows, and keeps each side's row counter in step
   by order alone.
4. **Every row is checked.** The driver compares each output with the PRF
   computed in the clear and fails if one differs; Pool's own check is an
   `assert` that its release build removes.
5. **The preprocessing of one run serves one ticket**: 16 rows a tree for
   each key, with `main.cpp`'s IKNP for phase one and KKRT for phase two.
   Its bytes are mostly base transfers and setup, which a deployment would
   pay once per buyer and key. The amortized figure, Silent OT for $2^{16}$
   rows, stays Pool's own benchmark's (`results/phase-7/pool.json` on the
   working branch). The driver uses `main.cpp`'s IKNP variant and does not
   compare variants; Pool's benchmark does, for $2^{16}$ rows.
6. **Both key choices are measured; `0026` item 4 stands.** Each set is run
   with one PRF key per tree and with one for all trees. The figures carried
   into `retrievals.json` and the spend are per tree, as `0026` chose; the
   spec argues one key keeps the bound, and leaves the choice to the owner.

**Note, 2026-12-16, later the same day.** Item 6's choice was made: the owner
chose one PRF key for all trees (`0029`), and the figures carried into
`retrievals.json` and the spend now use it.
