# 0008: Phase 1's dependencies, and what is provisional

Date: 2026-12-15. Status: made in Phase 1.

## Decisions

1. **Exact pins, lockfiles committed.** `commonware-cryptography` and its
   companions at `=2026.11.0`, `blst` at `=0.3.16`, `@noble/curves` and
   `@noble/hashes` at `2.5.0`, TypeScript at `5.9.3`. Commonware's crates
   carry a version a month, and a change to hashing or encoding would change
   every vector. `Cargo.lock` and `package-lock.json` are committed, and CI
   builds with `--locked` and `npm ci`. `docs/sources.md` lists the licences.
2. **blst beside Commonware** in `crates/ticket-core`. Commonware decodes
   compressed points; EIP-2537's encoding is uncompressed and padded, and its
   refusal rules name the first rule broken. blst's uncompressed decoder and
   subgroup checks give those rules directly, then the point is handed to
   Commonware compressed. blst is already Commonware's own backend, pinned
   to the same version.
3. **The TypeScript side is written afresh.** `PLAN.md`, Phase 1, names
   skandha's `claimticket.ts` as a source to port from. `ts/ticket` was
   written from `docs/spec/` alone, so that it is a second implementation
   rather than a translation of the first, and so that the vectors test the
   specification and not shared code. Nothing is copied from skandha. Phase 3
   points skandha's ticket check at this package instead.
4. **`verifyGas` for `0x01` is 122,006, provisionally.** It is the frames
   check measured by exp-frames experiment 36 (`docs/sources.md`), and it is
   in the code because the scheme interface asks for a constant. Phase 2
   measures the check on the ERC-4337 route and replaces it with a number of
   its own, with its file in `results/`.
5. **A crate for the vectors**, `crates/ticket-vectors`, not published. It
   writes and checks `vectors/`, and runs Phase 1's two measurements, so that
   their code is in the repository and can be run again. `PLAN.md`'s layout
   now lists it.
6. **Share numbering from Commonware.** Issuer $i$, counted from 0, holds the
   polynomial's value at $i + 1$, which is what Commonware's key generation
   produces. The vectors give each share with its index, and the TypeScript
   side interpolates at $i + 1$.
