# 0026: Phase 7's pinned retrievals and oblivious transfer

Date: 2026-12-16. Items 1 to 4 were taken at the start of Phase 7, before
any measurement; item 5 records what happened when the runs were tried.

1. **The oblivious transfer is Masny and Rindal's, over ML-KEM-768, written
   in Rust here** (`crates/ticket-hash/src/ot.rs`). Masny and Rindal,
   "Endemic Oblivious Transfer", ACM CCS 2019, ePrint 2019/706, is the
   construction libOTe instantiates with Kyber as `MR-Kyber`. It needs one
   message each way and only a KEM, and RustCrypto's `ml-kem` 0.3.8 gives
   FIPS 203's key encoding, which the construction adds to and subtracts
   from coefficient by coefficient. Writing it here keeps R1 and R2 in one
   language and one process, so every byte is counted the same way. It is
   not audited.
2. **R3 is YPIR+SP**: Menon and Wu, USENIX Security 2024, ePrint 2024/270,
   at `github.com/menonsamir/ypir` commit `a73e550`, with `spiral-rs` at
   `6929441` as its lock file pins it, MIT. It is the public single-server
   PIR that needs no client hint and serves large records. Its SimplePIR
   variant (YPIR+SP) is the one for records of kilobytes, which a column of
   the masked table is.
3. **R4's oblivious PRF is Pool**: Davidson, Deo and Tremblay Thibault, ACM
   CCS 2025, ePrint 2025/1816, at `github.com/tremblaythibaultl/ot-pq-oprf`
   commit `80e2e396e5fa883bd34f4b8262149f1a8d5108f0`, MIT, on libOTe
   `e05696d` with `MR-Kyber` base OTs. It is post-quantum, with 11.9 kB
   online per 128-bit evaluation in its paper. Its paper proves it secure
   against semi-honest parties only, and that is the caveat R4 carries: a
   buyer that deviates could learn more of the PRF key than one output.
   The alternative, a Legendre-symbol OPRF that aims at malicious security
   (`2HashFramework` at `6dd4c863645cab211ad2858abd1caaa44914d8c5`, MIT), is
   kept for the case where that caveat matters; it was not measured here.
4. **Each tree has its own PRF key in R4**, so the issuer counts
   evaluations per tree, $k$ a purchase, and the buyer gets at most one
   leaf per tree per purchase, as with R1's transfers.
5. **What was run.** Both external implementations were built here. Their
   own benchmarks were not run: running either built binary was refused by
   the session's permission mode, and a refused action is not done another
   way. Their figures in `results/phase-7/` are quoted from their papers,
   with table and date, and marked as not measured. The runs are left for the
   owner to approve.

**Note, 2026-12-16, later the same day.** The owner allowed one run of
YPIR's benchmark, for `q8-k32-a12` only, and it was run: R3 is measured at
that set (`results/phase-7/ypir.json` on the working branch, recorded by
`contracts/ypir7.py`), and stays modelled at the other five. Pool's
benchmark has still not been run.

**Note, 2026-12-16, later still.** The owner asked for Pool's benchmark to
be run, and it was, once (`results/phase-7/pool.json` on the working branch,
recorded by `contracts/pool7.py`). It changes item 4's footing in two ways,
recorded in `docs/spec/10-hash-ticket.md`, section 5, and not yet decided:
- Pool's preprocessing serves one buyer and one PRF key, 1.68 MB both ways,
  so a key per tree costs each buyer $k$ of them. One key for all trees
  keeps the forgery bound, since $\prod_c |S_c| \le q^k$ whenever
  $\sum_c |S_c| \le k q$, and needs one.
- A Pool row is 8 bits, and the issuer cannot tell whether a buyer's 16 rows
  are one input's. A buyer that deviates can trade rows for guessing, which
  lowers the forgery cost to about $2^{90}$ at $k = 32$ and $2^{102}$ to
  $2^{105}$ at $k = 16$. Per-tree keys do not prevent it.

**Note, 2026-12-16, at the owner's request to run every experiment.** Item 5
no longer holds: every external benchmark has been run. YPIR's ran at all six
sets and Pool's once, and Pool's PRF also ran inside every R4 purchase, by
the driver of `0028`. All of it was in one run of `contracts/measure7.py` at
`08d59db` on the working branch, and its files replace the earlier ones in
`results/phase-7/`. Item 4 stands: the figures carried into
`retrievals.json` and the spend keep one PRF key per tree, and `r4.json`
has both choices.

**Note, 2026-12-16, last.** Item 4 is replaced by `0029`: the owner chose
one PRF key for all trees.
