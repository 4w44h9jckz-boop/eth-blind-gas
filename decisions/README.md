# Decisions

Short numbered records of non-obvious choices: the context, the decision, why,
and the alternatives considered. A record is not edited after the fact except
to add a dated note that points to the record that supersedes it.

| Record | Decision |
| --- | --- |
| [0001](0001-scope-defaults-and-the-public-rule.md) | Scope, defaults, and the rule that this repository stands on its own |
| [0002](0002-checkpoint-0-first-answers.md) | Checkpoint 0, the first answers: unspent escrow stays, one pot, a grace period, skandha patched, a `plan` branch |
| [0003](0003-checkpoint-0-remaining-answers.md) | Checkpoint 0, the remaining answers: answers checked on chain, nothing copied from kohaku-rs, EntryPoint v0.9.0 only, the frames check in the payer first |
| [0004](0004-hash-to-g1-framing.md) | $H(m)$ frames $m$ as Commonware does for a namespace, under the standard proof-of-possession tag |
| [0005](0005-wallet-derivation.md) | $\kappa$, $r$ and $\rho$ derived from the seed by hashing to a field, and what deriving $r$ costs |
| [0006](0006-kappa-signs-the-v09-userophash.md) | $\kappa$ signs EntryPoint v0.9.0's `userOpHash` raw, computed with the paymaster signature suffix in place |
| [0007](0007-batch-coefficients.md) | Batch verification coefficients drawn from the batch by keccak256 |
| [0008](0008-phase-1-dependencies-and-constants.md) | Phase 1's pins, blst beside Commonware, TypeScript written afresh, `verifyGas` provisional, the vectors crate |
| [0009](0009-checkpoint-1-answers.md) | Checkpoint 1: $r$ derived from the seed by default, the TypeScript side independent, the Phase 1 pull request opened |
| [0010](0010-plan-branch-never-merged.md) | The plan, decisions and log on the branch `plan`, never merged; design, code and results on `main` |
| [0011](0011-all-phases-on-the-working-branch.md) | Phases 2 to 5 on the working branch without stopping; Phase 6 the write-up only, with no deployment |
| [0012](0012-forgery-evidence-and-the-bond.md) | After the count-based breaker was shown wrong: evidence of unspent tickets trips it, either trip burns the bond, and a bond not burned returns |
| [0013](0013-phase-2-contract-choices.md) | Phase 2's contract choices: template data contracts, the payer's configuration read back, route bytes and salt, the binding's failure code, the count in both modes |
| [0014](0014-skandha-as-found-and-patched.md) | skandha already simulates EntryPoint v0.9.0; its tracer's precompile list is too narrow; the patches live here, not on the fork |
| [0015](0015-admission-order-and-a-stopped-key.md) | The admission checks run cheapest first; A-3 no longer refuses a stopped key, whose payer still honours its tickets |
| [0016](0016-the-local-eip-8141-client.md) | ethrex as the local EIP-8141 client, its three patches, and the run's local settings |
| [0017](0017-the-frames-payer-as-built.md) | The frames payer: the count in a post-op, the window in the expiry frame, `HASCLAIM` over the signature hash, slot mode only, the fresh sender's state gas |
| [0018](0018-a-9-the-shape-before-the-ticket.md) | After the first Phase 4 run refused valid tickets: A-9 checks the payer's shape before the ticket, on both routes |
| [0019](0019-the-frames-profile-in-skandha.md) | The frames profile in skandha: a proof envelope, A-8 and A-5 empty, the check before the client, no Rust reference yet |
| [0020](0020-the-issuer-daemon.md) | The issuer daemon: a thread per member, every partial checked, batches by count or wait, one daemon on two chains, the run's own $B$ and $b$ |
| [0021](0021-blame-with-signed-partials.md) | Blame: partials signed with the members' Ed25519 identity keys; a signed wrong answer is evidence; nothing on chain acts on it yet |
| [0022](0022-resharing-measured.md) | Resharing with Commonware's protocol, measured in one process; old shares recorded offline and on chain |
| [0023](0023-the-read-ticket.md) | The read ticket as a key-mode ticket naming the server; $\kappa$ signs the read; SimplePIR written afresh; payment left open |
| [0024](0024-phase-6-the-write-up.md) | Phase 6 as the write-up and two draft notes, no deployment; the payer's code scanned for EIP-8298's `SETCODEFROM` before the note asks for recognition by template |
| [0025](0025-phase-7-an-exploration.md) | Phase 7 as an exploration: a blind hash-based ticket with its bound argued here, a FORS instance registered as the key, four private retrievals compared, a single issuer |
| [0026](0026-phase-7-the-pinned-retrievals.md) | Phase 7's oblivious transfer written here over ML-KEM-768; R3 is YPIR+SP and R4's OPRF is Pool, each pinned; their benchmarks built, not run, so their figures are quoted; the notes record every benchmark run later, and item 4 replaced by 0029 |
| [0027](0027-phase-7-a-sibling-payer.md) | The `0x05` payer as a sibling of `TicketPaymaster`, deployed by a stand-in; the ticket spent on anvil fetched by R2, later by R4 (note); the check's gas gap to leanSPHINCS recorded |
| [0028](0028-phase-7-r4-by-a-driver-beside-pool.md) | R4 run end to end by a C++ driver derived from Pool's code; its own random oracle in place of Pool's, which reads past Blake2b's output; bytes counted on a socket, every row checked; both key choices measured |
| [0029](0029-phase-7-one-prf-key-for-all-trees.md) | One PRF key for all trees in R4, the owner's choice: the bound needs only the total; one preprocessing a buyer instead of $k$ |
| [0030](0030-phase-8-approved.md) | Phase 8 approved, both parts: R4 with Sylvanite, and the reveals counted |
| [0031](0031-phase-8-sylvanite-beside-the-workspace.md) | Sylvanite run by a driver beside the workspace; no key reference registered; the alterations and the view test |
| [0032](0032-phase-8-the-reveal-count-and-the-refusal.md) | The reveal count, a round refused before anyone finalizes, and the harness's runs |
| [0033](0033-phase-8-a-run-added-after-the-runs.md) | A silent-member run added after Phase 8's runs, to show the refusal's cost; the true rate of the altered-answer controls; the count in the daemon's replay |
