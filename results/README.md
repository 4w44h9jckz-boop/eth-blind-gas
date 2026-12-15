# Results

Every measured number, one JSON file per measurement, under the phase that
made it. Each file names the date, the commit the code was at, the command,
the input, and the toolchain, and holds the program's output unchanged.
A result that shows a claim of the plan wrong is recorded as plainly as one
that confirms it. The plan is `PLAN.md` on the branch `plan`, which is never
merged into `main`.

## Phase 1

The claims and what would show them wrong are in the plan's Phase 1, written
before these runs.

| File | Claim | Outcome |
| --- | --- | --- |
| `phase-1/cross-implementation.json` | the Rust and TypeScript implementations produce the same vectors, accept each other's, and refuse every refusal vector | no disagreement: TypeScript rebuilds every Rust vector byte for byte and refuses each refusal case with the same code; Rust accepts every ticket TypeScript made under a key it dealt itself |
| `phase-1/uniformity.json` | a request does not depend on the message inside it | not told apart: 384 tests on 20,000 requests for each of two fixed messages, smallest p-value 0.0061, Bonferroni-adjusted 1.0 against a threshold of 0.001. The control, blinding factors from 1 to 16 only, was told apart (adjusted p-value 0) |
| `phase-1/over-issuance.json` | a buyer gets exactly one ticket per purchase, whoever answered | holds under the record rule the specification requires: exactly the tickets paid for in all four runs. Issuers that count their own answers instead give $n / t$ times as many: 4 for 3, 7 for 5, 10 for 7, 40 for 30 |

The uniformity test can only show a gross dependence, such as a request that
leaks a bit of its message or a blinding factor drawn from a small set, which
the control shows it detects. It cannot prove blindness, which rests on the
argument in `docs/spec/02-schemes.md`, section 4.1, and, for a derived $r$,
on `docs/spec/01-ticket.md`, section 3.1.

## Phase 2

The claims and what would show them wrong are in the plan's Phase 2, written
before these runs. `python3 contracts/measure.py` made every file below at
the commit each file names; the contracts are in `contracts/`, built with
solc 0.8.28 and run against the reference EntryPoint v0.9.0 on a Prague
chain.

| File | Claim | Outcome |
| --- | --- | --- |
| `phase-2/gas.json` | the paymaster's validation fits ERC-7562's `MAX_VERIFICATION_GAS` of 500,000 | holds: the least validation limit is 186,329 gas in key mode and 164,033 in slot mode, with the first writes of the counters included. Verifying a ticket costs 122,992 gas, of which hashing to G1 is 18,251 |
| `phase-2/forgery.json` | `docs/spec/08-threats.md`: issuers colluding to mint tickets for themselves are stopped by the circuit breaker, and the loss is bounded by $K \cdot D$ per payer between refills | shown wrong for the breaker as specified. Each forged ticket draws close to $D$, its credit included, and the EntryPoint refuses honest spends before the payer counts them, so the count of redemptions passes the count issued only once the pot is empty: 92.5% of the value issued was drawn for 8 tickets bought, 96.3% for 16. $K$ bounds the rate, not the total. Added after this result: `proveForgery` trips the breaker and burns the bond on evidence of unspent tickets, the count's own trip burns it too, and a bond not burned returns after the window and a hold, so that burning it costs the issuers something |
| `phase-2/postop-overhead.json` | a ticket draws at most $D$ from the payer, final cost and credit together, with $h$ = 10,000 | holds over 61 postOp limits: the EntryPoint's own gas beyond the limit is at most 7,385, at the tightest limit |
| `phase-2/lifecycle.json` | a key's whole life runs on a local chain | holds: 51 transactions, all with status 1, from registration to expiry, the fees' withdrawal and the bond's return. Two fresh EIP-7702 accounts that never held ether spent their first tickets in type-4 bundles, and one paid a second operation from its credit |
| `phase-2/parameters.json` | proposals for $B$, $b$, $K$ and $G$ | $B$ = 300 blocks, $b$ = 0.03 ether, $K$ = 4, $G$ = 1 day, each with its reason |
| `phase-2/alternatives.json` | prices the two alternatives to answers checked on chain | checking costs 287,598 gas for an answer alone and 57,700 a ticket in a batch of 16; without the check, an estimated 153,552 and 31,472 |

Three of the four ways the plan named to show Phase 2 wrong are checked by
tests that run in CI, not by a measurement: an attack accepted
(`contracts/test/Attacks.t.sol`, one test per attack, each checking the
refusal's reason), solvency broken (`contracts/test/Invariants.t.sol`, five
invariants over 32 runs of depth 40) and a buyer's money moving without a
correct answer (the invariant `fairExchange` and the tests of wrong and mixed
answers). They pass. The forgery above is the one attack that the breaker as
specified did not refuse; the test `test_forgeryDrainsThePotBeforeTheCountTrips`
keeps the finding, and `test_forgeryProvenByUnspentTickets` the remedy.
