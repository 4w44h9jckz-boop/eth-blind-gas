# Results

Every measured number, one JSON file per measurement, under the phase that
made it. Each file names the date, the commit the code was at, the command,
the input, and the toolchain, and holds the program's output unchanged.
A result that shows a claim of the plan wrong is recorded in the same way
as one that confirms it. The plan is `PLAN.md` on the branch `plan`, which is never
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

## Phase 3

The claims and what would show them wrong are in the plan's Phase 3, written
before these runs. `python3 skandha/run.py`, after `skandha/setup.sh`, made
both files below at the commit each file names. Each run is a fresh anvil at
the Prague hard fork with `contracts/script/Phase3.s.sol`'s setup, and a
fresh skandha from the public fork at the commit in `skandha/README.md`, in
safe mode: ERC-7562's rules on, the JavaScript tracer, the payer staked with
1 ether and a one-day unstake delay.

| File | Claim | Outcome |
| --- | --- | --- |
| `phase-3/first-spend.json` | the stealth first spend is included through the bundler, the stealth address never holds ether, and its later operation is paid from its credit | **shown wrong for skandha as it is:** with its default configuration it refuses the staked payer's operation with `-32502`, "paymaster accesses un-deployed contract address 0x...10 with opcode STATICCALL", a reason other than the ticket. Its tracer allows only the precompiles 0x01 to 0x09, where ERC-7562's OP-062 allows 0x01 to 0x11, and 0x10 is EIP-2537's map to G1, which the hash to the curve calls first. With skandha's `precompiles` configuration set to 0x0a to 0x11, or with `skandha/patches/0001`, the claim holds: the first operation is included in a type-4 bundle with its one authorization, the account holds 0 ether before and after both operations, the token moves twice, and the second operation, with no paymaster, is paid from the credit |
| `phase-3/attacks.json` | with the profile, a duplicate is refused before simulation; no duplicate enters the mempool and no valid ticket is refused | holds. With the profile, the duplicate, a copied binding, a junk ticket, a slot-mode ticket from the wrong sender, a ticket whose operation had failed simulation, and nine of ten fresh accounts under one ticket are each refused with no simulation; the valid operations are admitted and included. Without the profile, skandha admits the duplicate, the reused ticket and eight of the ten; when the bundle is estimated the EntryPoint refuses the duplicate (`AA33`, the payer's `TicketSpent`), and skandha cancels the whole bundle, so nothing is included and two other users' valid operations are dropped with it |

The plan's Phase 3 also named EntryPoint v0.9.0 in skandha as a patch to
write. None was needed: skandha's EntryPoint code at that commit is already
v0.9.0, as `skandha/README.md` shows. The admission vectors,
`vectors/admission-4337.json`, pass in the reference (`cargo test`, and
`cargo run -p ticket-vectors -- check vectors`) and in the patched skandha
(`packages/executor/test/unit/services/TicketAdmission.test.ts`, run as
`skandha/README.md` says).

## Phase 4

The claims and what would show them wrong are in the plan's Phase 4, written
before these runs. `python3 frames/run.py all`, after `frames/setup.sh`,
`skandha/setup.sh` and `cargo build --release -p ticket-tool`, made
`phase-4/direct.json` and `phase-4/skandha.json` at the commit each names.
Each part runs on a fresh local ethrex chain with this repository's patches
and its validation budget raised to 500,000 by its flag (`frames/README.md`).
`contracts/script/Phase4.s.sol` sets it up: the issuer contract, two keys
from two registrants, each a four-of-four committee, one frames payer per
key, and sixteen fresh senders with tickets and no ether.

| File | Claim | Outcome |
| --- | --- | --- |
| `phase-4/direct.json` | sent to the client alone: fresh senders are paid; a ticket invalid under the format, and every copy of a bound transaction, are refused | holds. Fresh senders under both keys were included; each payer counted two redemptions and the recipient got four tokens. Of the copies, `raise_fee` and `other_sender` were refused by the client, since a proof no longer held for the copy's signature hash, and `other_kappa` by the payer. A junk ticket, a transaction without the post-op, one with a late deadline and one with too little gas in its `pay` frame were each refused by the payer, and the real transaction was then included. No copy was mined. The validation prefix used 138,161 gas, the `pay` frame 125,010 and 183,600 of state gas for the fresh sender's account; under EIP-8141's `MAX_VERIFY_GAS` of 100,000 the client refused every valid transaction |
| `phase-4/skandha.json` | through two skandha nodes, with two issuer sets: fresh senders are paid, junk is refused before simulation, copies of a bound transaction are refused; no valid ticket is refused and no invalid one accepted | holds, with one refusal by A-6 as specified. With the profile, node A asked its client 10 times, against 17 without. The three copies (`ErrTicketUnbound` twice, `ErrTicketInvalid` once), the junk ticket (`ErrTicketInvalid`), and the transactions without the post-op or with a late deadline (`ErrTicketShape`, A-9) were refused with no simulation, and each ticket's real transaction was then admitted, relayed from A to B by gossip, handed by B to the client, and included. A well-shaped transaction with 100,000 gas in its `pay` frame was simulated and refused by the client, and A-6 then refused that ticket's real transaction with `ErrTicketUsed`; without the profile it was included. Under the draft as written, that is a valid ticket refused by a node. It is the refusal A-6 chooses on purpose, the one Phase 3 counted as holding. Whether A-9 should also hold the `pay` frame's gas floor is open (`docs/spec/07-admission.md`, section 6). With or without the profile, the second of two transactions sent at once through one payer was refused with `ErrFramePaymasterBusy`, the draft's one pending transaction per non-canonical paymaster, and admitted once the first was included |
| `phase-4/skandha-first-run.json` | the same, with the profile as first built, without A-9 | **shown wrong.** A transaction without the post-op and one with a late deadline, each under a valid ticket, failed simulation; A-6 recorded both tickets, and node A refused their real transactions with `ErrTicketUsed`. Without the profile both were included. Both faults are in the transaction itself. Added after this result: A-9, which checks the shape the payer requires before the ticket and asks no client. It was added to the ERC-4337 profile too, as the maximum cost at most $D$. Phase 3's run, repeated with it, gave the same verdict for each of its 38 operations |

The transactions of the run are kept in `vectors/frames-run.json`.
`cargo test` rebuilds each from its input and checks each ticket as the payer
does, and skandha's frame pool replays node A's verdicts on the views it
recorded (`skandha/README.md`). The plan's second build, in which a contract
verifier asserts the ticket as a claim, was not made: the draft's text on
contract verifiers had not settled (`docs/spec/05-route-frames.md`,
section 2).

## Phase 5

The claims and what would show them wrong are in the plan's Phase 5, written
before this run. `python3 committee/run.py all`, after `frames/setup.sh` and
`cargo build --release -p ticket-tool -p ticket-issuer -p ticket-read -p ticket-vectors`,
made every file of `phase-5/` at commit `6589a08`, with no uncommitted
changes, on 2026-12-16 (`committee/README.md`). It runs on a fresh anvil for
the ERC-4337 route and a fresh local ethrex for the frames route, with one
public key registered on both. The key comes from a key generation among
four, reshared to five and then to seven. Each file names the toolchain and
the machine: four cores of an Intel Xeon at 2.30 GHz.

| File | Claim | Outcome |
| --- | --- | --- |
| `phase-5/committee.json` | tickets issued by three successive committees under one key are spent on both routes | holds. The public key was the same for the three committees. Each committee's daemon answered its purchases on both chains, and a ticket of each committee was spent on each route in its turn and again after the last reshare: 12 spends, all included and successful. The ERC-4337 spends used 305,951 to 305,965 gas, the first 340,115; the frames spends 388,035 to 388,047, the first 485,955. The second committee's member 1 answered wrongly every time: it was blamed on each of its 4 requests, 2 on each chain, and every batch was accepted. The daemons answered within 1 to 3 blocks of the purchase, at most 3,027 ms from seeing a purchase to its answer's inclusion. A batch of 16 used 53,414 gas a ticket on anvil, a batch of 2 on ethrex 205,005 |
| `phase-5/reshare.json` | each reshare's time and messages, for several committee sizes; a reshare keeps the key and the new committee signs; whether old shares still sign | holds, for 4 to 4, 4 to 7, 7 to 7, 7 to 10, 10 to 16, 16 to 16 and 16 to 31, five runs each: the key never changed and the new committee always signed. A member's work went from 6.8 ms (4 to 4) to 84.4 ms (16 to 31), and the bytes between members from 9,264 to 1,130,016, all in one process with no network. **Old shares still sign:** an old quorum signed after every reshare, and a quorum mixing old and new shares never did. On chain, `committee.json` records the same: after the handoff to the third committee, the first answered a purchase on each chain, and both tickets were spent, one per route |
| `phase-5/expiry.json` | a request left unanswered for more than $B$ blocks is refunded exactly and burns $b$; a key whose bond falls below $b$ sells no more | holds. The buyer the daemon refused by policy got back exactly 0.0101 ether, and the bond went from 1 ether to 0.95. The second key, bonded with exactly $b$, lost its bond on its one expiry, and its next purchase reverted with `KeyUnbonded` |
| `phase-5/read.json` | one read is answered by a server that saw only a ticket | holds. Two reads, of the buyer's own account and of a sender's, were answered, and both matched the node's balance and nonce. A forged ticket, a signature over another query, the same ticket again, a ticket for another server and a gas ticket were refused with the codes expected, before any PIR work. The table held 22 accounts, 5,632 bytes; the hint was 1,441,792 bytes, a query 64 and an answer 1,408. The server checked a passing ticket in 929 to 938 microseconds and answered in 3. The read tickets' purchases and the gas tickets' had the same target, value, selector and input length |
| `phase-5/read-crowd.json` | a read server cannot tell a read ticket from a gas ticket's buyer beyond the shared crowd | holds. 20,000 requests for read tickets and 20,000 for gas tickets, each from a wallet seed of its own, were not told apart by Phase 1's family of 384 tests: the smallest p-value was 0.0019, 0.72 after Bonferroni's correction, against a threshold of 0.001 |

The tickets spent, the blame evidence and the read tickets are kept in
`vectors/phase5-run.json`. `crates/ticket-read/tests/phase5_run.rs` checks
offline that every spent ticket verifies under the one key for its own payer
and slot and no other, that every blamed partial is signed by its member and
fails its check under the committee it came from, and that the read tickets
verify for the read server and for no payer. The read server is not paid on
chain: how a server is paid is open (`docs/spec/09-reads.md`, section 5).

## Phase 6

Phase 6 is the write-up (`docs/write-up.md`) and the notes for the authors of
EIP-8141 and ERC-7562 (`docs/notes/`). It deploys nothing. One measurement
was made for the EIP-8141 note, offline, by
`python3 scripts/scan-setcodefrom.py 100000 1` at commit `5716f9b`, with no
uncommitted changes, on 2026-12-16.

| File | Claim | Outcome |
| --- | --- | --- |
| `phase-6/setcodefrom-scan.json` | a scan of the whole payer code for `SETCODEFROM` (`0xA7`), skipping `PUSH` immediates, as EIP-8141 scans a proof frame's verifier once EIP-8298 is active, flags ticket payers through their terms alone | holds. Neither profile's template has an `0xA7` read as an instruction. Of Phase 4's four deployed payers, the two under one of its two keys have one, at offset 2,273, inside the public key. Of 100,000 payers under random keys, encoded as EIP-2537 encodes them, 27,106 (27.1%) are flagged: 24,162 with a hit in the public key and 3,891 in $\chi$. Neither draft applies the scan to a `pay` frame's target today; the note says what a rule that did would need |

## Phase 7

Phase 7 is an exploration: scheme `0x05`, a FORS instance whose leaves the
buyer fetches by a private retrieval, checked by hashing alone
(`docs/spec/10-hash-ticket.md`). The claims and what would show them wrong
are in the plan's Phase 7, written before these runs.
`python3 contracts/measure7.py` made every file of `phase-7/` in one run at
commit `350c63a`, with no uncommitted changes, on 2026-12-16, after
`ext/setup.sh` had built YPIR's benchmark, Pool's benchmark and the R4
driver at their pinned commits (`ext/README.md`). It builds
`crates/ticket-hash`, runs the gas measurement under
`forge test --isolate`, spends one ticket fetched by R4 on a fresh anvil at
the Prague hard fork, runs `ticket-hash measure` (R1, R2, the paths),
`ticket-hash r4` at every set with one PRF key for all trees, the choice of
`decisions/0029` on the branch `plan`, and with one key per tree for
comparison, YPIR's benchmark at every set's table size, Pool's benchmark once,
and `ticket-hash view` and `forge`. Each file names the toolchain and the
machine: four threads of an Intel Xeon at 2.30 GHz. Everything runs in one
process per program, with no network; Pool and the R4 driver talk over
localhost sockets.

| File | Claim | Outcome |
| --- | --- | --- |
| `phase-7/gas.json` | the `0x05` check fits ERC-7562's `MAX_VERIFICATION_GAS` of 500,000 and the frames payer's `VERIFY` budget at some parameter set with $q \ge 2^8$ | holds at the three sets with $k = 16$: the check costs 74,588 gas at `q8-k16-a16`, 83,240 at `q10-k16-a18` and 91,752 at `q12-k16-a20`, under the frames draft's `MAX_VERIFY_GAS` of 100,000, and the least validation limits are 138,135 to 155,406. The sets with $k = 32$ cost 114,454 to 147,302 to check and 178,264 to 211,326 to validate, within 500,000 but not 100,000. `0x01`'s check is 122,992 (Phase 2). No `0x05` frames payer was built, so the frames figure is the check alone; Phase 4's payer added 15,169 gas to its check, and with as much `q12-k16-a20` would not fit. `paymasterAndData` is 5,076 to 9,972 bytes |
| `phase-7/retrievals.json` | at some parameter set, one of R2 to R4 moves fewer bytes per ticket than R1 | holds at every set, every retrieval run end to end. R2 moves fewer than R1 at every set (3.99 MB against 4.09 at `q8-k32-a12`, 19.4 MB against 303 at `q12-k16-a20`), R3 at four sets, and R4 fewer than any other at every set: 190 kB by table at $k = 16$ and 379 kB at $k = 32$, and 1.53 to 9.74 MB by PIR. R4's issuer pays once per key instead, 0.67 to 87 s to build the table. Each set records bytes up and down per ticket and per key, the issuer's and the buyer's time, the round trips and which parts are post-quantum |
| `phase-7/r4.json` | (supports the plan's "R1 to R4 each have recorded" and the R4 spend) | R4 ran end to end at every set with one PRF key for all trees and, for comparison, with one per tree: 12 runs, 4,608 rows checked against the PRF in the clear, none wrong, and every ticket's $\sigma$ equal to the issuer's own. Online, 370,720 bytes up and 8,224 down at $k = 32$, half that at $k = 16$, counted on the driver's socket. The preprocessing for one ticket was 5.5 MB at $k = 32$ and 3.5 MB at $k = 16$ with one key, against 52.5 and 26.3 MB with a key per tree |
| `phase-7/ypir.json` | R3's cost at each set, by YPIR's own benchmark | R3 moves 9.84 to 23.9 MB a ticket: $k$ YPIR+SP queries of 487,424 to 1,390,592 bytes up and 12,288 down, and R1's transfers. That is fewer than R1 at `q8-k16-a16`, `q10-k16-a18`, `q12-k32-a16` and `q12-k16-a20`, and more than R2 at every set. The issuer spends 2.3 to 11 s a ticket, YPIR's offline step on the freshly masked table included, and the buyer 0.68 to 1.4 s. The paper's figures at 1 GB, kept beside, overstate R3 at five sets and understate it at `q12-k16-a20` |
| `phase-7/pool.json` | R4's oblivious PRF cost, by Pool's own benchmark | a 128-bit mask is 16 rows of 8 bits, 11,864 bytes online by Pool's own formula, which its code prints rather than counting; the R4 driver counted 11,842 to 11,844 a mask on its socket. A row took 2.2 microseconds for the client and 1.1 for the server on average. The preprocessing, counted on its sockets, is 811,069 bytes from the client and 870,973 from the server for 4,096 masks, and serves one buyer and one PRF key. With one key for all trees it covers 128 tickets at $k = 32$ and 256 at $k = 16$; with a key per tree it would take 26.9 to 53.8 MB a buyer for each issuer key. The benchmark's check of its outputs is compiled out of its release build; the R4 driver checks every row |
| `phase-7/view.json` | the issuer's view of a session does not depend on the message or on the leaves chosen | not told apart: 168 tests on 5,000 R2 sessions for each of two fixed messages at $k = 4$, $a = 8$, smallest p-value 0.0018, Bonferroni-adjusted 0.30 against a threshold of 0.001. The control, PIR queries sent unmasked, was told apart (adjusted p-value 0) |
| `phase-7/forge.json` | a buyer holding $q$ tickets of a key makes another verifying ticket from one digest query with probability at most $(q/t)^k$ | holds at $k = 2$, $a = 6$, $q = 4$: 400 buyers who chose their purchases for it made 40,000,000 queries, 156,612 of which landed and verified, against 156,250 expected at the bound; one-sided p-value 0.18 against a threshold of 0.001 |
| `phase-7/spend.json` | one ticket, fetched by private retrieval, is spent through the ERC-4337 paymaster on anvil from a fresh EIP-7702 account | holds, with R4 by table, the retrieval with the fewest bytes a ticket, as the plan asked: Pool's PRF ran inside `ticket-hash issue` with one PRF key for all trees, 370,720 bytes up and 8,224 down. The type-4 bundle used 443,076 gas; the payer counted one redemption and marked $\kappa$ spent, and the account held no ether |

The plan's fifth way to show Phase 7 wrong, that $m$, a spent rule or the
pot has to change for `0x05`, did not occur. `HashTicketPaymaster` keeps
`TicketPaymaster`'s message, binding, spent rules and credit, and
`contracts/test/HashTicket.t.sol` spends a ticket and refuses its second
spend with `TicketSpent`. Its payer was deployed by a stand-in for the
issuer contract, which registers scheme `0x01` only
(`contracts/test/utils/HashHost.sol`). The check is fixed by
`vectors/fors.json`, which the Rust and Solidity implementations both pass.
Two earlier runs are in this branch's history. The first, at `d16daf9`,
`a7bbbdf` and `301bcf6`, had R3 measured at one set only, R4's PRF only as
Pool's benchmark and the ticket spent by R2. The second, at `08d59db`, ran
every retrieval end to end but spent the ticket with one PRF key per tree.
This run replaces both. Against the second its bytes are
unchanged; its timings moved as runs do, and the spend's gas by 146, since
the ticket's calldata depends on the block's timestamp.
