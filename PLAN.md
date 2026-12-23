# Plan

Work proceeds phase by phase. Each phase ends at a checkpoint that the research
owner approves before the next starts. Each phase states, before any work,
when it is done and what would show its claim wrong. Those two are not edited
after a result is seen.

## Branches

This plan, the decision records and the log live on the branch `plan`, which
is never merged into `main` and never opened as a pull request. The
specification, its sources, the code, the vectors and the results are design
and code: they live on `main`, and each phase is built on a branch `phase-N`
that reaches `main` by one pull request (`decisions/0010`). Paths below that
are not on the branch `plan` are the files on `main` and its phase branches.

## Status

- **Phase 1:** done; its pull request, `phase-1` into `main`, waits for the
  owner.
- **Phases 2 to 5:** built one after another on the working branch
  `claude/amazing-turing-v0iugy`, as the owner asked (`decisions/0011`).
  Phase 6 is the write-up only, with no deployment.
- **Phase 2:** built and measured (`results/phase-2/` on the working
  branch). The validation fits ERC-7562's limit. The count-based breaker was
  shown wrong for a forgery, as "an attack is accepted"; the remedy came
  after the result (`decisions/0012`).
- **Phase 3:** built and run (`results/phase-3/` on the working branch).
  skandha as it is refuses the staked payer's operation for a reason other
  than the ticket, its tracer's precompile list, which shows the first claim
  wrong for skandha's defaults; with that list widened, the stealth first
  spend is included and its next operation paid from its credit. With the
  profile no duplicate enters the mempool and no valid ticket is refused;
  without it, one duplicate made skandha cancel a whole bundle. The plan's
  premise that skandha lacked EntryPoint v0.9.0 was wrong
  (`decisions/0014`).
- **Phase 4:** built and run on a local EIP-8141 client, ethrex with three
  patches (`results/phase-4/` on the working branch, `decisions/0016` and
  `0017`). Fresh senders are paid, junk and copies are refused before
  simulation, no copy is mined. The first run showed a valid ticket refused
  by a node: a malformed transaction under it failed simulation and A-6
  burnt it. A-9 now checks the payer's shape first, on both routes
  (`decisions/0018`). A well-shaped transaction that fails for gas still
  costs its ticket, as A-6 chooses. The check uses 138,161 gas, over the
  draft's 100,000. The run's transactions are fixtures checked offline, and
  the note for EIP-8141's authors is a draft in `docs/notes/eip-8141.md`.
- **Phase 5:** built and run on local anvil and ethrex
  (`results/phase-5/` on the working branch, `decisions/0020` to `0023`).
  Three successive committees, 4, 5 and 7 members, issued under one key, and
  each one's tickets were spent on both routes. Reshares from 4 to 31
  members kept the key, and the new committee signed. Old shares still sign:
  offline after every reshare, and on chain, where the first committee
  answered after the handoff to the third and both its tickets were spent. A
  wrong member was blamed with signed evidence while its batches went
  through; expiry refunded the buyer exactly and burned $b$. One read was
  answered by a server that saw only a ticket, and 20,000 requests of each
  kind did not tell read tickets from gas tickets. Neither "would show it
  wrong" happened. The read server is not paid on chain: left open.
- **Phase 6:** the write-up only, as the owner asked (`decisions/0024`):
  `docs/write-up.md`, the notes for EIP-8141's and ERC-7562's authors in
  `docs/notes/`, both drafts, and one offline measurement for the first,
  `results/phase-6/setcodefrom-scan.json`. Nothing deployed and nothing
  posted; the Sepolia and Hegota deployments and the notes' posting wait for
  the owner.
- **Phase 7:** approved by the owner on 2026-12-16 as an exploration
  (`decisions/0025`), and built on the working branch
  (`results/phase-7/` and `docs/spec/10-hash-ticket.md` there,
  `decisions/0026` to `0029`). Every experiment was re-run in one run at
  `350c63a`, at the owner's request, with every retrieval end to end and R4
  under one PRF key for all trees, the owner's choice (`decisions/0029`). None
  of its "would show it wrong" happened. The `0x05` check fits the frames
  draft's 100,000 at the three sets with $k = 16$ (74,588 to 91,752 gas) and
  ERC-7562's 500,000 at all six. R2 moves fewer bytes than R1 at every set,
  R3 (YPIR, its own benchmark at each set) at four, and R4 (Pool's PRF run
  inside the purchase by a C++ driver, `decisions/0028`) fewer than any
  other at every set: 190 kB a ticket at $k = 16$ and 379 kB at $k = 32$,
  for 0.67 to 87 s of the issuer's time once per key. One key needs one
  preprocessing a buyer, 1.68 MB for 128 tickets at $k = 32$, where a key
  per tree needed $k$. The issuer's view of
  R2 was not told apart under two messages, and the forgery test met the
  bound and did not exceed it. The ticket spent on anvil was fetched by R4,
  as the plan asked. One departure remains: its payer was deployed by a
  stand-in, since the issuer contract registers `0x01` only. Pool is
  semi-honest only, and its 8-bit rows let a buyer that deviates trade rows
  for guessing, which lowers R4's forgery cost to about $2^{90}$ at $k = 32$
  (`docs/spec/10-hash-ticket.md`, section 5). `0x05` is not listable: its
  blindness is computational, and its answers are not publicly checkable.

- **Phase 8:** proposed on 2026-12-23, after a check of public study notes
  against this repository (`log/2026-12-23.md`), and approved by the owner
  the same day, both parts (`decisions/0030`). The choices left to records
  are in `decisions/0031` and `0032`, written before any run. Built and
  measured the same day on the working branch (`results/phase-8/` there,
  and its specification at version 7; `decisions/0033`).
  - **Part A**, at `222a64e`: R4 ran with Sylvanite in Pool's place, B192
    at three new sets with $k = 31$ and V192 at Phase 7's six. None of its
    "would show it wrong" happened. B192 moves 186 kB a ticket, against
    Pool's 379 kB at $k = 32$. The issuer's view of 5,000 sessions a
    message was not told apart (0.12 after Bonferroni's correction), while
    a control that leaks an index was. None of 10,000 altered answers was
    accepted at either suite. The $k = 31$ checks take 119,130 to 151,426
    gas, within 500,000. $m$, the spent rules and the pot did not change,
    and a B192 ticket was spent on anvil. V192 moves 1.0 to 2.0 MB a
    ticket, five times Pool's, and Sylvanite's table costs the issuer 12 to
    2,076 s once a key, against Pool's 0.67 to 87 s. Whether R4 by table
    with Sylvanite, statistically blind under a bound counted in hash
    queries, meets condition 2 is put to the owner.
  - **Part B**, at `f023f74`: every round counts the shares its public
    logs could expose, before any member finalizes, and is refused if any
    is marked. With the count off, the harness worked out $f$ honest
    shares every reshare, which `Output::revealed` listed only in the
    first; the key did not fall from reveals alone, and one leaked share
    gave it in the first reshare. With the count on, every attacked reshare
    was refused and no share in use was worked out. With every
    acknowledgement in time, no round was refused. None of Part B's "would
    show it wrong" is met in the runs with reveals alone. In the runs with
    one leak and the count on, the harness worked out shares the count had
    not marked, which the first test counts as written; the record said
    before any run that the count cannot see a leak, and the key did not
    fall. One silent member makes a round refused, as the record also
    said; a run added afterwards shows it (`decisions/0033`).

The phases below are unchanged: what each delivers, when it is done and what
would show it wrong are as first written. Phase 7 was written on 2026-12-16,
before any of its work. Phase 8 was written on 2026-12-23, before any of its
work.

## Where the pieces come from

Blind gas tickets have been built before, in parts, in public repositories
(`docs/sources.md`):
- for frames: the issuers, the wallet, the paymaster and the bound ticket in
  kohaku-rs and exp-frames;
- the admission rules and their vectors in exp-mempool-l2s, and their node in
  skandha;
- end-to-end runs in exp-e2e-frames.

Those stay as they are, as history. New ticket work happens here, under one
format for both routes (`docs/spec/`).

exp-frames, exp-mempool-l2s and exp-e2e-frames are under Apache-2.0, as this
repository is, and skandha is under MIT. Code taken from them keeps its
notice. kohaku-rs declares no licence at the commit read. So none of its code
is copied here: what this repository needs from it is written afresh from the
specification, and kohaku-rs is read for the mechanism only
(`decisions/0003`). skandha stays a separate repository,
because it is a whole node. Its ticket checks will import this repository's
TypeScript package and play its vectors.

## Target layout

| Path | Holds | From phase |
| --- | --- | --- |
| `crates/ticket-core` | the message, the key identifier, the binding, the encodings, the scheme interface, threshold blind BLS | 1 |
| `crates/ticket-issuer` | key generation, answering, resharing, and the issuer daemon | 1, 5 |
| `crates/ticket-wallet` | deriving $\kappa$ and the blinding factors from a seed, buying, unblinding, spending on both routes | 1, 3, 4 |
| `ts/ticket` | an independent TypeScript implementation, for the vectors and for skandha | 1 |
| `contracts/` | Foundry: the issuer contract, the BLS verifier, the ERC-4337 paymaster, the frames paymaster | 2, 4 |
| `crates/ticket-vectors` | writes and checks `vectors/`, and runs Phase 1's measurements; not published | 1 |
| `vectors/` | JSON vectors every implementation plays | 1 |
| `results/` | every measured number, with its commit, command and input | 1 |
| `fixtures/` | transactions worth keeping, checked offline | 2 |
| `crates/ticket-hash` | the blind hash-based ticket, `0x05`, and the private retrievals it is fetched by | 7 |

## Phase 0: the specification and the plan

- **Delivers:** `docs/spec/` version 0, this plan, `docs/sources.md`, the
  working agreement, and the checks.
- **Done when:** the owner approves the specification and the plan at
  Checkpoint 0.
- **Would show it wrong:** a mechanism in the specification that the public
  runs in `docs/sources.md` already showed does not work, stated here as if
  it did.

## Phase 1: the ticket core, with vectors

- **Delivers:**
  - `crates/ticket-core` on Commonware's `commonware-cryptography`:
    - the message and $\chi$;
    - both modes;
    - EIP-2537's encodings, with their refusal rules;
    - the scheme interface;
    - threshold blind BLS: blind, answer, combine, unblind, verify, and
      batch-verify with bisection.
  - `crates/ticket-issuer`: Commonware's distributed key generation, and
    answering requests from a list.
  - `crates/ticket-wallet`: $\kappa$ and $r$ derived from a seed under paths of
    their own.
  - `ts/ticket`: the same message, hashing and verification, on
    `@noble/curves`.
  - `vectors/`: messages, hashes to G1, tickets, answers, and $\kappa$'s
    signatures over `userOpHash` on EntryPoint v0.9.0. Each comes with points
    and tickets that must be refused.
- **Ported from:** skandha's `packages/framepool/src/claimticket.ts`, under
  its MIT licence. The mechanism of kohaku-rs `crates/frame-ticket`
  (`blind.rs`, `issuers.rs`, `ticket.rs` and `bound.rs`) and
  `crates/frame-secrets` is written afresh, and none of its code is copied.
  Phase 1 does not depend on kohaku-rs. Everything is rewritten to this
  repository's format.
- **Done when:** the Rust and TypeScript implementations produce the same
  vectors, accept each other's, and refuse every refusal vector. The Rust
  $H(m)$ also equals Commonware's.
- **Would show it wrong:**
  - the two implementations disagree on any vector;
  - a request is not uniform: a statistical test on requests for two fixed
    messages tells them apart;
  - a buyer who sends each request to a different quorum gets more tickets
    than the requests it paid for.

## Phase 2: the contracts, and the ERC-4337 paymaster on a local chain

- **Delivers:**
  - the issuer contract: `register`, `deployPayer`, `buy`, batched `answer`,
    `expire`, `topUp`, `withdrawFees` and the circuit breaker;
  - the BLS verifier: hashing to G1 on the SHA-256 and `MODEXP` precompiles
    and EIP-2537, and the pairing check;
  - the ERC-4337 ticket paymaster for EntryPoint v0.9.0, in both modes, with
    the credit in `postOp`;
  - a script that runs a key's whole life on a local Prague chain against a
    freshly deployed reference EntryPoint v0.9.0, and sends each attack of
    `docs/spec/08-threats.md` that applies;
  - Foundry invariant tests for solvency.
- **Measures:** the gas of `verify`, of `answer` per batch size, of each call,
  and of the paymaster's validation and `postOp`; the constant $h$; and a
  proposal for $B$, $b$, $K$ and the grace period $G$. It also prices the two
  alternatives to answers checked on chain (`docs/spec/03-issuance.md`,
  section 5).
- **Licences:** the paymaster builds on the reference `IPaymaster`,
  `BasePaymaster` and `UserOperationLib`, which are MIT. The GPL-3.0
  EntryPoint is fetched at its pinned tag for tests, and not vendored.
- **Done when:**
  - the lifecycle runs;
  - every attack is refused for its stated reason;
  - the contracts accept and refuse Phase 1's vectors as the other two
    implementations do;
  - every number has its file in `results/`.
- **Would show it wrong:**
  - the paymaster's validation exceeds ERC-7562's `MAX_VERIFICATION_GAS` of
    500,000;
  - an attack is accepted;
  - an invariant test breaks solvency;
  - a buyer's money moves without a correct answer.

## Phase 3: ERC-4337 end to end, through a bundler

- **Delivers:**
  - EntryPoint v0.9.0 in skandha's ERC-4337 mempool, as a patch. skandha has
    EntryPoint code for v0.7 and v0.8 at the commit read;
  - the stealth EIP-7702 first spend of `docs/spec/06-route-4337.md`,
    section 6, sent through skandha's ERC-4337 mempool with ERC-7562's rules
    on and the paymaster staked, on a local chain;
  - the ERC-4337 admission profile (`docs/spec/07-admission.md`) in skandha,
    and its vectors here;
  - the duplicate attack, run against the profile and without it.
- **Done when:**
  - the first spend is included through the bundler, and the stealth address
    never holds ether;
  - its later operation is paid from its credited deposit;
  - the profile's vectors pass in skandha and in the reference;
  - a duplicate is refused before simulation with the profile.
- **Would show it wrong:**
  - the bundler refuses the staked paymaster's operation under ERC-7562 for a
    reason other than the ticket;
  - with the profile, a duplicate enters the mempool, or a valid ticket is
    refused.

## Phase 4: the frames route on the same format

- **Delivers:**
  - the frames paymaster in Yul, on this repository's message, in slot mode.
    It is retargeted at EIP-8141's current draft: $\kappa$'s signature as a
    proof frame checked with `HASCLAIM`, the slot read with `TXPARAM`, and the
    banned opcodes avoided. The draft is re-read before the phase starts;
  - if EIP-8141's text on contract verifiers has settled by then, a second
    build. In it a ticket verifier asserts the ticket as a claim in a proof
    frame, and the payer asks `HASCLAIM` (`docs/spec/05-route-frames.md`,
    section 1);
  - the frames transaction types the wallet needs, written here from
    EIP-8141's text. Depending on kohaku-rs instead is an option only if it
    has a licence by then (`decisions/0003`);
  - the wallet's frames flow;
  - the claim-gated admission profile ported to this format in skandha's
    frame pool;
  - a run on a local EIP-8141 chain, through two skandha nodes, with two
    issuer sets. Fresh senders are paid, junk is refused before simulation,
    and copies of a bound transaction are refused;
  - a note for EIP-8141's authors: a canonical ticket paymaster template
    under the canonical-contract exception that has been proposed publicly
    for privacy pools, with a validation budget that fits the check and a
    pending count bounded by reservation (`docs/spec/05-route-frames.md`,
    section 2).
- **Ported from:** exp-frames experiments 36 and 48 (`TicketPaymaster.yul`,
  `BoundTicketPaymaster.yul`), and exp-mempool-l2s's claim-gated proposal with
  its vectors. All of these ran against an earlier EIP-8141 draft.
- **Done when:** the run is recorded as fixtures that the tests check offline.
- **Would show it wrong:**
  - a ticket valid under this format is refused by the frames paymaster or by
    a node, or one invalid under it is accepted;
  - a copy with any covered field changed is mined.

## Phase 5: the committee in operation, and paid reads

- **Delivers:**
  - an issuer daemon that watches the contract, answers in order and posts
    answers in batches;
  - a distributed key generation for each key;
  - resharing to a new committee under the same key;
  - blame for a wrong partial answer;
  - expiry and the bond's burn, exercised;
  - a private read paid with a ticket under the same kind of key, so that
    read and gas tickets share one crowd.
- **Ported from:** exp-frames experiment 37, and exp-e2e-frames experiment
  08. The mechanism of kohaku-rs `crates/ticket-read` is written afresh, as in
  Phase 1.
- **Done when:**
  - tickets issued by three successive committees under one key are spent on
    both routes;
  - each reshare's time and messages are recorded for several committee
    sizes;
  - whether old shares still sign after a reshare is recorded;
  - one read is answered by a server that saw only a ticket.
- **Would show it wrong:**
  - a reshare changes the key, or the new committee cannot sign;
  - a read server can tell a read ticket from a gas ticket's buyer beyond
    the shared crowd.

## Phase 6: public networks and the write-up

Each deployment is the owner's decision, made at the time it would happen.
- **Delivers:**
  - the ERC-4337 route on Sepolia, if the owner says so;
  - the frames route on the Hegota testnet, if it is up and the owner says
    so;
  - notes for the authors of ERC-7562 and EIP-8141;
  - a write-up.
- **Done when:** the owner says.

## Phase 7: a blind hash-based ticket, and which private retrieval fits

An exploration. A SPHINCS-shaped signature reveals, for each of $k$ FORS trees,
the one leaf secret that the message's digest selects. If the buyer can fetch
those $k$ secrets without the issuer learning which, the result is a blind
signature that the payer checks by hashing alone. This phase states that
mechanism, argues it here, and measures which private retrieval makes it
cheapest in this repository's setting.

- **The mechanism**, entry `0x05` in `docs/spec/02-schemes.md`:
  - A key is one FORS instance: $k$ trees of $t = 2^a$ leaf secrets, $n$ bytes
    each, hashed as leanSPHINCS hashes (keccak256, its tweak and address
    layout, `4w44h9jckz-boop/lean-sphincs` at `164608f`). Its public key, the
    hash of the $k$ roots, is registered with the key on chain. $\chi$ commits
    to it, so the issuer cannot show different buyers different instances,
    and no hypertree is needed.
  - The buyer computes $(i_1, \dots, i_k)$ from $m$ and fetches leaf $i_j$ of
    tree $j$ by a symmetric private retrieval. The issuer learns neither $m$
    nor the leaves; the buyer learns one leaf per tree per purchase. The
    buyer builds the authentication paths from the published leaf hashes.
  - $\sigma$ is the $k$ leaves and their paths. The payer recomputes the
    roots and compares their hash with the key.
  - A key answers at most $q$ purchases. Its crowd is at most $q$, and $q$
    enters the forgery bound with $k$ and $a$.
  - The spec argues the bound and the parameters from first principles, at
    128 bits.
- **The retrievals compared.** Each is measured per ticket and per key, for
  $q \in \{2^8, 2^{10}, 2^{12}\}$:
  - **R1, send everything:**
    - the issuer masks every entry under keys picked by the bits of its index
      (Naor and Pinkas, Journal of Cryptology 2005) and sends the whole
      table;
    - the buyer gets one key per bit by 1-out-of-2 oblivious transfers;
  - **R2, R1's masks with a hint-based PIR:** the buyer fetches its $k$
    entries by `crates/ticket-read`'s SimplePIR. The masks are fresh for
    each purchase, so the hint is too;
  - **R3, R1's masks with a PIR that needs no hint:** a public
    implementation pinned by commit, chosen at the start of the phase in a
    decision record;
  - **R4, a fixed masked table and an oblivious PRF:**
    - each entry is masked once per key and the table is public, so it can
      be downloaded or fetched by PIR with a hint reused for the whole key;
    - the buyer gets its $k$ masks by $k$ evaluations of a post-quantum
      oblivious PRF;
    - measured if a public implementation can be pinned, and otherwise
      modelled from its paper's stated sizes, saying which;
  - the authentication paths, by bulk download or by PIR on the public leaf
    hashes.
- **Delivers:**
  - `crates/ticket-hash`: the FORS instance, the digest of $m$, signing from
    leaves, verification, R1 to R4, and the measurements;
  - `contracts/src/ForsVerifier.sol`, and the `0x05` check in the ERC-4337
    paymaster;
  - `docs/spec/10-hash-ticket.md`: the mechanism, the bound and the
    parameters;
  - `results/phase-7/`.
- **Kept as they are:** $m$, $\chi$, $\kappa$, $\rho$, both spent rules, the
  pot and both routes. Only $\sigma$ and its check change.
- **Single issuer.** A committee would have to compute the leaf hashes of a
  shared instance jointly, $k \cdot t$ hashes in a multi-party computation
  for each key. That stays open.
- **Issuance is off chain**, as `03-issuance.md`'s off-chain variant allows,
  because no contract can check an answer that only the buyer can open.
- **Done when:**
  - a `0x05` ticket's check runs in the 4337 paymaster on anvil. Its gas and
    calldata are recorded for each parameter set, beside `0x01`'s and beside
    leanSPHINCS's own figures at `164608f`;
  - R1 to R4 each have recorded, for each parameter set:
    - the bytes up and down per ticket and per key;
    - issuer time and wallet time;
    - the number of rounds;
    - whether each part is post-quantum;
  - one ticket, issued by the retrieval with the fewest bytes per ticket, is
    spent through the 4337 paymaster on anvil;
  - the issuer's view of a session is recorded for many sessions under two
    fixed messages, and a distinguisher's advantage is measured, as Phase 5
    did for reads.
- **Would show it wrong:**
  - none of R2 to R4 moves fewer bytes per ticket than R1, at any parameter
    set measured;
  - at every parameter set with $q \ge 2^8$, the check exceeds ERC-7562's
    `MAX_VERIFICATION_GAS` of 500,000, or the frames payer's `VERIFY`
    budget;
  - the issuer's view depends on the message or on the leaves chosen;
  - at reduced parameters, a buyer that chooses its leaves to forge, given
    $q$ purchases, makes $q + 1$ tickets that verify more often than the
    spec's bound allows;
  - $m$, a spent rule or the pot has to change for `0x05`.

## Phase 8: R4 with a verifiable oblivious PRF, and the reveals counted

Two parts, independent of each other, both drawn from the notes of
`anthropics/crypto-notes` at commit `a9d52cd` (`docs/sources.md` on the
working branch). Either can be approved without the other.

### Part A: R4 with Sylvanite

Phase 7's R4 masks a public table of leaves under Pool's PRF, and the buyer
unmasks its $k$ leaves by oblivious evaluations. Pool is proved against a
semi-honest issuer only, and its requests are hidden by transfers that rest
on module-LWE (`docs/spec/10-hash-ticket.md`, sections 5 and 7). Sylvanite,
note 000005 there, is a verifiable oblivious PRF in Rust (MIT or CC0). Its
README says that privacy against a malicious server, once the client has
validated the server's key, is statistical in the random oracle model and
depends on no hardness assumption; that security against malicious clients
rests on module-LWE and on a power-residue PRF that has seen relatively
little cryptanalysis; and that it has no threshold mode. Its hidden check
slots let a wrong answer through with probability $2^{-39}$ an attempt, and
$2^{-42}$ in its batch suite B192, which takes 31 inputs a request
(`writeup/USE.md` there). With it, R4 by table would be blind against a
malicious issuer, and the open question of condition 2 in
`docs/spec/02-schemes.md` becomes whether a bound in hash queries meets it.

- **The mechanism.** As in Phase 7, with Sylvanite in Pool's place:
  - the issuer generates one Sylvanite key for all trees, as
    `decisions/0029` chose for Pool, computes each leaf's mask from the
    PRF's output on an input that names the tree and the leaf, and publishes
    the masked table;
  - the buyer validates the issuer's key once, fetches the table or the
    entries it needs, and gets its $k$ outputs by oblivious evaluation;
  - the buyer checks each unmasked leaf against the published leaf hashes,
    as it does under Pool.
- **Delivers:**
  - R4 with Sylvanite in `crates/ticket-hash`, beside R4 with Pool;
  - B192 at three new parameter sets with $k = 31$, one request a ticket:
    for $q \in \{2^8, 2^{10}, 2^{12}\}$, the least $a$ with
    $31 (a - \log_2 q) \ge 128$, which is $a = 13, 15, 17$;
  - Sylvanite's single suite V192, $k$ requests a ticket, at Phase 7's six
    sets;
  - a record at the start on how Sylvanite is built here: a git dependency
    pinned at `a9d52cd`, if its crates build with this repository's
    toolchain, or else a driver beside it, as `ext/r4/` is for Pool
    (`decisions/0028`);
  - a record at the start on how the buyer gets Sylvanite's 57-byte key
    reference from an authenticated source. If that changes the 42 bytes of
    `pk`, the record and the spec say so;
  - `results/phase-8/`, and `docs/spec/10-hash-ticket.md` brought up to
    date.
- **Kept as they are:** $m$, $\chi$, $\kappa$, $\rho$, both spent rules, the
  pot, both routes and the $k = 16$ and $k = 32$ sets. The $k = 31$ sets are
  parameter sets of `0x05`, not a new scheme.
- **Single issuer**, as in Phase 7: Sylvanite has no threshold mode.
- **Done when:**
  - each suite has recorded, at each of its sets, as Phase 7 recorded for
    R1 to R4: the bytes up and down per ticket and per key, the key and its
    proof counted once a buyer; issuer time, the table's build included, and
    wallet time, the key's validation included; the number of rounds; and
    which parts are post-quantum;
  - the check's gas and calldata at the $k = 31$ sets are recorded in the
    4337 paymaster on anvil, beside Phase 7's;
  - one ticket fetched by R4 with B192 is spent through the 4337 paymaster
    on anvil;
  - the issuer's view of a session is recorded for many sessions under two
    fixed messages, and a distinguisher's advantage is measured, as Phase 7
    did;
  - answers altered by the issuer are put to the buyer in 10,000 trials at
    each suite, and the number accepted is recorded;
  - condition 2 is restated for R4 by table with Sylvanite, and whether a
    bound in hash queries meets it is put to the owner.
- **Would show it wrong:**
  - R4 with B192 at $k = 31$ moves no fewer bytes per ticket than R4 with
    Pool at $k = 32$ and the same $q$, as Phase 7 measured it at `350c63a`;
  - the issuer's view depends on the message or on the leaves chosen;
  - the buyer accepts any altered answer in the 10,000 trials at either
    suite;
  - at any $k = 31$ set, the check exceeds ERC-7562's
    `MAX_VERIFICATION_GAS` of 500,000;
  - $m$, a spent rule or the pot has to change.

### Part B: the reveals counted

Section 3 of `docs/spec/08-threats.md` on the working branch argues that
$f$ Byzantine issuers can work out honest issuers' shares across reshares,
when honest issuers' acknowledgements arrive late. A dealer reveals in its
public log the dealings of players that did not acknowledge in time, and a
share known in one round fixes, with $f$ more reveals, the polynomial its
holder deals from in the next. Commonware's `Output::revealed` lists a
player only when $f + 1$ selected dealers revealed its dealing, so it can
miss a share known this way, and the issuers do not read it. Nothing has
tried the attack.

- **Delivers:**
  - a harness in `crates/ticket-issuer` that plays $f$ Byzantine members of
    a committee, delays chosen honest members' acknowledgements, reads every
    public log and its own members' state, and works out every share and
    key that these fix, round after round;
  - in the issuer daemon, after each round, a count from the public logs of
    the shares that could be known: every revealed dealing per player, the
    $f$ dealings an unknown set of Byzantine dealers could have sent, and
    the dealings of any holder whose previous share could be known;
  - a rule, fixed in a record at the start and before any run, under which
    the committee refuses to reshare a key once the count could let $f$
    Byzantine members reach the key's threshold, and a fresh key generation
    under a new key is needed instead;
  - `docs/spec/08-threats.md` and `docs/spec/03-issuance.md` brought up to
    date with what the harness found and what the daemon does.
- **Done when:**
  - at committees of 4 and 7, with the count off and acknowledgements
    delayed as section 3 describes, the number of reshares the harness needs
    to learn an honest share and to learn the key is recorded;
  - the same runs with the count on are recorded, with the round at which
    the daemon refused;
  - Phase 5's three committees, 4, 5 and 7 members, are run again with
    every acknowledgement in time and the count on, and their refusals, if
    any, are recorded.
- **Would show it wrong:**
  - with the count on, the harness works out a share that the count had not
    marked, or learns the key;
  - with every acknowledgement in time, the daemon refuses a reshare;
  - with the count off, the harness cannot work out the share that section
    3 says it can: the threat is then overstated, and the row is corrected.

## Not scheduled

- blind Schnorr as the second scheme;
- an ERC-4337 aggregator for tickets;
- the zero-knowledge ticket;
- a payout route for tickets never spent.

## Checkpoint 0: questions for the owner

All eight were answered on 2026-12-15 (`decisions/0002`, `decisions/0003`).
Phase 1 starts when the owner approves the specification and the plan.

1. Answers checked on chain, with answers off chain as the fallback
   (`docs/spec/03-issuance.md`), or the reverse? Answered: on chain. Phase 2
   also prices answers posted unchecked with a challenge.
2. What happens to the escrow of tickets never spent
   (`docs/spec/04-escrow-and-caps.md`, section 5)? Answered: it stays in the
   pot for good (`decisions/0002`).
3. One pot per key shared by both routes, or one per route? Answered: shared.
4. A grace period after a key's window, at the cost of a smaller crowd for
   tickets spent late? Answered: yes, as $G$ (`docs/spec/01-ticket.md`,
   section 1).
5. skandha's integration: patches in skandha that import `ts/ticket`, as
   proposed, or a package kept in this repository? Answered: patches.
6. May Phase 1 depend on kohaku-rs crates by a pinned git reference for the
   frames transaction types, or should Phase 4 port what it needs? kohaku-rs
   has no licence file at the commit read. Answered: nothing is copied from
   kohaku-rs, Phase 1 does not depend on it, and Phase 4 writes the types
   here unless kohaku-rs has a licence by then.
7. EntryPoint v0.9.0, the latest release, instead of v0.8.0? Its
   `paymasterSignature` lets $\kappa$ sign `userOpHash` itself
   (`docs/spec/06-route-4337.md`, section 2.1). The paymaster can be written
   to build for either. Answered: v0.9.0 only, with the v0.8 digest kept as a
   fallback.
8. Should the frames payer's check become a contract verifier's claim in a
   proof frame, as EIP-8141 now allows, once that part of the draft settles?
   Answered: the payer checks the ticket itself first. The claim is a second
   build in Phase 4 if the text has settled.
