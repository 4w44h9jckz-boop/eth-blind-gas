# Vectors

JSON vectors that every implementation of `docs/spec/` plays. Every byte
string is lowercase hex with a `0x` prefix. Every file of cases has a
`version` and a `description`: `admission-4337.json` is at version 2,
the others at 1. A case with `"error": null` must be accepted; a case with
an error code must be refused with that code. Three files are not written
cases but a build and two records: `frames-payer.json`, the frames payer's
bytecode; `frames-run.json`, the transactions of Phase 4's run; and
`phase5-run.json`, the tickets and evidence of Phase 5's run.

## Who writes them

- `fors.json`, the checks of scheme `0x05` (`docs/spec/10-hash-ticket.md`),
  is written by `crates/ticket-hash`, whose test fails if the committed file
  differs; `contracts/test/HashTicket.t.sol` plays it against
  `contracts/src/ForsVerifier.sol`:

  ```bash
  cargo run --release -p ticket-hash -- vectors > vectors/fors.json
  ```
- Every other file of cases, except `ts-made.json`, is written by
  `crates/ticket-vectors`:

  ```bash
  cargo run --release -p ticket-vectors -- write vectors
  ```

  The output is the same on every run: every input comes from a fixed seed.
  `cargo run --release -p ticket-vectors -- check vectors` fails if a
  committed file differs from what would be written, and so does the test
  `crates/ticket-vectors/tests/vectors.rs`.
- `ts-made.json` is written by the TypeScript implementation alone, from
  inputs of its own, with a key it deals itself:

  ```bash
  cd ts/ticket && npm run make-vectors
  ```

  It is also the same on every run. `crates/ticket-vectors/tests/vectors.rs`
  checks that the Rust implementation accepts it.
- `frames-payer.json` is written by `python3 scripts/build-frames-payer.py`
  from `contracts/src/frames/TicketPayerFrames.yul`, once for each profile of
  `crates/ticket-frames`; `--check` fails if the committed file differs.
- `frames-run.json` is written by `python3 frames/run.py all`, from a run on
  local chains (`frames/README.md`). It records what happened, so a new run
  writes new keys, tickets and transactions.
- `phase5-run.json` is written by `python3 committee/run.py all`, from a run
  on local chains (`committee/README.md`). It too records what happened.

## Who plays them

- `ts/ticket/test/vectors.test.ts` rebuilds every value of every file from its
  inputs and compares it byte for byte, accepts every valid case, and refuses
  every refusal case with the same code.
- `crates/ticket-vectors/tests/vectors.rs` accepts `ts-made.json`: it
  rederives each ticket's secrets and request, recomputes each partial answer
  from the shares, checks the combined answer and the ticket, the batch, and
  the binding.
- `contracts/test/Vectors.t.sol` plays `points.json`, `hash_to_g1.json`,
  `tickets.json`, `batch.json` and `userop.json` against the contracts.
- `admission-4337.json` is played by the reference, `crates/ticket-admission`,
  as the file is written: `crates/ticket-vectors/src/admission.rs` holds each
  verdict, written by hand, and stops if the reference disagrees. The skandha
  patch in `skandha/` plays it against the bundler's own check.
- `frames-run.json` is played offline by `crates/ticket-tool`'s tests, which
  rebuild every transaction from its input and check each recorded ticket as
  the payer does, and by skandha's frame pool, whose test rebuilds every
  signature hash, checks every transaction's shape (A-9), and replays node
  A's verdict on the view it recorded (`skandha/`).
- `phase5-run.json` is played offline by
  `crates/ticket-read/tests/phase5_run.rs`: every ticket spent in the run
  verifies under the one public key, for its own payer and slot and for no
  other; every blamed partial answer is signed by its member and fails its
  check; and every read ticket verifies for its server and for no payer.

## The files

| File | Holds | Refusal codes |
| --- | --- | --- |
| `messages.json` | the key terms, the preimage of $\chi$, $\chi$, and $m$ in both modes (`docs/spec/01-ticket.md`, sections 1 and 2) | `length`, `version`, `mode` |
| `hash_to_g1.json` | the framed bytes and $H(m)$ for messages of several lengths (`docs/spec/02-schemes.md`, section 4.1) | none |
| `points.json` | EIP-2537 G1 and G2 encodings, valid and invalid (`docs/spec/01-ticket.md`, section 6) | `length`, `padding`, `not_in_field`, `infinity`, `not_on_curve`, `not_in_subgroup` |
| `tickets.json` | the key (four issuers, quorum three) with its shares; for each ticket the seed and path, the derived $\kappa$, $r$ and $\rho$, $m$, $H(m)$, the request, each partial answer, the combined answer, $\sigma$ and `pay`; answers and partial answers to check; tickets to refuse | `pairing`, `infinity`, `not_in_subgroup` |
| `batch.json` | batch verification under one key: the transcript coefficients and the failing items bisection finds | none |
| `userop.json` | EntryPoint v0.9.0's `userOpHash` for operations that carry a ticket, with and without EIP-7702 init code; $\kappa$'s signature over it; signatures to refuse (`docs/spec/06-route-4337.md`, section 2) | `length`, `bad_v`, `bad_scalar`, `high_s`, `recover`, `wrong_signer` |
| `admission-4337.json` | a node's state (the chain, the key, the payer, its pending and used tickets), an operation with its maximum cost, and the verdict before simulation, with what the node records after it (`docs/spec/07-admission.md`) | `ErrTicketShape`, `ErrTicketWindow`, `ErrPayerUnstaked`, `ErrTicketUsed`, `ErrTicketSpent`, `ErrTicketPending`, `ErrPayerReserved`, `ErrTicketInvalid`, `ErrTicketUnbound` |
| `frames-payer.json` | the frames payer's source digest, the solc it was built with, its layout, and for each profile its bytecode and template (`docs/spec/05-route-frames.md`, section 2) | none |
| `frames-run.json` | Phase 4's frame transactions with their inputs: those sent to the client alone, with its verdicts, and those sent to skandha node A, with the view its profile read and its verdict (`docs/spec/07-admission.md`, section 2) | the frames profile's codes, as in `admission-4337.json` without `ErrTicketSpent` and `ErrPayerUnstaked` |
| `phase5-run.json` | Phase 5's public key and the three committees' histories; every ticket spent, with its route, committee, payer, `pay`, slot and transaction; the blamed partial answers, with their committee's history; the read tickets with their server (`docs/spec/03-issuance.md`, section 3; `docs/spec/09-reads.md`) | none |
| `ts-made.json` | tickets, a batch and a binding made by `ts/ticket` alone, under a key of five issuers, quorum three | none |
| `fors.json` | scheme `0x05` at two small sets and at `q8-k32-a12` and `q8-k16-a16`: $pk$, $m$ and $\sigma$, and whether the check accepts; the refused cases flip a leaf's bit or the last sibling's, or give a valid $\sigma$ for another message (`docs/spec/10-hash-ticket.md`) | none: a refused case has `"valid": false` |

A refusal's code names the first rule the input breaks, in the order the
table lists the codes. For points, that order is the one of
`docs/spec/01-ticket.md`, section 6. For admission, it is the order of the
checks in `docs/spec/07-admission.md`, cheapest first, which the table
follows.
