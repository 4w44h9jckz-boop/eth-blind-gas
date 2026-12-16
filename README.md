# eth-blind-gas

Blind gas tickets for Ethereum: prepaid, unlinkable payment for the gas of a
sender that holds no ether, on two routes.

- Frames: an EIP-8141 frame transaction whose payer is a ticket paymaster
  that checks the ticket in its `VERIFY` frame.
- ERC-4337: a `UserOperation` whose paymaster checks the ticket in
  `validatePaymasterUserOp`, on EntryPoint v0.9, including a fresh EIP-7702
  account such as an ERC-5564 stealth address.

A wallet buys tickets in the background from a committee of issuers. The
issuers sign them blindly, so they cannot tell which ticket later pays for
which transaction. A ticket names a one-time key that must sign the
transaction it pays for, so nobody can copy it onto a transaction its owner did
not sign. A mempool node checks the ticket before it simulates anything, so a
flood of junk costs the sender a ticket rather than the node a simulation.

The ticket format does not fix its blind signature scheme. The scheme comes
from the issuer's registered key, and wallets hold the list of schemes they
accept. The default scheme is threshold blind BLS on BLS12-381, checked on
chain through the EIP-2537 precompiles.

## Status

Phases 1 to 7 are complete. Both routes are built and run on local chains,
with a committee that hands its key on, and reads paid with tickets.

- Phase 1: the ticket format, built twice, in Rust on Commonware and in
  TypeScript on `@noble/curves`, both playing the same vectors.
- Phase 2: the issuer contract and the ERC-4337 paymaster, measured on a
  local chain.
- Phase 3: the ERC-4337 route end to end through the bundler skandha, with
  the admission profile in front of its simulation.
- Phase 4: the frames route on a local EIP-8141 client, through two skandha
  nodes with the frames profile, and a note for EIP-8141's authors
  (`docs/notes/eip-8141.md`).
- Phase 5: a committee's daemon answering one key on both routes through two
  reshares, blame for a wrong answer, expiry and the bond's burn, and a
  private read paid with a ticket of the same key.
- Phase 6: the write-up, [`docs/write-up.md`](docs/write-up.md), with notes
  for the authors of EIP-8141 and ERC-7562 in [`docs/notes/`](docs/notes/).
- Phase 7, an exploration: scheme `0x05`, a ticket the payer checks by
  hashing alone. A key is one FORS instance, and the buyer fetches the
  leaves its message selects by a private retrieval; four retrievals are
  compared end to end, and a ticket fetched by the cheapest is spent on the
  ERC-4337 route ([`docs/spec/10-hash-ticket.md`](docs/spec/10-hash-ticket.md)).
  It is not a scheme wallets would list: its blindness is computational, and
  the issuer's answers cannot be checked in public. A survey of blind
  post-quantum signatures is in
  [`docs/notes/pq-blind-signatures.md`](docs/notes/pq-blind-signatures.md).

Nothing has been deployed to a public network; that is the research owner's
call. What each phase measured, and what showed a claim wrong, is in
[`results/README.md`](results/README.md). Parts of the mechanism were built
and run before in the public repositories listed in
[`docs/sources.md`](docs/sources.md). This repository rebuilds them under
one ticket format for both routes.

To run the checks:

```bash
cargo test --workspace --release
```

```bash
cd ts/ticket && npm ci && npm test
```

```bash
cd contracts && ./fetch-deps.sh && forge test --no-match-contract MeasureTest
```

Phase 7's measurements also run external code, YPIR and Pool, which
[`ext/setup.sh`](ext/setup.sh) builds at pinned commits
([`ext/README.md`](ext/README.md)):

```bash
ext/setup.sh
```

```bash
python3 contracts/measure7.py
```

## Layout

| Path | What it holds |
| --- | --- |
| [docs/spec/](docs/spec/) | The specification draft: the ticket, the schemes, issuance, the escrow, the two routes, mempool admission, the threat model, paid reads, and the ticket checked by hashing alone. |
| [docs/write-up.md](docs/write-up.md) | What was built, what was measured, what was shown wrong, and what is open. |
| [docs/posts/](docs/posts/) | Two drafts for ethresear.ch, not posted: the ticket on BLS and its two routes, and the ticket checked by hashing alone. |
| [docs/notes/](docs/notes/) | Notes for the authors of EIP-8141 and ERC-7562, the standards the routes run on, and a survey of blind post-quantum signatures. |
| [docs/sources.md](docs/sources.md) | Where each piece was built before, at which commit, and under which licence. |
| [crates/](crates/) | The Rust implementation: the ticket core, the issuer and its daemon, the wallet, frame transactions, the admission reference, the read server, the hash-based ticket and its retrievals, the tool the scripts call, and the crate that writes the vectors. |
| [ts/ticket/](ts/ticket/) | The TypeScript implementation. |
| [contracts/](contracts/) | The issuer contract, the ERC-4337 paymasters for both schemes and the frames payer, with Foundry tests and the setup and measurement scripts of each phase. |
| [ext/](ext/) | The build of the external code Phase 7 runs, and the driver that runs Pool's oblivious PRF inside a purchase. |
| [skandha/](skandha/) | The patches to the bundler skandha, and the Phase 3 run. |
| [frames/](frames/) | The patches to the EIP-8141 client, and the Phase 4 run. |
| [committee/](committee/) | The Phase 5 run: three committees under one key on both routes, expiry, and the read. |
| [ts/e2e-4337/](ts/e2e-4337/) | The ERC-4337 client of the Phase 3 run. |
| [vectors/](vectors/) | The JSON vectors every implementation plays, and the transactions of the runs. |
| [results/](results/) | Every measured number, with its commit, command and input. |
| [scripts/](scripts/) | The checks CI runs on every pull request, the frames payer's build, and its scan against EIP-8298. |

The plan, with its phases and checkpoints, the records of each decision, and
the dated log are on the branch [`plan`](../../tree/plan), which is never
merged into `main`.

## Properties

Each is argued on its own:

- **Privacy**: a fresh sender pays without being linked to whoever paid.
- **Censorship resistance**: a refusal to issue is public and costs the
  issuer, and an unpaid flood is bounded at the mempool.
- **Capture resistance**: a threshold of issuers rather than one paymaster
  that sees everything, and a payer any node recognises by its code rather
  than by a list someone keeps.
- **Security**: what a forger can take is bounded by one key's escrow and by
  a cap on each payer.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
