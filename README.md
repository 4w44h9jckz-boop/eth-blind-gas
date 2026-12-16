# eth-blind-gas

Blind gas tickets for Ethereum: prepaid, unlinkable payment for the gas of a
sender that holds no ether, on two routes.

- **Frames.** An EIP-8141 frame transaction whose payer is a ticket paymaster
  that checks the ticket in its `VERIFY` frame.
- **ERC-4337.** A `UserOperation` whose paymaster checks the ticket in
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

**Phase 6 of 6, the write-up: both routes built and run on local chains,
with a committee that hands its key on, and reads paid with tickets.**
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

Phase 6 is the write-up, [`docs/write-up.md`](docs/write-up.md), with notes
for the authors of EIP-8141 and ERC-7562 in [`docs/notes/`](docs/notes/). No
public deployment has been made; each is the research owner's decision. What
each phase measured, and what showed a claim wrong, is in
[`results/README.md`](results/README.md). The mechanism has been built
and run before, in parts, in the public repositories listed in
[`docs/sources.md`](docs/sources.md); this repository brings it together
under one ticket format for both routes, and rebuilds it here.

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

## How to navigate

| Path | What it holds |
| --- | --- |
| [docs/spec/](docs/spec/) | The specification draft: the ticket, the schemes, issuance, the escrow, the two routes, mempool admission, the threat model, and paid reads. |
| [docs/write-up.md](docs/write-up.md) | What was built, what was measured, what was shown wrong, and what is open. |
| [docs/notes/](docs/notes/) | Notes for the authors of EIP-8141 and ERC-7562, the standards the routes run on. |
| [docs/sources.md](docs/sources.md) | Where each piece was built before, at which commit, and under which licence. |
| [crates/](crates/) | The Rust implementation: the ticket core, the issuer and its daemon, the wallet, frame transactions, the admission reference, the read server, the tool the scripts call, and the crate that writes the vectors. |
| [ts/ticket/](ts/ticket/) | The TypeScript implementation. |
| [contracts/](contracts/) | The issuer contract, the ERC-4337 paymaster and the frames payer, with Foundry tests and the setup scripts of each phase. |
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

## Properties served

Separately, never summed:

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
