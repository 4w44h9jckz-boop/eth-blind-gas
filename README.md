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

**Phase 1: the ticket core, with vectors, for review at Checkpoint 1.** The
ticket format is built twice, in Rust on Commonware and in TypeScript on
`@noble/curves`, and both play the same vectors. The contracts come in
Phase 2. The mechanism has been built and run before, in parts, in the public
repositories listed in [`docs/sources.md`](docs/sources.md); this repository
brings it together under one ticket format for both routes, and rebuilds it
here.

To run the checks:

```bash
cargo test --workspace --release
```

```bash
cd ts/ticket && npm ci && npm test
```

## How to navigate

| Path | What it holds |
| --- | --- |
| [PLAN.md](PLAN.md) | The phased plan: what each phase delivers, when it is done, what would show it wrong, and the checkpoints. |
| [docs/spec/](docs/spec/) | The specification draft: the ticket, the schemes, issuance, the escrow, the two routes, mempool admission, and the threat model. |
| [docs/sources.md](docs/sources.md) | Where each piece was built before, at which commit, and under which licence. |
| [decisions/](decisions/) | Short numbered records of decisions and why they were taken. |
| [log/](log/) | Dated journal entries: what was done, what was learned, open questions. |
| [crates/](crates/) | The Rust implementation: the ticket core, the issuer, the wallet, and the crate that writes the vectors. |
| [ts/ticket/](ts/ticket/) | The TypeScript implementation. |
| [vectors/](vectors/) | The JSON vectors every implementation plays. |
| [results/](results/) | Every measured number, with its commit, command and input. |
| [scripts/](scripts/) | The checks CI runs on every pull request. |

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
