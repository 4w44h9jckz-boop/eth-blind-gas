# 0005: Deriving $\kappa$, $r$ and $\rho$ from the seed

Date: 2026-12-15. Status: made in Phase 1. Whether $r$ is derived by default
is for the owner to confirm at Checkpoint 1.

## Context

`PLAN.md`, Phase 1, asks for "$\kappa$ and $r$ derived from a seed under paths
of their own". `docs/spec/01-ticket.md`, section 3, version 0, already said
$\kappa$ SHOULD be derived from the seed, so that a wallet restored from it
can spend its unspent tickets. `docs/spec/02-schemes.md`, section 2, lists a
scheme only if it is perfectly or statistically blind.

## Decision

A ticket's path is $\mathrm{seed} \Vert \chi \Vert P \Vert \mathrm{mode} \Vert
\mathrm{index}$, 93 bytes, with an 8-byte counter. $\kappa$'s secret key and
$r$ are RFC 9380 `hash_to_field` outputs of the path, with
`expand_message_xmd` on SHA-256 and $L = 48$, into secp256k1's order and
BLS12-381's scalar field, under the tags `ETH_BLIND_GAS_WALLET_V1_KAPPA` and
`ETH_BLIND_GAS_WALLET_V1_BLIND`. $\rho$ is 32 bytes of `expand_message_xmd`
under `ETH_BLIND_GAS_WALLET_V1_SALT`. `docs/spec/01-ticket.md`, section 3.1,
states it, and `vectors/tickets.json` fixes it.

## Why

- **A wallet restored from its seed loses nothing.** It recomputes each
  request it made, reads the answers from the issuer contract's log, unblinds
  them, and knows which of its tickets are spent. An answer that arrives
  after the wallet lost its state is not lost.
- **The path keeps keys apart.** $\chi$, the payer and the mode are in it, so
  no two tickets of one wallet share $\kappa$ or $r$, across keys, routes or
  modes, as long as the counter is not reused under one of them.
- **`hash_to_field` with 48 bytes** reduces with a bias below $2^{-128}$, and
  is what Commonware's `Scalar::map` already computes. One function serves
  all three outputs, with tags kept apart.

## What it costs

With $r$ drawn at random, a request carries no information about its message,
even to an issuer with unbounded computation. With $r$ derived, every blinding
factor of a wallet is fixed by its 256-bit seed. An issuer that searched all
seeds could recompute them and link each request to its ticket. The search is
$2^{256}$ evaluations of SHA-256, or about $2^{128}$ with Grover's algorithm.
So blindness then rests on the seed's secrecy and on SHA-256 as a
pseudorandom function, not on nothing. This is weaker than the "perfectly or
statistically blind" condition of `docs/spec/02-schemes.md`, section 2, which
is stated for the scheme and still holds of it. Deriving $\kappa$ already put
the same condition on the unlinkability of one wallet's spends to each other.

No issuer and no observer can tell which choice a wallet made, so it is the
wallet's alone. The specification therefore lets a wallet draw $r$ at random
and keep it until the answer arrives, at the price of a ticket lost if the
wallet loses its state while a request is open.

## Alternatives considered

- **$r$ random, $\kappa$ and $\rho$ derived.** Perfect blindness of the
  request, and an open request lost with the wallet's state. This is the
  alternative the owner may prefer as the default.
- **$r$ random and written, encrypted, to a backup.** It moves the condition
  to the encryption, and adds a place to lose.
- **BIP-32 paths.** They would put $\kappa$ in a wallet's usual key tree, but
  not $r$, which is not a secp256k1 key, and they bring nothing the hash to
  field does not.
