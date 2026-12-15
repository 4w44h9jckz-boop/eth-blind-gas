# Specification draft

Version 0, Phase 0, for review. Every byte layout here is a proposal until
Phase 1 fixes it with test vectors that three implementations agree on.

| Document | What it specifies |
| --- | --- |
| [`00-overview.md`](00-overview.md) | The actors, a ticket's life, what is fixed and what is left open, and what the design does not do. |
| [`01-ticket.md`](01-ticket.md) | The message a ticket signs, the one-time key it names, the two spent rules, and the encodings. |
| [`02-schemes.md`](02-schemes.md) | The scheme interface, the conditions a scheme must meet to be listed, threshold blind BLS as the default, and blind Schnorr as the second entry. |
| [`03-issuance.md`](03-issuance.md) | The issuer contract: key registration, purchase, checked answers, expiry, the bond, and the committee behind a key. |
| [`04-escrow-and-caps.md`](04-escrow-and-caps.md) | Solvency by a public count, payers capped and refilled from escrow, fees, the circuit breaker, tickets never spent, and one pot for both routes. |
| [`05-route-frames.md`](05-route-frames.md) | The EIP-8141 route: the ticket paymaster in `VERIFY`, and what EIP-8141's limits do to it. |
| [`06-route-4337.md`](06-route-4337.md) | The ERC-4337 route: the paymaster on EntryPoint v0.8, the credit of what is left, staking under ERC-7562, and the stealth EIP-7702 first spend. |
| [`07-admission.md`](07-admission.md) | What a mempool node checks before it simulates, on both routes. |
| [`08-threats.md`](08-threats.md) | Who the adversaries are, what each property rests on, what would show each wrong, and the known limits. |

Conventions:
- "MUST", "SHOULD" and "MAY" are used as in RFC 2119.
- $\Vert$ is byte concatenation, and integers are big-endian.
- $D$ is a key's denomination in wei, and $f$ its fee per ticket.
- $G$ is the issuer contract's grace period: a key's tickets can be spent
  until its `end` $+ G$.
- $\kappa$ is the one-time key a ticket names, written as its 20-byte
  Ethereum address.
