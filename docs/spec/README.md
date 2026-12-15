# Specification draft

Version 3, Phase 3. The byte layouts of the message, $\chi$, the encodings,
the hash to G1, the wallet's derivation, batch verification and the ERC-4337
binding are fixed by the vectors in `vectors/`, which the Rust and TypeScript
implementations agree on and the contracts in `contracts/` play. The issuer
contract and the ERC-4337 paymaster are built and measured
(`results/phase-2/`). The ERC-4337 route runs through a bundler, skandha,
with the admission profile in front of its simulation, and the profile's
verdicts are fixed by `vectors/admission-4337.json` (`results/phase-3/`).
Everything else is still a proposal.

Changes from version 2:
- A-3 refuses only outside the window: a stopped key's tickets are admitted
  while its payer can pay, and `ErrKeyUnbonded` is gone (`07-admission.md`,
  section 1);
- the order of the admission checks (`07-admission.md`, section 1);
- the ERC-4337 profile as built: what a node reads, what it keeps, and its
  JSON-RPC errors (`07-admission.md`, section 3);
- skandha already simulates EntryPoint v0.9.0, so the v0.8 fallback is not
  built; its tracer's precompile list is what had to change
  (`06-route-4337.md`, sections 2.1 and 7);
- the duplicate attack and the stealth first spend, measured through skandha
  (`06-route-4337.md`, sections 5 and 6).

Changes from version 1 to version 2:
- the circuit breaker: the redemption count alone trips only once the pot is
  empty, so the breaker also trips on evidence of unspent tickets, either
  trip burns the whole bond, and a bond not burned returns after the window
  (`04-escrow-and-caps.md`, section 3; `03-issuance.md`, section 2);
- what $K$ bounds: the rate of a forgery, not its total
  (`04-escrow-and-caps.md`, section 2);
- the issuer contract's calls as built, with the requests passed again to
  `answer` (`03-issuance.md`, section 1);
- the proposals $B$ = 300 blocks, $b$ = 0.03 ether, $K$ = 4 and $G$ = one day
  (`03-issuance.md`, section 2; `01-ticket.md`, section 1);
- the paymaster's validation as built: the binding's signature-failure code,
  the count of redemptions in both modes, and `validAfter` = `start` $- 1$
  (`06-route-4337.md`, section 1);
- $h$ = 10,000 and the measured validation gas (`06-route-4337.md`,
  sections 3 and 4);
- the payer's salt and route bytes (`07-admission.md`, A-1).

Changes from version 0 to version 1:
- the exact hash to G1 (`02-schemes.md`, section 4.1);
- the wallet's derivation of $\kappa$, $r$ and $\rho$, and what deriving $r$
  costs (`01-ticket.md`, section 3.1);
- the form of $\kappa$'s signature and its refusal codes (`01-ticket.md`,
  section 5);
- the order of a point's refusal codes (`01-ticket.md`, section 6);
- the share numbering and the batch coefficients (`02-schemes.md`,
  section 4.1);
- the exact `userOpHash` that $\kappa$ signs (`06-route-4337.md`,
  section 2).

| Document | What it specifies |
| --- | --- |
| [`00-overview.md`](00-overview.md) | The actors, a ticket's life, what is fixed and what is left open, and what the design does not do. |
| [`01-ticket.md`](01-ticket.md) | The message a ticket signs, the one-time key it names, the two spent rules, and the encodings. |
| [`02-schemes.md`](02-schemes.md) | The scheme interface, the conditions a scheme must meet to be listed, threshold blind BLS as the default, and blind Schnorr as the second entry. |
| [`03-issuance.md`](03-issuance.md) | The issuer contract: key registration, purchase, checked answers, expiry, the bond, and the committee behind a key. |
| [`04-escrow-and-caps.md`](04-escrow-and-caps.md) | Solvency by a public count, payers capped and refilled from escrow, fees, the circuit breaker, tickets never spent, and one pot for both routes. |
| [`05-route-frames.md`](05-route-frames.md) | The EIP-8141 route: the ticket paymaster in `VERIFY`, and what EIP-8141's limits do to it. |
| [`06-route-4337.md`](06-route-4337.md) | The ERC-4337 route: the paymaster on EntryPoint v0.9, the credit of what is left, staking under ERC-7562, and the stealth EIP-7702 first spend. |
| [`07-admission.md`](07-admission.md) | What a mempool node checks before it simulates, on both routes. |
| [`08-threats.md`](08-threats.md) | Who the adversaries are, what each property rests on, what would show each wrong, and the known limits. |

Where this text says that a phase will do something, it refers to the plan:
`PLAN.md` on the branch `plan`, which is never merged into `main`. The
records of why each choice was made are in `decisions/` on that branch.

Conventions:
- "MUST", "SHOULD" and "MAY" are used as in RFC 2119.
- $\Vert$ is byte concatenation, and integers are big-endian.
- $D$ is a key's denomination in wei, and $f$ its fee per ticket.
- $G$ is the issuer contract's grace period: a key's tickets can be spent
  until its `end` $+ G$.
- $\kappa$ is the one-time key a ticket names, written as its 20-byte
  Ethereum address.
