# Specification draft

Version 7, Phase 8. The byte layouts of the message, $\chi$, the encodings,
the hash to G1, the wallet's derivation, batch verification and the ERC-4337
binding are fixed by the vectors in `vectors/`, which the Rust and TypeScript
implementations agree on and the contracts in `contracts/` play. The issuer
contract and the ERC-4337 paymaster are built and measured
(`results/phase-2/`). The ERC-4337 route runs through a bundler, skandha,
with the admission profile in front of its simulation, and the profile's
verdicts are fixed by `vectors/admission-4337.json` (`results/phase-3/`).
The frames route runs on a local EIP-8141 chain through two skandha nodes
with the frames profile, and the run's transactions are kept as fixtures in
`vectors/frames-run.json` (`results/phase-4/`). A committee's daemon answers
for one key on both routes across two reshares, and a read server takes
tickets under the same key; the run's tickets and evidence are kept in
`vectors/phase5-run.json` (`results/phase-5/`). Phase 7 explored a ticket
checked by hashing alone, scheme `0x05`: its check is fixed by
`vectors/fors.json` and measured on the ERC-4337 route with the private
retrievals that issue it (`results/phase-7/`), and it is not listable.
Phase 8 ran its R4 under Sylvanite's verifiable oblivious PRF at three new
parameter sets, and added to every key generation and reshare a count of
the shares the public logs could expose, with a refusal
(`results/phase-8/`). Everything else is still a proposal.

Changes from version 6 to version 7:
- R4 with Sylvanite in Pool's place, its suite B192 at three sets with
  $k = 31$ and V192 at Phase 7's six, measured, spent on anvil, its
  issuer's view and altered answers tested; condition 2 restated for it and
  put to the owner (`10-hash-ticket.md`, sections 4 to 7);
- the reveal count and the refusal: a round in which the public logs could
  expose a share is not finalized, and three refusals in a row call for a
  fresh key (`03-issuance.md`, section 3.4); the harness that played the
  attack, and the threat's row and known limit updated (`08-threats.md`).

Changes from version 5 to version 6:
- scheme `0x05`, a FORS instance whose leaves the buyer fetches by a private
  retrieval: the key, the digest, the check, the bound, four retrievals
  compared, and why it is not listable (`10-hash-ticket.md`;
  `02-schemes.md`, section 4.4);
- a survey of blind and threshold post-quantum signatures as they stand
  (`docs/notes/pq-blind-signatures.md`);
- from Phase 6, one open item: the frames payer's terms under EIP-8298's
  scan for `SETCODEFROM` (`05-route-frames.md`, section 7).

Corrections within version 6, 2026-12-23:
- a threat and a known limit: revealed dealings that carry across reshares,
  which need some honest issuers' acknowledgements to arrive late, or a
  share leaked some other way (`08-threats.md`);
- why R4 by table is not statistically blind: the bound on single-server
  PIR does not reach it, and its blindness is the oblivious PRF's alone
  (`10-hash-ticket.md`, section 7);
- what Pool rests on: its transfers hide the buyer's input, and LWR keeps
  the issuer's key (`10-hash-ticket.md`, section 5).

Additions within version 6, 2026-12-23, from notes of
`anthropics/crypto-notes` at commit `a9d52cd` (`docs/sources.md`):
- what the committee's unforgeability rests on, and what no proof covers
  yet (`08-threats.md`, section 3);
- an erasure trigger for an old committee, in the form that fits a blind
  key (`03-issuance.md`, section 3.3);
- keccak256 as a random oracle to quantum queries (`10-hash-ticket.md`,
  section 4), and the exact assumption behind R4's PRF (section 5);
- a direction for `0x04` (`02-schemes.md`, section 4.3);
- committees for the generic post-quantum route, and Sylvanite, in the
  survey (`docs/notes/pq-blind-signatures.md`, sections 3.5 and 9).

Changes from version 4 to version 5:
- the committee's daemon, which answers in order and in batches
  (`03-issuance.md`, section 3.1);
- blame with evidence: a member signs its partial answer, and a signed wrong
  answer is checkable by anyone (`03-issuance.md`, section 3.2);
- resharing measured, and old shares shown to still sign, on chain
  (`03-issuance.md`, section 3.3);
- $B$ revisited against the daemon's speed, and kept (`03-issuance.md`,
  section 2);
- reads paid with a ticket of the same format under the same key, and the
  server's checks (`09-reads.md`);
- the adversaries and known limits these add (`08-threats.md`).

Changes from version 3 to version 4:
- the frames route as built: the transaction's seven frames, the payer's
  checks in order, `HASCLAIM` with `TXPARAM(0x08)` rather than a zero
  message, the spending window enforced by the expiry frame, and the count
  kept in a post-op frame (`05-route-frames.md`, sections 1 and 2;
  `04-escrow-and-caps.md`, section 3; `01-ticket.md`, section 7);
- what the frames check costs, and the state gas a fresh sender's account
  costs the `pay` frame (`05-route-frames.md`, section 3);
- A-9, the shape the payer requires, checked before the ticket on both
  routes, so that a transaction refused for its shape costs no ticket
  (`07-admission.md`, section 1);
- the frames profile as built, with A-8 and A-5 empty on that route
  (`07-admission.md`, section 2);
- the note for EIP-8141's authors (`docs/notes/eip-8141.md`).

Changes from version 2 to version 3:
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
  (`03-issuance.md`, section 2; `04-escrow-and-caps.md`, section 2;
  `01-ticket.md`, section 1);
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
| [`00-overview.md`](00-overview.md) | The problem and the public work near it, the actors, a ticket's life, what is fixed and what is left open, and what the design does not do. |
| [`01-ticket.md`](01-ticket.md) | The key a ticket is issued under and its identifier $\chi$, the message a ticket signs, the one-time key it names and the wallet's derivation of a ticket's secrets, the two spent rules, what a transaction carries, and the encodings. |
| [`02-schemes.md`](02-schemes.md) | The scheme interface, the conditions a scheme must meet to be listed, who holds which list, threshold blind BLS as the default, blind Schnorr as the second entry, and the entries reserved or explored. |
| [`03-issuance.md`](03-issuance.md) | The issuer contract: key registration, purchase, checked answers, expiry and the bond; the committee behind a key, its daemon, blame with evidence and resharing; what issuance reveals, and the alternatives considered. |
| [`04-escrow-and-caps.md`](04-escrow-and-caps.md) | Solvency by a public count, payers capped and refilled from escrow, the circuit breaker, what one ticket pays, tickets never spent, and one pot for both routes. |
| [`05-route-frames.md`](05-route-frames.md) | The EIP-8141 route: the transaction's seven frames, the ticket paymaster in `VERIFY`, what it costs, and what EIP-8141's limits do to it. |
| [`06-route-4337.md`](06-route-4337.md) | The ERC-4337 route: the paymaster on EntryPoint v0.9 and its binding to `userOpHash`, staking under ERC-7562, the credit of what is left of $D$, duplicates in the mempool, and the stealth EIP-7702 first spend. |
| [`07-admission.md`](07-admission.md) | What a mempool node checks before it simulates, on both routes: the rules, the frames and ERC-4337 profiles as built, their vectors, and their errors. |
| [`08-threats.md`](08-threats.md) | Who the adversaries are, what each property rests on, what would show each wrong, and the known limits. |
| [`09-reads.md`](09-reads.md) | A private read paid with a ticket: the read ticket, the server's checks, the PIR scheme, the crowd it shares with gas tickets, the open question of how the server is paid, and what Phase 5 measured. |
| [`10-hash-ticket.md`](10-hash-ticket.md) | Scheme `0x05`, explored in Phase 7: a FORS instance whose leaves the buyer fetches by a private retrieval, checked by hashing alone; its bound, the retrievals compared, and what it lacks to be listed. |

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
