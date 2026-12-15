# 05. The frames route (EIP-8141)

This document follows EIP-8141 as read on 2026-12-15: status Draft, last
changed 2026-12-11. EIP-8081 lists it as Scheduled for Inclusion in Hegota.
The draft changed during the last quarter of 2026: proof frames replaced
signature entries, nonce keys became reserved, and `TXPARAM` was renamed. The
earlier public runs listed in `docs/sources.md` used an older draft. So
Phase 4 retargets the payer at the current text, and re-reads it before
starting.

## 1. The payer

A frames ticket paymaster becomes a frame transaction's payer by calling
`APPROVE` with payment scope in a `VERIFY` frame of the validation prefix. The
frame's data is the ticket's `pay` bytes (`01-ticket.md`, section 5). The
binding signature is a proof frame of its own. Tickets on this route are in
slot mode: $m$ names the sender and its nonce.

In its `VERIFY` frame the payer:
1. reads the sender and the nonce with `TXPARAM` (`SENDER`, `NONCE`), and
   rebuilds $m$ from them, its own $\chi$, its own address, and the carried
   $\kappa$ and $\rho$;
2. refuses unless the transaction's `MAX_FEE`, the most it can cost, is at
   most $D$;
3. runs `verify` for its key's scheme. With the default scheme that means
   hashing $m$ to G1 and one pairing check;
4. refuses unless `HASCLAIM` reports a proof frame with the claim
   $(\mathrm{verifier}, \kappa, 0)$. Here the verifier is EIP-8141's
   secp256k1 verifier (`SECP256K1_VERIFIER`, a provisional devnet address).
   The zero message stands for the transaction's canonical signature hash.
   Proof frames come before every other frame and are verified first. The
   signature hash covers the nonce, the sender, every frame's mode, target,
   limits, value and data, and the fees. So a transaction that differs in any
   of those is not paid for;
5. approves payment.

A `VERIFY` frame runs as a static call. Under the public mempool's rules,
`SLOAD` may read only the sender's storage, and `SSTORE`, `BALANCE`,
`SELFBALANCE`, `TIMESTAMP` and `NUMBER` are banned. The payer needs none of
them. It reads its key and $\chi$ from its own code, which is a fixed template
followed by its key and $\chi$. The issuer contract deploys it at an address
that follows from $\chi$, so a node recognises it with no list
(`07-admission.md`, A-1). The protocol's nonce is the spent mark: a slot is
consumed once, so the ticket is too.

EIP-8141 now lets a contract verifier assert its own claims in a proof frame,
in a pure context. The ticket check could become such a claim: a ticket
verifier proves $(\mathrm{verifier}, \chi, H(m))$, and the payer only asks
`HASCLAIM`. This would separate checking from paying. It would not lower the
cost, because proof frames count toward `MAX_VERIFY_GAS`. The relevant commits
of 2026-12-09 were partly reverted pending review. So the payer checks the
ticket itself, as above. Phase 4 adds the claim as a second build if the text
has settled by then (`decisions/0003`).

## 2. What EIP-8141's limits do to it

The current draft's mempool constants are:
- `MAX_VERIFY_GAS` = 100,000, "including its proof frames";
- `MAX_VERIFY_STATE_GAS` = 500,000;
- `MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER` = 1.

Its mempool policy "removes staking and reputation entirely".

- **The check exceeds `MAX_VERIFY_GAS`.** It measured 122,006 gas on the
  Hegota testnet (exp-frames experiment 36), whose node flag allowed 500,000.
  The pairing check alone is 102,900 at EIP-2537's prices. Under the EIP's own
  value, no conforming public mempool carries a ticket-paid frame transaction.
- **A non-canonical paymaster sponsors one pending transaction at a time.**
  The canonical paymaster is exempt. It is recognised by its runtime code, and
  a node reserves each pending transaction's maximum cost against its balance.
  As the draft describes it, the canonical paymaster approves only a `pay`
  frame with empty data, so it cannot carry a ticket.

Both limits have the same remedy, and a public proposal already makes it for
privacy pools. "Frame Transactions and the Three Gates to Privacy" (Nero_eth,
ethresear.ch, 2026-04-16) proposes to "extend the canonical-contract exception
to privacy pools", recognised by code hash, and to "allow e.g. ~400k for
canonical-contract frames", with their number capped in the mempool. A ticket
paymaster fits the same exception better than a pool does:
- its template is fixed and recognisable by code;
- it reads no storage at all;
- a node can reserve each pending transaction's $D$ against its balance, as
  for the canonical paymaster.

The note for EIP-8141's authors, from Phase 4, asks for a canonical ticket
paymaster template under that exception. It asks for a validation budget that
fits one pairing check plus hashing to G1, and a pending count bounded by
reservation rather than fixed at one.

## 3. The mempool

A node that admits frame transactions checks the ticket before it simulates
the validation prefix (`07-admission.md`). The claim-gated admission rules of
exp-mempool-l2s (`docs/sources.md`) are the starting point. Phase 4 ports them
to this format and to the current draft, and skandha's frame pool implements
them.

## 4. Where it runs

- a local execution client with the current EIP-8141 draft, and its validation
  budget raised as a node flag;
- the public Hegota testnet, when it is up, if the research owner says so;
- never mainnet before Hegota.

## 5. Open in this document

- How the payer enforces the key's spending window. `TIMESTAMP` is banned in
  validation except inside EIP-8141's canonical expiry verifier
  (`01-ticket.md`, section 7).
- Whether a key-mode ticket can ever run on this route. It would need a payer
  that writes a spent record in `VERIFY`, which the public mempool forbids.
