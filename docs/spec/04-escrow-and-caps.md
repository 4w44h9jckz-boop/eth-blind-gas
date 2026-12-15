# 04. Escrow and caps

## 1. Solvency is a public count

For each key, the issuer contract counts what has been issued and what has
been redeemed, and holds the escrow:

$$\mathrm{pot}_\chi \ge (\mathrm{issued}_\chi - \mathrm{redeemed}_\chi) \cdot D$$

Each accepted answer adds $D$ to $\mathrm{pot}_\chi$ and one to
$\mathrm{issued}_\chi$. Each refill of a payer moves value from the pot to the
payer. The issuers cannot withdraw from the pot. Their income is $f$ per
accepted answer.

The count is exact because issuance happens on chain. Anyone can check that
a key's issuers are solvent without trusting them.

## 2. Payers are capped and refilled

A payer holds at most $K$ tickets' worth, $K \cdot D$:
- for a frames ticket paymaster, as its balance;
- for an ERC-4337 ticket paymaster, as its EntryPoint deposit.

`topUp(payer)` is permissionless. It refills the payer from its key's pot up
to $K \cdot D$, at most once per block per payer.

$K$ bounds three things:
- **What a forger takes between refills.** Someone holding a forged or leaked
  key can drain at most $K \cdot D$ from each payer before anyone can react.
- **How many redemptions a payer funds at once.** This includes the pending
  transactions a node reserves against it.
- **How many redemptions per block a payer pays for.**

A large $K$ serves busy keys. A small $K$ bounds the loss. The two routes may
use different $K$s for one key.

## 3. The circuit breaker

The breaker is to stop refilling. If a payer has paid out more than the key
issued, which shows a forgery, or if the issuers declare their key
compromised, refills stop. Stopping writes nothing to any payer, so it
invalidates no transaction already pending. It only lets the payer run dry.
What is lost is bounded by $K \cdot D$ per payer, plus the pot if the
breaker never trips.

Every redemption is a payout, so a payer's redemptions are counted on chain.
The issuer contract MAY read them from the payers to trip the breaker by
itself. Phase 2 decides whether that read is worth its gas.

## 4. What one ticket pays

A ticket pays at most $D$ for the transaction that carries it:
- **Frames.** The payer requires the transaction's maximum cost to be at most
  $D$. What is unused goes back to the payer, as for any payer.
- **ERC-4337.** The paymaster requires `maxCost` at most $D$, and in `postOp`
  credits what is left of $D$ to the sender's own EntryPoint deposit, less a
  bound on the final cost (`06-route-4337.md`, section 4). So a large $D$
  costs the user only capital, not gas. The fresh account then pays for its
  later operations itself, with no ticket.

## 5. Open in this document

- **Tickets never spent.** At a key's `end` plus a refund window, the pot
  holds $D$ for each unspent ticket. Its holder cannot claim it back without
  showing the ticket. The options are:
  - a payout route that redeems a ticket to any address until a deadline;
  - letting the remainder roll into the issuers' reserve.

  The first keeps users whole. The second is simpler.
- **One pot or one per route.** Whether a key's pot is shared by its two
  payers, as proposed, or split per route.
