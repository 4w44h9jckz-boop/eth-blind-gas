# 04. Escrow and caps

## 1. Solvency is a public count

For each key, the issuer contract counts what has been issued and what has
been redeemed, and holds the key's escrow, its pot:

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
- **How fast a forger takes.** Someone who can forge tickets, with a leaked
  key or otherwise, can drain at most $K \cdot D$ from each payer per block, since refills come at
  most once a block. It does not bound the total, which is the pot
  (section 3).
- **How many redemptions a payer funds at once.** This includes the pending
  transactions a node reserves against it.
- **How many redemptions per block a payer pays for.**

A large $K$ serves busy keys. A small $K$ slows a forger. The two routes may
use different $K$s for one key. Phase 2 proposes $K$ = 4 for both, which
serves the bundler tests of Phase 3; a busy key sizes $K$ to its spends per
block (`results/phase-2/parameters.json`).

## 3. The circuit breaker

Tripping the breaker stops refills and sales. Stopping writes nothing to
any payer, so it invalidates no transaction already pending. It only lets
the payer run dry. The breaker trips in three ways:
- **By the count.** Each payer counts its redemptions, in both modes, in its
  own storage. The ERC-4337 payer counts during validation. The frames payer
  cannot, since a `VERIFY` frame cannot write, so it requires a post-op frame
  of its own as the transaction's last frame, and counts there
  (`05-route-frames.md`, section 2). `topUp` reads the counts of the key's
  payers, and trips the breaker instead of refilling when together they
  exceed $\mathrm{issued}_\chi$. Every redemption needs a valid ticket on a
  distinct message, so more redemptions than answers show that someone
  holding the key signed tickets nobody bought.
- **By evidence.** `proveForgery(payer, pays)` takes key-mode tickets that
  verify at the payer and are unspent there, with distinct $\kappa$s. Every
  ticket issued is either redeemed or unspent. If the tickets shown and
  the redemptions together outnumber $\mathrm{issued}_\chi$, a ticket was
  forged, and the breaker trips. The tickets shown stay unspent.
  Only the ERC-4337 payer takes key-mode tickets, so evidence is shown there.
  The redemptions it is weighed against are those of the key's payers on
  both routes.
- **By declaration.** The registrant declares the key compromised.

The first two burn the whole bond. A declaration does not, and does not shield
the bond from a forgery shown later.

**What the count alone does not stop.** Phase 2 set out to show that the count
bounds a forgery's loss to $K \cdot D$ per payer, and it does not
(`results/phase-2/forgery.json`). On the ERC-4337 route, each forged ticket
draws close to $D$ from the payer, its credit included, and the pot holds $D$
per ticket issued. Once the payer cannot cover an operation's `maxCost`, the
EntryPoint refuses the honest holders' operations before the paymaster runs,
so they are not counted. The count of redemptions passes the count issued
only once the pot is empty. With $K$ = 4 and $D$ = 0.01 ether, a forger
spending from fresh accounts and refilling once a block drew 92.5% of the
value issued under a key with 8 tickets bought, and 96.3% with 16, before the
count tripped. What a forger can take is the pot, at $K \cdot D$ per payer
per block.

**What the evidence adds.** When the pot runs dry under a forgery, honest
holders are left with tickets the payer cannot pay. Let $U$ be the tickets
issued and unspent, $X$ the forged ones redeemed, and $u$ the number of
unspent tickets one holder shows. Then the redemptions are
$\mathrm{issued}_\chi - U + X$, and the evidence trips the breaker when
$u > U - X$. Once the honest spends stop at a dry payer, $U$ is about $X$,
and one stranded ticket is enough. Before that, a holder of $u$ tickets trips
it $u$ forged spends before the count would. A forger can stay unseen only by
taking no more than the value of tickets that are never spent and never
shown, value which would otherwise stay in the pot for good (section 5).

**Why the bond burns.** With the bond returned after the window when nothing
went wrong (`03-issuance.md`, section 2), a forgery that is shown costs the
issuers their whole bond. A bond at least the size of the pot makes a forgery
cost at least what it can take. A wallet SHOULD check, before it buys, that
the key's bond covers its pot, and SHOULD show a forgery with its unspent
tickets when the payer can no longer pay them.

Burning rather than paying the bond to the stranded holders follows the
expiry rule (`03-issuance.md`, section 2), and leaves them unpaid. Whether a
shown forgery should instead move the bond to the holders it stranded is
open.

## 4. What one ticket pays

A ticket pays at most $D$ for the transaction that carries it:
- **Frames.** The payer requires the transaction's maximum cost to be at most
  $D$. What is unused goes back to the payer, as for any payer.
- **ERC-4337.** The paymaster requires `maxCost` at most $D$, and in `postOp`
  credits what is left of $D$ to the sender's own EntryPoint deposit, less a
  bound on the final cost (`06-route-4337.md`, section 4). A large $D$
  costs the user only capital, not gas. The fresh account then pays for its
  later operations itself, with no ticket. The final cost and the credit
  together are at most $D$, measured over 61 `postOp` gas limits
  (`results/phase-2/postop-overhead.json`).

## 5. Tickets never spent

At the end of a key's spending window, `end` $+ G$ (`01-ticket.md`,
section 1), the pot still holds $D$ for each ticket never spent, and each
payer still holds what it was last refilled with. Both stay where they are.
No call moves them: not to the issuers, and not to a payout.
- The issuers gain nothing from a ticket that goes unspent, so they have no
  motive to make spending fail.
- The value is out of circulation for good, as if burned. A wallet SHOULD
  size its stock of tickets to what it expects to spend before the window
  ends.
- `topUp` refuses after the window ends, since no payer can redeem then.

A payout route that redeems an unspent ticket to any address is not
planned.

## 6. One pot for both routes

A key has one pot, and `topUp` refills either of its payers from it. A
ticket names its payer inside $m$, which is blinded at purchase, so a
purchase does not reveal its route. A pot per route would make the buyer
name its route when buying, and so split the key's crowd by route.

A forgery on either route draws on the one pot. $K \cdot D$ per payer bounds
how fast it takes, and the circuit breaker stops refills for the whole key.

## 7. Open in this document

- $K$ per route for a busy key. It needs spends per block measured under
  real load, which the local runs of Phases 3 and 4 do not give.
- Whether a shown forgery moves the bond to the holders it stranded
  (section 3).
