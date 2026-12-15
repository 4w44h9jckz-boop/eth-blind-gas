# 0012: A forgery is stopped by evidence and deterred by the bond

Date: 2026-12-15. Status: proposed here, after a Phase 2 result showed the
specification's breaker wrong; for the owner to confirm.

## Context

`docs/spec/08-threats.md`, version 1, said that $t$ colluding issuers who mint
tickets for themselves are stopped by the circuit breaker, and that the loss
is bounded by $K \cdot D$ per payer between refills. `docs/spec/04-escrow-and-caps.md`
let the issuer contract trip the breaker when the payers' redemptions
outnumber the tickets issued.

Phase 2 built that breaker, as a read of the payers' counts in `topUp`, and
measured a forgery against it (`results/phase-2/forgery.json`, on
`claude/amazing-turing-v0iugy`). It trips only once the pot is empty:
- each forged ticket draws close to $D$ from the payer, its credit included,
  and the pot holds $D$ per ticket issued;
- once the payer cannot cover an operation's `maxCost`, the EntryPoint
  refuses the honest holders' operations (`AA31`) before the paymaster runs,
  so they are not counted;
- with $K$ = 4 and $D$ = 0.01 ether, the forger drew 92.5% of the value
  issued with 8 tickets bought and 96.3% with 16, before the count tripped.

That is "an attack is accepted", one of the ways the plan's Phase 2 named to
show it wrong. It is reported as such, in `results/README.md` and in the
specification.

Two further faults showed up while writing the remedy: the bond was never
returned, so burning it cost the registrant nothing more than keeping it;
and the count's trip burned nothing, so a forger could call `topUp` to trip
the breaker itself.

## Decision

1. **Evidence trips the breaker.** `proveForgery(payer, pays)` takes key-mode
   tickets that verify at the payer, are unspent there, and have distinct
   $\kappa$s. Every ticket issued is either redeemed or unspent, so if the
   tickets shown and the redemptions outnumber the tickets issued, one was
   forged. Once the honest spends stop at a dry payer, one stranded ticket is
   enough evidence (`docs/spec/04-escrow-and-caps.md`, section 3).
2. **Either trip burns the whole bond,** the count's and the evidence's. A
   declaration of compromise does not burn it, and does not shield it from a
   forgery shown later.
3. **A bond not burned returns to the registrant,** by `withdrawBond`, after
   `end` $+ G$ and a hold of seven days, once no request under the key is
   open. The hold leaves time to show a forgery with tickets left unspent at
   the end of the window. A key counts its open requests for this.
4. **$K$ bounds the rate of a forgery,** $K \cdot D$ per payer per block, not
   its total, which is the pot. The specification says so.
5. **A wallet SHOULD check that a key's bond covers its pot before buying,**
   and SHOULD show a forgery with its unspent tickets when the payer can no
   longer pay them. Whether the contract enforces the first is left to
   Phase 5.

## Why

A forger holding the key makes tickets no one can tell from honest ones, so
nothing on chain can refuse them one by one; only the value they can reach
bounds them, and that is the pot. What is left is to make a forgery visible
and costly. The evidence makes it visible as soon as an honest holder is
stranded, and the bond, returned otherwise, makes it cost the issuers what
they put up.

## Alternatives considered

- **Dropping the credit**, so that a forged ticket draws only its gas. A
  forger who also bundles is paid the operation's whole cost by the
  EntryPoint, at a fee per gas it chose, while it pays the chain's fee for
  the bundle. So it can still turn each forged ticket into most of $D$. This
  is argued from the EntryPoint's accounting, not measured.
- **An allowance written to the payer at each refill,** so that validation
  refuses past the tickets issued. Forged tickets still displace honest
  ones up to that allowance, so the loss is the same.
- **Reading the pot or the issued count in validation.** ERC-7562 forbids a
  paymaster to read another contract's storage in validation.
- **Paying the bond to the stranded holders.** It would compensate them, but
  it breaks the rule that a burn is never paid to a party who can provoke
  it, which the expiry rule rests on (`docs/spec/03-issuance.md`,
  section 2). Left open in the specification.
- **A longer or shorter hold.** Seven days is a proposal; the window's end is
  public, and the hold only needs to outlast a holder noticing a dry payer.
