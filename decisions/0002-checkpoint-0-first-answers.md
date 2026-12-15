# 0002: Checkpoint 0, the first answers

Date: 2026-12-15. Status: items 1 to 4 decided by the research owner; item 3's
form, a constant of the issuer contract, and item 5's layout are proposals.
Questions 1, 6, 7 and 8 of Checkpoint 0 stay open.

## Context

`PLAN.md` put eight questions to the research owner at Checkpoint 0. The
owner answered: "1 clarify 2 just leave it there 3 shared 4 yes 5 patch 6
clarify 7 which better? 8 clarify", and added "also we can make a PLAN
branch".

## Decisions

1. **The escrow of a ticket never spent stays in the pot.** This is how "just
   leave it there" is read. At `end` plus the grace period, the pot still
   holds $D$ for each ticket never spent, and each payer still holds what it
   was last refilled with. No call moves either: they are not paid to the
   issuers, and there is no payout route.
   - The issuers gain nothing from a ticket that goes unspent, so they have no
     motive to make spending fail.
   - The value is out of circulation for good, as if burned. A wallet that
     keeps a stock of tickets loses whatever it has not spent by the end of
     the grace period. So a wallet SHOULD size its stock to what it expects to
     spend before then.
   - The solvency count of `docs/spec/04-escrow-and-caps.md` still holds, with
     room to spare.
   - The payout route stays under "Not scheduled" in `PLAN.md`.
2. **One pot per key, shared by both routes.** `topUp` refills either of a
   key's payers from the same pot. A ticket names its payer inside $m$, which
   is blinded at purchase, so a purchase does not reveal its route. A pot per
   route would make the buyer name the route when buying, and would split the
   key's crowd by route. A forgery on either route then draws on the one pot.
   $K \cdot D$ per payer and the circuit breaker still bound it.
3. **A grace period after a key's window.** A ticket can be bought from
   `start` until `end`, and spent from `start` until `end` $+ G$. A ticket
   bought just before `end` can then still be spent. Each ticket spent in the
   grace period sits in a smaller crowd.

   The proposal is that $G$ is a constant of the issuer contract, the same for
   every key it registers:
   - $\chi$ already fixes the issuer contract's address, and with it $G$, so
     its formula does not change;
   - keys with the same scheme and $D$ stay comparable, and none can be told
     apart by its grace period;
   - registration takes one parameter fewer.

   Phase 2 proposes $G$'s value.
4. **skandha is patched.** Its ticket checks import this repository's
   TypeScript package, `ts/ticket`, and play `vectors/`, as `PLAN.md`
   proposed. skandha stays a separate repository.
5. **A branch for the plan.** The plan, the specification and the decisions
   are revised on the branch `plan`, and reach `main` by pull request. Each
   phase is built on a branch of its own and reaches `main` by one pull
   request, as `CLAUDE.md` says. This is how the owner's "also we can make a
   PLAN branch" is read.

## Alternatives considered

- **For item 3, $G$ chosen per key at registration and put in $\chi$.** It
  would let a registrant tune $G$ to its market. It was not proposed, because
  two keys alike in all but $G$ could be told apart, and because each further
  parameter is one more way to split a crowd.
- **For item 1, a payout route that redeems a ticket to any address before a
  deadline**, which keeps users whole; or **rolling the remainder into the
  issuers' reserve**, which is simpler but pays the issuers for tickets that
  fail. The owner chose neither.

## Still open at Checkpoint 0

- 1: answers checked on chain, or off chain.
- 6: depending on kohaku-rs crates, or porting what is needed. kohaku-rs
  declares no licence at the commit read: no licence file, and no licence
  field in its Cargo manifests.
- 7: EntryPoint v0.8.0 or v0.9.0.
- 8: the frames ticket check as a contract verifier's claim in a proof frame.

Note, 2026-12-15: the owner confirmed item 1's reading, "leave escrow in pot
forever", and agreed with the proposals in items 3 and 5. Questions 1, 6, 7
and 8 are answered in `decisions/0003`.

Note, 2026-12-15: item 5 is superseded by `decisions/0010`. The branch `plan`
now holds only the plan, the decision records and the log, and is never
merged into `main`. The specification reaches `main` with the code.
