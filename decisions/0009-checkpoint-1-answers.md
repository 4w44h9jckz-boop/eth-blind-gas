# 0009: Checkpoint 1, the owner's answers

Date: 2026-12-15. Status: decided by the research owner.

## Context

Phase 1 ended at Checkpoint 1 with two questions (`log/2026-12-15.md`):
1. Should a wallet derive $r$ from its seed by default, for recovery, or draw
   it at random, for perfect blindness of each request (`decisions/0005`)?
2. `PLAN.md` named skandha's `claimticket.ts` as the TypeScript side's
   source, and `ts/ticket` was written from the specification instead
   (`decisions/0008`, item 3). Is that acceptable?

The owner answered: "derive r by default, independent TS is fine, open the
PR".

## Decisions

1. **A wallet derives $r$ from its seed by default**, as
   `docs/spec/01-ticket.md`, section 3.1, states. Blindness of a request then
   rests on the seed's secrecy and on SHA-256 as a pseudorandom function, as
   `decisions/0005` sets out. A wallet MAY still draw $r$ at random.
   `crates/ticket-wallet` and `ts/ticket` derive it.
2. **`ts/ticket` stays an independent implementation**, written from the
   specification. Nothing is copied from skandha. Phase 3 points skandha's
   ticket check at this package.
3. **The Phase 1 pull request is opened**, from `phase-1` into `plan`.
   Merging it is the owner's act.

## Consequence

Phase 2 starts once the owner approves Phase 1.

Note, 2026-12-15: item 3 is superseded by `decisions/0010`. The Phase 1 pull
request now targets `main`, and the branch `plan` is never merged.
