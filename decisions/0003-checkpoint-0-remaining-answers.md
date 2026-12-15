# 0003: Checkpoint 0, the remaining answers

Date: 2026-12-15. Status: decided by the research owner.

## Context

`decisions/0002` recorded the answers to questions 2 to 5 of Checkpoint 0
and left 1, 6, 7 and 8 open. The research owner was given an explanation of
each, with a suggestion. The owner was also asked whether "just leave it
there" meant that the escrow of an unspent ticket stays in the pot for good.

The owner answered: "agree with all suggestions, leave escrow in pot
forever".

## Decisions

1. **Answers are checked on chain** (question 1), as
   `docs/spec/03-issuance.md` specifies. Phase 2 prices two alternatives
   beside it:
   - answers sent to the buyer off chain;
   - answers posted unchecked, which anyone can show wrong on chain with the
     pairing check.
2. **Nothing is copied from kohaku-rs, and Phase 1 does not depend on it**
   (question 6).
   - kohaku-rs declares no licence at the commit read: no licence file, and
     no licence field in its Cargo manifests. So its code may not be reused.
     What this repository needs from it is written afresh from this
     specification, and kohaku-rs is read for the mechanism only.
   - Phase 1 stands on `commonware-cryptography`.
   - Whether Phase 4 depends on kohaku-rs crates for the frames transaction
     types is decided before Phase 4, and only if kohaku-rs has a licence by
     then.
   - The other sources are licensed. exp-frames, exp-mempool-l2s and
     exp-e2e-frames are under Apache-2.0, as this repository is, and skandha
     under MIT. Code taken from them keeps its notice.
3. **EntryPoint v0.9.0 only** (question 7).
   - $\kappa$ signs `userOpHash`, and its signature goes in
     `paymasterSignature`, which `userOpHash` leaves out. The binding is then
     exactly what the account signs, with no digest of this repository's own
     to get right.
   - The v0.8 digest stays in `docs/spec/06-route-4337.md` as a fallback. It
     is built only if adding EntryPoint v0.9 to skandha turns out heavy in
     Phase 3.
   - skandha has EntryPoint code for v0.7 and v0.8 only at `0ebb0c1`
     (`packages/executor/src/services/EntryPointService/versions/`). So
     Phase 3 adds v0.9 there, as a patch (`decisions/0002`, item 4).
   - Whether v0.9.0 is deployed on Sepolia is checked before Phase 6.
4. **The frames payer checks the ticket itself first** (question 8). Phase 4
   adds a second build if EIP-8141's text on contract verifiers has settled
   by then. In it, a ticket verifier asserts the ticket as a claim in a proof
   frame, and the payer asks `HASCLAIM`.
   - The second build would separate checking from paying, and give nodes one
     verifier to recognise.
   - It saves no gas, because proof frames count toward `MAX_VERIFY_GAS`.
5. **The escrow of an unspent ticket stays in the pot forever**, as
   `decisions/0002`, item 1, read it.
6. **The proposals of `decisions/0002` are taken as agreed.** These are $G$
   as a constant of the issuer contract, and the branch `plan`. The owner's
   "agree with all suggestions" is read as covering them, since they were
   put in the same message.

## Alternatives considered

- **For 1:** answers off chain by default, which saves the check but loses
  the refund and the burn of the bond. Or answers posted unchecked with a
  challenge, which keeps both.
- **For 6:** a Cargo dependency on kohaku-rs at a pinned commit.
- **For 7:** v0.8.0 with the digest, which skandha supports today. Or building
  for both.
- **For 8:** the claim design from the start.

## Consequence

All eight questions of Checkpoint 0 are answered. Phase 1 starts when the
owner approves the specification and the plan.
