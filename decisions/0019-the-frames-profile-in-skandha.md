# 0019: the frames profile in skandha's frame pool

Date: 2026-12-15. Status: proposed here, for the owner to confirm at the
Phase 4 checkpoint.

1. **A surface profile for proof frames.** skandha's frame pool was written
   against an older envelope of signature entries. Patch 0003 adds a `proof`
   envelope: proof frames become the pool's signatures, the signature hash
   substitutes each proof's data as the draft does, an empty nonce-key list
   reads as the account nonce, and `max_fee`, a budget in wei, becomes a
   price for the pool's model by dividing by its gas. The pool's own rules
   then run as they did.
2. **A-8 and A-5 are empty on frames.** The draft's mempool "removes staking
   and reputation entirely", and the frames payer takes slot-mode tickets
   only. The spec's earlier plan to read a stake clause beside the bond is
   dropped: the bond governs sales, not spends (`decisions/0015`).
3. **The ticket check runs after the pool's static checks and before the
   client is asked.** A refusal asks no client. A client's refusal after the
   profile passed records the ticket until `end` $+ G$ (A-6); an admission
   records it as pending (A-4). The draft's one pending transaction per
   non-canonical paymaster still applies after the profile.
4. **No Rust reference for the frames profile yet.** Its fixtures are the
   run's own transactions, with the view node A's profile read and its
   verdict, which skandha's test replays offline. A hand-written vector set,
   as for ERC-4337, is left for later.
