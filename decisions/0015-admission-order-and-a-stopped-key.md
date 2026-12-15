# 0015: the admission checks' order, and a stopped key

Date: 2026-12-15. Status: proposed here, for the owner to confirm at the
Phase 3 checkpoint.

1. **The checks run cheapest first: A-1, A-3, A-8, A-6, A-5, A-4, A-7, then
   A-2.** Version 2 of `docs/spec/07-admission.md` listed the rules but no
   order, so two nodes could give different errors for one transaction, and
   a node could run the pairing check on a ticket it would refuse for a
   number it already holds. The order puts the reads a node caches first,
   then comparisons, then one storage read, then the pairing check.
2. **A-3 no longer refuses a ticket because its key is stopped.** Version 1
   refused a key whose bond was spent (`ErrKeyUnbonded`). After Phase 2 the
   bond governs sales, not spends, so the code first became
   `ErrKeyStopped`, for a key whose breaker tripped or that was declared
   compromised. But a stopped key's payer still honours its tickets until it
   runs dry: stopping writes nothing to a payer
   (`docs/spec/04-escrow-and-caps.md`, section 3), and the payer cannot read
   the issuer during validation under ERC-7562. A node that refused them
   would turn away tickets the chain accepts, which is the second way the
   plan named to show Phase 3 wrong ("a valid ticket is refused"). It also
   protects no one: forged and honest tickets of a stopped key are
   indistinguishable, and A-7 bounds what is pending against the payer's
   deposit. This was found while building the profile, before any run used
   a stopped key; no result motivated it.
