# 0020: the issuer daemon as built

Date: 2026-12-16. Status: proposed here, for the owner to confirm at the
Phase 5 checkpoint.

1. **One process, a thread per member.** `ticket-issuerd` replays the
   committee's history into its members' shares and runs each member in a
   thread of its own. Only partial answers and their signatures pass between
   members and the coordinator, so the same split works across machines; the
   network between them is not built. Phase 5's claim is about issuance under
   one key across committees, not about the transport.
2. **Every partial is checked before any is combined.** The coordinator
   checks all the partials it gets, not the first quorum, so a wrong member
   is blamed even when the batch would have gone through without it. Then it
   combines a quorum of correct ones and checks the result against the key
   before posting. A request without a quorum of correct partials is left
   open and logged, and expires as any other.
3. **Batches by count or by wait.** A batch is posted once it holds
   `batch_max` answers or its oldest has waited `batch_wait`. Phase 5 runs
   16 and 2 seconds, so that a burst of 16 fills a batch and a lone purchase
   is answered within a few blocks.
4. **One daemon, several chains, one key.** The same public key is
   registered on the ERC-4337 chain and on the frames chain, and one daemon
   answers both. $\chi$ differs per chain (it includes the chain id and the
   issuer contract), the key does not.
5. **The run's terms are the run's.** $B$ = 20 blocks at a block a second,
   so that an expiry fits in the run; $b$ = 0.05 ether. The proposals of
   Phase 2 ($B$ = 300 blocks, $b$ = 0.03 ether) are unchanged; the daemon's
   measured speed is why $B$ stays (`docs/spec/03-issuance.md`, section 2).
6. **The poster's key comes from the environment** (`POSTER_KEY`), a local
   development key in the run, and is never logged. A policy refusal is a
   list of buyers in the configuration; it is logged as such and costs the
   committee its bond on expiry, as the spec says.
