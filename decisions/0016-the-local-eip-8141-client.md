# 0016: the local EIP-8141 client, and what the run changes about it

Date: 2026-12-15. Status: proposed here, for the owner to confirm at the
Phase 4 checkpoint.

1. **ethrex, branch `eip-8141-proof-frames` at `a696cc0d`.** It is the one
   public client found that runs proof frames. It differs from the draft of
   2026-12-11 in four ways (`frames/README.md` on the working branch): mode
   numbers, the verifier's address, the transaction hash, and `PROOFPARAM` in
   place of `HASCLAIM`. The first three are a profile field in
   `crates/ticket-frames` and skandha's surface profile, so the same code
   builds for the draft and for the client, and the payer is built for each.
   The fourth is a patch: the payer is written for `HASCLAIM`, as the draft
   has it, not for the client's older instruction.
2. **Three patches, kept here.** `HASCLAIM` and the default code as the draft
   has them; `ethrex_simulateFrameTransaction`, so that a mempool node can ask
   the client for a verdict on a prefix without inserting the transaction;
   and the index of the frame that reverted in a refusal, which made the
   payer's refusals legible. Nothing is pushed or posted to ethrex.
3. **Local settings, none of them on a public network.** The validation
   budget is 500,000 by the client's flag, as the spec planned; each valid
   transaction is also simulated under the draft's 100,000 to record that it
   is refused there. The block gas limit is 300 million, because the client
   prices state as EIP-8037 does and the issuer contract's deploy costs
   about 31 million. Forge's simulation does not know EIP-8037, so the setup
   takes the client's estimate (`--skip-simulation`).
