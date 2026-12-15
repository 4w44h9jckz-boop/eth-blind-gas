# 0017: the frames payer as built

Date: 2026-12-15. Status: proposed here, for the owner to confirm at the
Phase 4 checkpoint.

1. **The count is a post-op frame.** A `VERIFY` frame cannot write, so the
   payer requires its own `DEFAULT` frame as the transaction's last, with
   enough gas and not batched, and counts there. It counts only when it is
   last and names this payer's successful `pay` frame. The alternative, no
   count on this route, would leave the frames payer outside the breaker's
   count, which the spec relies on.
2. **The window is the expiry frame.** The payer requires EIP-8141's expiry
   frame with a deadline at most `end` $+ G$. The alternative was to leave
   the window to nodes and to the count; the expiry frame makes the chain
   enforce it, at 3,051 gas.
3. **`HASCLAIM(SECP256K1_VERIFIER, kappa, TXPARAM(0x08))`.** The spec said
   the claim's message was zero. In the draft, a zero proof-frame message
   resolves to the signature hash, but a zero `HASCLAIM` operand is the
   digest zero, so the payer passes the signature hash.
4. **Slot mode only, and no evidence route at this payer.** `unspentKey`
   answers zero, since the EVM cannot see whether a slot's nonce is spent.
   Evidence can still be shown at the key's ERC-4337 payer, against the
   redemptions of both.
5. **The wallet funds a fresh sender's account in the `pay` frame.** The
   payment `APPROVE` creates the account, and the draft charges that to the
   approving frame's state gas, 183,600 at 1,530 gas a byte.
6. **The contract-verifier build is not made.** The draft's text on contract
   verifiers had not settled.
