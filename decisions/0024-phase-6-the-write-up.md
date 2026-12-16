# 0024: Phase 6 as the write-up, and one measurement for a note

Date: 2026-12-16. Status: proposed here, for the owner to confirm.

1. **No deployment.** The owner asked for the write-up only
   (`decisions/0011`). The Sepolia and Hegota deployments, and posting the
   notes, stay the owner's decisions; the write-up lists them.
2. **Two notes, both drafts.** The EIP-8141 note, written in Phase 4, is
   re-read against the draft of 2026-12-16. The ERC-7562 note is new: the
   ERC was right about precompiles and a bundler lagged it, so the note asks
   for a test rather than a rule there; the rule it asks for is a use-once
   key a paymaster can declare, from Phase 3's duplicates.
3. **One offline measurement.** Re-reading EIP-8141 showed its proof-frame
   rule under EIP-8298: no `SETCODEFROM` in a verifier's code, outside `PUSH`
   immediates. The Phase 4 note asks for recognition of a payer by its
   template, which would need the same condition, so the condition was
   measured against the payer's code before the note asked for it:
   `scripts/scan-setcodefrom.py`, committed before its run, at 100,000
   random keys with a fixed seed. 27.1% of keys put an `0xA7` in the terms.
   The payer is not changed: the note gives the two ways out, and the spec
   records the item as open.
