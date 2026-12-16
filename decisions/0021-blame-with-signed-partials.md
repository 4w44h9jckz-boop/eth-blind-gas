# 0021: blame with signed partial answers

Date: 2026-12-16. Status: proposed here, for the owner to confirm at the
Phase 5 checkpoint.

1. **A member signs its partial with its Ed25519 identity key**, the key
   Commonware's key generation already names it by, so no new key is
   registered. The message is $\chi$, the purchase id (8 bytes), the request
   (128), the member's index (4) and its answer (128), under the namespace
   `ETH_BLIND_GAS_PARTIAL_V1`.
2. **Evidence is a signed answer that fails its pairing check against the
   member's public share.** Anyone holding the committee's public output can
   check it. A signature that does not verify blames no one, so a partial
   relabelled with another member's index proves nothing against either.
3. **Nothing on chain acts on it yet.** The issuer contract knows the
   committee's key, not its members. Slashing a member would need its public
   share and a bond registered with the key. Left open
   (`docs/spec/03-issuance.md`, section 6).
4. **The faulty member in the run** applies its share to a fixed other
   point instead of the request, every time. It is named in the run's
   configuration, so that every batch of the second committee carries blame
   and still goes through.
