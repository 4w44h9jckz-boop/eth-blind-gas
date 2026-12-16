# 0025: Phase 7, a blind hash-based ticket explored, with private retrieval as the variable

Date: 2026-12-16. Status: approved by the owner.

1. **An exploration.** The owner asked how a blind hash-based signature,
   leanSPHINCS-shaped, could work if private retrieval is assumed, and how
   different private retrievals perform here. Phase 7 states the mechanism,
   argues it here and measures it. It changes nothing in `0x01`.
2. **The mechanism is stated in full, with its bound argued from first
   principles in `docs/spec/10-hash-ticket.md`.** Under the public rule, a
   claim stands here when it is argued here or rests on a public source, so
   the argument is written out and the parameters follow from it.
3. **A key is one FORS instance registered on chain.** $\chi$ already commits
   to the key, so the registered roots stop an issuer from showing different
   buyers different instances, and no hypertree is needed to certify the
   instance. The hashing is leanSPHINCS's, at `164608f`, so the check reuses
   a construction that is public and argued.
4. **Four retrievals, R1 to R4**, chosen because they differ where this
   setting is unusual: the secret table changes per key, a buyer needs one
   entry from each of $k$ tables, and the issuer must not learn which.
   - R1, the whole masked table sent, is the baseline.
   - R2 and R3 ask whether a PIR beats it when the masks are fresh for each
     purchase.
   - R4, a fixed masked table and an oblivious PRF, asks whether moving the
     freshness from the table to the masks lets a PIR's hint be reused.
5. **Single issuer, issuance off chain.** A shared instance would need its
   leaf hashes computed in a multi-party computation, and only the buyer can
   check an answer. Both are recorded as open, not built.
6. **The "would show it wrong" list was written with the plan**, before any
   code or measurement, and is not edited after a result.
