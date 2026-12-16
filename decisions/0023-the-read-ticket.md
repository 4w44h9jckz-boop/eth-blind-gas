# 0023: the read ticket, and the read

Date: 2026-12-16. Status: proposed here, for the owner to confirm at the
Phase 5 checkpoint.

1. **A read ticket is a key-mode ticket of the one format, with the read
   server as its payer field.** exp-frames experiment 37 used a message and a
   namespace of its own for reads. Here nothing but $P$, which the issuers
   never see, separates a read ticket from a gas ticket, so the two are one
   family under one hash to G1 and one key, and their purchases are the same
   call. A payer refuses a ticket naming a server, and a server one naming a
   payer, because each rebuilds $m$ with its own address.
2. **$\kappa$ signs the read**: `keccak256("ETH_BLIND_GAS_READ_V1" || S ||
   keccak256(query))`, so a read intercepted on its way cannot have its
   ticket spent on another query.
3. **The server checks cheapest first** (bytes, mode, spent record,
   binding, pairing) and records only $\kappa$. It does not check the key's
   window yet.
4. **SimplePIR, written afresh,** with the paper's LWE parameters
   ($n$ = 1024, $q = 2^{32}$, width 6.4) and $p$ = 256, one byte an entry. The
   table hashes accounts into columns with a salt, so a reader finds its
   column from its address. kohaku-rs's `crates/ticket-read` has no licence,
   so nothing is taken from it beyond the published mechanism.
5. **The crowd is tested as Phase 1 tested blindness:** the same family of
   statistical tests and threshold, on requests for read tickets against
   requests for gas tickets, each from a wallet seed of its own; and the
   purchases' shapes compared on chain.
6. **The server's payment is left open.** A read ticket's $D$ stays in the
   pot. exp-e2e-frames experiment 16 is the public design to start from for
   a fair settlement; a plain read payer would pay for reads not delivered
   (`docs/spec/09-reads.md`, section 5).
