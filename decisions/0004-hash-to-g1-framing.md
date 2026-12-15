# 0004: How $m$ is framed and tagged before hashing to G1

Date: 2026-12-15. Status: made in Phase 1, for the owner to review at
Checkpoint 1.

## Context

`docs/spec/02-schemes.md`, section 4.1, version 0, left open how the domain
tag `ETH_BLIND_GAS_TICKET_V1` and $m$ are put together before RFC 9380's hash
to G1, and proposed to do it as `commonware-cryptography` does for a
namespace.

## Decision

$H(m)$ hashes $\mathtt{0x17} \Vert \texttt{ETH\_BLIND\_GAS\_TICKET\_V1} \Vert m$
under the tag `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_`, where `0x17` is
the namespace's length as a varint. In `commonware-cryptography` 2026.11.0
this is `ops::hash_with_namespace::<MinSig>(MinSig::MESSAGE, namespace, m)`,
which `crates/ticket-core` calls.

## Why

- The issuers and the wallet then verify with Commonware unchanged, and the
  Rust $H(m)$ is Commonware's by construction, which Phase 1's "done when"
  asks for. A test in `crates/ticket-core/src/bls.rs` also checks it against
  blst's `hash_to_g1` called directly.
- The tag is the standard one of the IRTF CFRG's BLS signature draft's
  ([draft-irtf-cfrg-bls-signature-05](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/))
  proof-of-possession suite for signatures in G1, which other libraries
  already carry. `@noble/curves` needed nothing but the tag and the framed
  bytes.
- The namespace still separates this format's hashes from every other use of
  the same tag, because it is inside the hashed bytes, with its length in
  front.
- On chain, Phase 2's verifier hashes 24 more bytes than $m$. The first
  SHA-256 call of `expand_message_xmd` takes 64 zero bytes, the framed
  message, 3 bytes, and the 43-byte tag with its length byte. That is 241
  bytes in key mode against 217 without the prefix, both 4 blocks of SHA-256
  once padded, and 293 against 269 in slot mode, both 5 blocks. The SHA-256
  precompile charges 60 gas plus 12 per 32-byte word of input (Ethereum
  yellow paper, appendix E), so the prefix costs one more word: 12 gas.
  Phase 2 measures the whole hash.

## Alternatives considered

- **The namespace as the tag**, with $m$ hashed bare: what the version 0 text
  might be read as. It needs no framing, but is not what Commonware does, so
  the issuers would need a hashing path of their own.
- **A tag of this format's own that includes the version**, with $m$ bare.
  The same objection.
