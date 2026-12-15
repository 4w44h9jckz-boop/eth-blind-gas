# 0006: What $\kappa$ signs on EntryPoint v0.9.0

Date: 2026-12-15. Status: made in Phase 1, from the v0.9.0 source.

## Context

`decisions/0003` chose EntryPoint v0.9.0, with $\kappa$'s signature in its
`paymasterSignature`, which `userOpHash` leaves out. `docs/spec/06-route-4337.md`,
section 2, version 0, left the exact form to Phase 1's vectors.

## What the source says

At tag v0.9.0 (commit `b36a1ed52ae00da6f8a4c8d50181e2877e4fa410`),
`UserOperationLib.sol` hashes `paymasterAndData` this way when it ends with
`PAYMASTER_SIG_MAGIC`: the bytes before the signature, then the 8-byte magic.
The signature and its 2-byte length are left out, but the magic is not. So
the hash of an operation with a paymaster signature differs from the hash of
the same operation without one.

## Decision

- $\kappa$ signs the `userOpHash` of the operation as it will be sent, with
  the suffix in place. A wallet computes it with a placeholder signature,
  since neither the signature's bytes nor its length enter the hash, then
  puts the real signature in its place. `vectors/userop.json` is built this
  way, and both implementations check that the hash is the same with the
  placeholder and with the real signature.
- $\kappa$ signs the raw 32-byte hash, with no prefix, as 65 bytes
  `r || s || v` with $v$ in 27 or 28 and low $s$. This is the form the
  reference `SimpleAccount` checks for its owner, with OpenZeppelin's
  `ECDSA.recover`, so a paymaster can use the same library.
- For EIP-7702 operations the hash takes the delegate, and `initCode` from
  its 21st byte, in place of `keccak256(initCode)`, as `Eip7702Support.sol`
  does. The vectors take the delegate as an input.

## Why it matters

A wallet that computed the hash with no suffix, and appended $\kappa$'s
signature after, would produce a signature over a hash the EntryPoint never
computes. Every such operation would be refused at validation. The vectors
make the mistake impossible to miss.

## Alternatives considered

- **An EIP-191 prefixed signature.** It would differ from what the account
  itself signs, for no gain.
