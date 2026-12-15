# 0007: Batch verification coefficients drawn from the batch

Date: 2026-12-15. Status: made in Phase 1.

## Context

`docs/spec/02-schemes.md`, section 4.1, and `docs/spec/03-issuance.md`
check many tickets or answers under one key in one pairing check, weighted
by 128-bit coefficients, and find a bad one by bisection. Version 0 said the
issuer contract derives them by hashing the batch, and left the form open.

## Decision

$\mathrm{seed} = \mathrm{keccak256}(\texttt{ETH\_BLIND\_GAS\_BATCH\_V1} \Vert
\mathrm{pk} \Vert \mathrm{item}_0 \Vert \dots)$, with an item $m \Vert
\sigma$ for a ticket and $B \Vert S$ for an answer. $c_i$ is the first 16
bytes of $\mathrm{keccak256}(\mathrm{seed} \Vert i)$, with $i$ as 4 bytes,
and a zero replaced by one. Bisection keeps each item's coefficient.

## Why

- **The same on chain and off.** A contract has no randomness to draw from,
  and keccak256 is cheap there. A node gets the same coefficients, and the
  vectors fix every step, so two implementations agree on which items fail.
- **Fixed before the coefficients are known.** Every item enters the seed, so
  a submitter must choose its items first. A bad batch passes only if the
  errors cancel under coefficients it could not choose: with one bad item
  never, since a nonzero coefficient below the group order cannot cancel it,
  and with two or more with probability about $2^{-128}$ per batch tried.
- **Nonzero.** Replacing a zero by one costs nothing measurable and keeps the
  one-bad-item case exact.
- `vectors/batch.json` includes two tickets with their signatures swapped,
  which an unweighted sum accepts and this check refuses.

## Alternatives considered

- **Random coefficients drawn by the node.** Sound off chain, impossible on
  chain, and not reproducible as vectors.
- **Coefficients from a block hash.** A proposer could grind it.
- **Length prefixes on items.** $m$'s length is fixed by its mode byte, and a
  batch is under one key, so the concatenation is not ambiguous in practice.
  Ambiguity would not help a submitter anyway, since the items are still
  fixed before the hash is known.
