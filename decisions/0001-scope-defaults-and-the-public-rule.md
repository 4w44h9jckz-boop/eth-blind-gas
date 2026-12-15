# 0001: Scope, defaults, and the rule that this repository stands on its own

Date: 2026-12-15. Status: decided by the research owner, except items 9 and
10, which are proposals for Checkpoint 0.

## Context

Blind gas tickets had been built in parts, in several public repositories
(`docs/sources.md`):
- the frames route, with threshold blind BLS and an off-chain committee;
- admission rules, and a node that checks a ticket before simulating;
- end-to-end runs on a testnet.

An ERC-4337 route had also been designed and run on a local chain. It used an
on-chain issuer, an escrow and a credit of the remainder. The owner decided to
bring the work together here, under one format for both routes. This repository
starts with a specification and a plan, and code comes after Checkpoint 0.

## Decisions

1. **One standalone codebase here, specification first.** The earlier
   repositories stay as history. New ticket work happens here.
2. **This repository is public, and stands on its own.** It names no private
   repository or unpublished work, quotes none, and states no unpublished
   result. Anything it needs from such work is restated as mechanism, and
   measured here. `scripts/check-names.py` enforces the naming rule against a
   list held only as hashes.
3. **The scheme is not fixed. Threshold blind BLS is the default.** The format
   fixes the message, the binding, the spent rules, the registry, the escrow,
   the caps and an interface. The scheme comes from the registered key, from a
   list that wallets hold. Blind Schnorr is specified as a second entry and not
   built first (`docs/spec/02-schemes.md`).
4. **Every ticket names a one-time key $\kappa$**, which must sign the
   transaction it pays for, on both routes. The spent rule depends on the
   route:
   - frames: slot mode, spent by the protocol's nonce;
   - ERC-4337: key mode by default, spent by the paymaster's record, with slot
     mode for wallets that can wait.

   See `docs/spec/01-ticket.md`.
5. **The escrow's bookkeeping applies to both routes.** Each ticket costs
   $D + f$ at purchase, payers are capped at $K \cdot D$ and refilled from
   escrow, an unanswered request is refunded, and a bond burns on refusal
   (`docs/spec/03-issuance.md`, `docs/spec/04-escrow-and-caps.md`).
6. **ERC-4337 starts with a staked paymaster** that any ERC-7562 bundler can
   carry. A ticket check in skandha's ERC-4337 mempool follows
   (`docs/spec/07-admission.md`).
7. **The ERC-4337 route uses EntryPoint v0.8, on a local chain and Sepolia.**
   The frames route uses a local client with EIP-8141. Deploying to any public
   network is the owner's act, decided when it would happen.
8. **The ERC-4337 demonstration is a stealth address's first spend** through
   EIP-7702, with the remainder of $D$ credited to its deposit
   (`docs/spec/06-route-4337.md`, section 6).
9. **Proposed: answers are checked on chain.** One issuer contract per chain
   records purchases and checks each answer before it takes the buyer's money.
   This makes the purchases the one count every issuer reads, and makes a
   purchase a fair exchange. Answers off chain stay as the fallback, which
   Phase 2 prices.
10. **Proposed: target EntryPoint v0.9 instead of v0.8.** v0.9 is the latest
    release, ABI-compatible with v0.8. Its `paymasterSignature` lets $\kappa$
    sign `userOpHash` itself. This was found after decision 7 was taken, so it
    is put to the owner at Checkpoint 0.

## What the web check of 2026-12-15 changed

The current EIP-8141 draft differs from the one the earlier frames runs used:
- proof frames and `HASCLAIM` instead of signature entries;
- nonce keys reserved;
- `TXPARAM` renamed;
- `TIMESTAMP` banned in validation.

`docs/spec/05-route-frames.md` follows the current draft, and Phase 4 re-reads
it before starting. EIP-8141 is Scheduled for Inclusion in Hegota (EIP-8081).
A public proposal to give canonical privacy contracts a larger validation
budget is the natural home for the frames route's two limits.

## Alternatives considered

- **Fix one scheme.** Not taken. The owner chose a scheme-agile format, with
  threshold blind BLS as the default.
- **Keep two formats, one per route.** Not taken. Two formats would split the
  crowd in two, and double the code.
- **Move skandha into this repository.** Not taken. It is a whole node, so its
  ticket checks will import this repository's TypeScript package and play its
  vectors instead.
