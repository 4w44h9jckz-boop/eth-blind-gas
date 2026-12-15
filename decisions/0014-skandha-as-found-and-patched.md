# 0014: skandha as found, and how it is patched

Date: 2026-12-15. Status: proposed here, for the owner to confirm at the
Phase 3 checkpoint.

## What was found

1. **skandha already simulates EntryPoint v0.9.0.** The plan's Phase 3 and
   `docs/spec/06-route-4337.md` (version 2), section 7, said skandha has
   EntryPoint code for v0.7 and v0.8 at the commit read, so Phase 3 would add
   v0.9. That was wrong. The code skandha names v0.8 is v0.9.0:
   `EntryPointSimulations` compiled from eth-infinitism/account-abstraction
   at tag `v0.9.0` with that repository's settings, its metadata removed,
   appears byte for byte in skandha's artifact, which also holds v0.9.0's
   paymaster-signature magic and `getCurrentUserOpHash()`. No v0.9 patch is
   written, and the v0.8 fallback of `docs/spec/06-route-4337.md`, section
   2.1, is not built. The check is described in `skandha/README.md` on
   `claude/amazing-turing-v0iugy`.
2. **skandha's JavaScript tracer allows only the precompiles 0x01 to 0x09.**
   With its default configuration, skandha refuses the staked ticket
   payer's operation as accessing an undeployed address (0x10, EIP-2537's
   pairing check). ERC-7562's OP-062 allows 0x01 to 0x11. This meets the
   first way the plan named to show Phase 3 wrong, for skandha's defaults:
   the bundler refuses the staked paymaster's operation for a reason other
   than the ticket. It is reported as such in `results/README.md`. The cause
   is the bundler being stricter than the ERC, and skandha's configuration
   key `precompiles` lifts it without a code change.

## How it is patched

3. **The patches live in this repository, as `git format-patch` files under
   `skandha/patches/`, not on the fork.** `skandha/setup.sh` clones the
   public fork at the pinned commit and builds it twice, as it is and
   patched. Nothing is pushed to the fork. Reason: the plan keeps every
   piece of Phase 3 here, where its results are, and a patch file shows
   exactly what changed.
4. **Patch 0001 fixes the tracer's precompile list to OP-062's** (0x01 to
   0x11, and 0x100), rather than relying on configuration, because the
   default is what a node operator gets.
5. **Patch 0002 is the admission profile, on only when the configuration
   names `ticketIssuer`.** It uses `@noble/curves` 1.8.1, the version
   skandha's lockfile already holds, so the patch adds no package to the
   install. Its state is in memory: the pending operations come from
   skandha's mempool, and the used pairs are lost on restart, which only
   makes the node more lenient.
6. **The ticket code inside the patch is written for skandha, not copied
   from `ts/ticket`,** because `ts/ticket` is on `@noble/curves` 2.5.0 and
   skandha's build is on 1.8.1, whose API differs. The vectors keep the
   three implementations in step.
