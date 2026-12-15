# skandha, patched for blind gas tickets

Phase 3 runs the ERC-4337 route through skandha, an ERC-4337 bundler under
the MIT licence, from the public fork
https://github.com/4w44h9jckz-boop/skandha at commit
`0ebb0c1c0609fc487b50ebe7d8dcdb1bb8d0ef33` (branch `develop`, read
2026-12-15). Its changes live here as patches, not on the fork.

## What skandha does at that commit

- **EntryPoint v0.9.0 is already supported.** The EntryPoint code that
  skandha names v0.8 is v0.9.0: the runtime of `EntryPointSimulations`
  compiled from eth-infinitism/account-abstraction at tag `v0.9.0`
  (commit `b36a1ed52ae00da6f8a4c8d50181e2877e4fa410`, solc 0.8.28, Cancun,
  via IR, 1,000,000 runs, as that repository builds it), with its metadata
  removed, appears byte for byte in skandha's artifact. The artifact also
  holds v0.9.0's paymaster-signature magic `0x22e325a297439656` and
  `getCurrentUserOpHash()`, which v0.8 lacks. No patch for v0.9 is needed.
- **Its JavaScript tracer allows only the precompiles 0x01 to 0x09.** A
  paymaster that calls EIP-2537's BLS12-381 precompiles is refused as
  accessing an undeployed address. ERC-7562's rule OP-062 allows the core
  precompiles 0x01 to 0x11, and P256VERIFY at 0x100 (ethereum/ERCs,
  `ERCS/erc-7562.md` at commit
  `7708190e`, read 2026-12-15). skandha's configuration key `precompiles`
  adds addresses to the list without a code change.

## The patches

| Patch | What it changes |
| --- | --- |
| `patches/0001-tracer-allow-ERC-7562-OP-062-s-precompiles-0x01-to-0.patch` | the JavaScript tracer allows the precompiles ERC-7562's OP-062 allows |
| `patches/0002-executor-eth-blind-gas-s-ERC-4337-admission-profile.patch` | the ERC-4337 admission profile of `docs/spec/07-admission.md`, in front of simulation in `eth_sendUserOperation`, on when the configuration names `ticketIssuer`; and a test that plays `vectors/admission-4337.json` |

The profile in patch 0002 is a second implementation of the reference in
`crates/ticket-admission`. It reads the payer's `CHI()` and `spent(kappa)`,
the issuer contract's `INIT_CODE_HASH_4337()`, `keyOf(chi)` and `pkOf(chi)`,
the EntryPoint's `getDepositInfo(payer)` and the latest block's timestamp. It
takes the pending operations under each payer from skandha's mempool, and it
keeps the tickets whose operation failed simulation in memory until their
key's window ends. Its errors carry the profile's code in `data.error`, under
the JSON-RPC codes skandha already uses: `-32503` for `ErrTicketWindow`,
`-32505` for `ErrPayerUnstaked`, `-32508` for `ErrPayerReserved`, and
`-32501` for the rest.

## Running it

```bash
skandha/setup.sh
```

clones the fork into `target/skandha/repo` and builds two trees from the
commit above: `target/skandha/base` as it is, and `target/skandha/patched`
with both patches applied. It takes about a minute with bun's cache warm.

```bash
cd target/skandha/patched/packages/executor && npx vitest --run test/unit/services/TicketAdmission.test.ts
```

plays the admission vectors against the patched profile.

```bash
python3 skandha/run.py
```

runs Phase 3 end to end on local chains and writes `results/phase-3/`
(`results/README.md` says what each file shows). It needs
`(cd ts/e2e-4337 && npm ci)` first.
