# skandha, patched for blind gas tickets

Phase 3 runs the ERC-4337 route through skandha, an ERC-4337 bundler under
the MIT licence, and Phase 4 runs the frames route through its frame pool,
both from the public fork
https://github.com/4w44h9jckz-boop/skandha at commit
`0ebb0c1c0609fc487b50ebe7d8dcdb1bb8d0ef33` (branch `develop`, read
2026-12-15). The changes made to it live here as patches, not on the fork.

## What skandha does at that commit

- EntryPoint v0.9.0 is already supported: the EntryPoint code that skandha
  names v0.8 is v0.9.0. The runtime of `EntryPointSimulations`, compiled
  from eth-infinitism/account-abstraction at tag `v0.9.0` (commit
  `b36a1ed52ae00da6f8a4c8d50181e2877e4fa410`, solc 0.8.28, Cancun, via IR,
  1,000,000 runs, as that repository builds it) and with its metadata
  removed, appears byte for byte in skandha's artifact. The artifact also
  holds v0.9.0's paymaster-signature magic `0x22e325a297439656` and
  `getCurrentUserOpHash()`, which v0.8 lacks. No patch for v0.9 is needed.
- Its JavaScript tracer allows only the precompiles 0x01 to 0x09, so a
  paymaster that calls EIP-2537's BLS12-381 precompiles is refused as
  accessing an undeployed address. ERC-7562's rule OP-062 allows the core
  precompiles 0x01 to 0x11, and P256VERIFY at 0x100 (ethereum/ERCs,
  `ERCS/erc-7562.md` at commit `7708190e`, read 2026-12-15). skandha's
  configuration key `precompiles` adds addresses to the list without a code
  change.

## The patches

| Patch | What it changes |
| --- | --- |
| `patches/0001-tracer-allow-ERC-7562-OP-062-s-precompiles-0x01-to-0.patch` | the JavaScript tracer allows the precompiles ERC-7562's OP-062 allows |
| `patches/0002-executor-eth-blind-gas-s-ERC-4337-admission-profile.patch` | the ERC-4337 admission profile of `docs/spec/07-admission.md`, in front of simulation in `eth_sendUserOperation`, on when the configuration names `ticketIssuer`; and a test that plays `vectors/admission-4337.json` |
| `patches/0003-framepool-node-eth-blind-gas-s-frames-admission-prof.patch` | a surface profile, `ethrex-a696cc0d`, for the draft's proof frames as the local client carries them (`frames/README.md`); the frames admission profile of `docs/spec/07-admission.md`, section 2, in front of the client's simulation, on when the node is started with `--frames.ticketIssuer` and `--frames.ticketTemplate`; and a test that plays `vectors/frames-run.json` |

The profile in patch 0002 is a second implementation of the reference in
`crates/ticket-admission`. It reads the payer's `CHI()` and `spent(kappa)`,
the issuer contract's `INIT_CODE_HASH_4337()`, `keyOf(chi)` and `pkOf(chi)`,
the EntryPoint's `getDepositInfo(payer)` and the latest block's timestamp. It
takes the pending operations under each payer from skandha's mempool, and
keeps in memory the tickets whose operation failed simulation until their
key's window ends. Its errors carry the profile's code in `data.error`, under
the JSON-RPC codes skandha already uses: `-32503` for `ErrTicketWindow`,
`-32505` for `ErrPayerUnstaked`, `-32508` for `ErrPayerReserved`, and
`-32501` for the rest.

The frames profile in patch 0003 has no Rust reference yet. It reads the
payer's code, which must be the template followed by the key's terms, the
issuer contract's `INIT_CODE_HASH_FRAMES()` and `keyOf(chi)`, the payer's
balance and the head's timestamp, and verifies the proof frame of $\kappa$
itself. It takes the pending tickets from the frame pool, and keeps in
memory the tickets whose transaction the client refused until their key's
window ends. A refusal is the frame pool's error with the profile's code as
its message, such as `ErrTicketShape`.

## Running it

```bash
skandha/setup.sh
```

clones the fork into `target/skandha/repo` and builds two trees from the
commit above: `target/skandha/base` as it is, and `target/skandha/patched`
with the patches applied. It takes about a minute with bun's cache warm.

```bash
cd target/skandha/patched/packages/executor && npx vitest --run test/unit/services/TicketAdmission.test.ts
```

plays the admission vectors against the patched profile.

```bash
cd target/skandha/patched/packages/framepool && npx vitest --run test/unit/ebgframes.test.ts
```

plays Phase 4's recorded transactions against the frames profile. It needs
`vectors/frames-run.json` to exist when `skandha/setup.sh` runs.

```bash
python3 skandha/run.py
```

runs Phase 3 end to end on local chains and writes `results/phase-3/`
(`results/README.md` says what each file shows). It needs
`(cd ts/e2e-4337 && npm ci)` first.
