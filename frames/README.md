# ethrex, patched for EIP-8141's current draft

Phase 4 runs the frames route on ethrex, an execution client under the MIT
and Apache-2.0 licences: https://github.com/lambdaclass/ethrex, branch
`eip-8141-proof-frames` at commit
`a696cc0dca8c5d0378ccb1ef85ff4c62005f7ef5` (2026-11-26, read 2026-12-15). It
is the only public client found that runs proof frames. The changes made to
it live here as patches; nothing is pushed to it.

## Where the client differs from the draft

The draft is EIP-8141 as read on 2026-12-15, last changed 2026-12-11
(`docs/spec/05-route-frames.md`). At the commit above the client differs
from it in these ways:

- `PROOF` is mode 4, not 3. In the client, 3 is EIP-7906's `ASSERT`.
- `SECP256K1_VERIFIER` is 0x12, not the draft's provisional 0x81a1.
- A transaction is named by the keccak256 of its bytes, not by the
  draft's `compute_tx_hash`.
- It has `PROOFPARAM`, not `HASCLAIM`. `PROOFPARAM` read a proof frame's
  claim by its index, and the default code took that index as its `VERIFY`
  data. The draft replaced both on 2026-12-11. Patch 0001 brings them to the
  draft.
- Its validation budget is a node flag, `--mempool.max-verify-gas`. The
  run sets it to 500,000, as `docs/spec/05-route-frames.md`, section 6, says.

The first three are the fields of the profile `ethrex-a696cc0d` in
`crates/ticket-frames` and in skandha's frames profile
(`skandha/patches/0003-framepool-node-eth-blind-gas-s-frames-admission-prof.patch`).
The frames payer is built once for the draft and once for this profile
(`vectors/frames-payer.json`, made by `scripts/build-frames-payer.py`). The
two builds differ only in the verifier's address.

The client also prices state as EIP-8037 does, at 1,530 gas a byte. Deploying
the issuer contract then costs about 31 million gas, more than the 25 million
gas limit of the client's Hegota genesis block. The run raises the block's gas
limit to 300 million (`BLOCK_GAS_LIMIT` in `frames/run.py`). Forge's own gas
estimate does not know EIP-8037, so the setup takes the client's estimate
instead (`--skip-simulation`).

## The patches

| Patch | What it changes |
| --- | --- |
| `patches/0001-levm-HASCLAIM-and-the-default-code-as-EIP-8141-s-dra.patch` | `0xb4` becomes `HASCLAIM(verifier, key, msg)` at 3 gas, and the default code approves on the claim `(SECP256K1_VERIFIER, resolved target, signature hash)` with empty data, as the draft has them |
| `patches/0002-rpc-ethrex_simulateFrameTransaction.patch` | an RPC method in the `debug_` namespace, `ethrex_simulateFrameTransaction(raw, block, {maxVerifyGas}?)`: the client's verdict on a transaction's validation prefix at its head, without inserting the transaction. skandha's frame pool calls it, and the run calls it under the draft's own budget of 100,000 |
| `patches/0003-levm-name-the-validation-prefix-frame-that-reverted-.patch` | a prefix refused because a frame reverted names that frame's index, and its revert data if any |

## Running it

```bash
frames/setup.sh
```

clones the client into `target/ethrex/src`, applies the patches and builds
it. It takes about half an hour on four cores.

```bash
cargo build --release -p ticket-tool
```

```bash
skandha/setup.sh
```

```bash
python3 frames/run.py all
```

runs Phase 4 on local chains only, each part on a fresh chain, and writes
`results/phase-4/` and `vectors/frames-run.json` (`results/README.md` says
what each file shows). `cargo test --workspace` and skandha's frame pool
tests then check the recorded transactions offline.
