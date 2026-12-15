# 0013: Phase 2's contract choices

Date: 2026-12-15. Status: proposed here, for the owner to confirm at the
Phase 2 checkpoint.

The contracts are in `contracts/` on `claude/amazing-turing-v0iugy`. Each
choice below is one the specification left open, or one the code had to
make.

## The issuer contract

1. **Each route's payer template is a data contract.** The issuer stores
   the payer's init code behind a `STOP` byte in a contract of its own at
   construction, and copies it with `EXTCODECOPY` to deploy a payer. The
   issuer then stays far under the 24,576-byte limit: 17,623 bytes of
   runtime code.
2. **A payer reads its configuration back from the issuer while it is
   built,** through `payerConfig()`, which answers for the payer being
   deployed (held in transient storage). So the init code takes no argument,
   it is the same for every key on a route, and a payer's address follows
   from $\chi$, the route and the issuer alone. The issuer publishes each
   route's init-code hash.
3. **Route bytes `0x01` for ERC-4337 and `0x02` for frames; the salt is
   $\mathrm{keccak256}(\chi \Vert \mathrm{route})$.**
4. **The contract stores a request's hash, and `answer` takes the requests
   again.** A request is 128 bytes in EIP-2537's encoding, four storage
   slots; its hash is one.
5. **`topUp` records the next block it may refill in,** block number plus
   one, so that a fresh payer can be refilled in block 0 of a local chain.
6. **A refund the buyer's address refuses is held for it to withdraw,**
   rather than reverting `expire`, which would let a buyer keep its request
   from expiring and the bond from burning.
7. **The count's trip reads each of the key's payers in `topUp`,** two calls
   at most. Its gas is in the refill's: 90,577 gas on a local Prague chain.
8. **`deployPayer`'s value becomes the ERC-4337 payer's stake,** with an
   unstake delay of one day, `MIN_UNSTAKE_DELAY`. Whoever staked it unlocks
   and withdraws the stake after `end` $+ G$.

## The paymaster

9. **The binding's failure returns the signature-failure code only when the
   signature is well formed and recovers no address or another one.** That
   is the case a bundler meets when it estimates gas with a placeholder.
   A malformed signature reverts with its code.
10. **The count of redemptions is written in validation in both modes.** The
    count's trip needs it. Slot mode then writes the paymaster's own storage
    too, which it may do because it is staked.
11. **`validAfter` is `start` $- 1$,** because EntryPoint v0.9.0 refuses an
    operation at `validAfter` itself, and a key's window opens at `start`.
    `register` refuses `start` = 0.
12. **The `postOp` gas limit is read from the operation in validation and
    passed in the context; $h$ is the constant 10,000.** The largest
    overhead measured was 7,385 (`results/phase-2/postop-overhead.json`).
13. **The credit is capped by the paymaster's deposit,** so a short deposit
    gives the sender less, and the rest stays with the payer.

## The library

14. **Each precompile call is given a fixed gas,** its EIP-2537 price, and
    its return size is checked, so that a failed call cannot pass as an empty
    success.
15. **Points are refused in the order of the vectors,** padding then field
    for each coordinate, then infinity, then the curve, then the subgroup,
    so the contracts give the same refusal code as Rust and TypeScript.

## Tests and tooling

16. **The tests play tickets made by the Rust core,** through a command-line
    tool, `crates/ticket-tool`, that Foundry calls, rather than a second
    blinding written in Solidity.
17. **Dependencies are fetched by `contracts/fetch-deps.sh` at pinned
    commits,** not added as submodules. The repository's object names are
    SHA-256, and the GPL-3.0 EntryPoint is fetched for tests, not vendored.
18. **Foundry 1.7.1, solc 0.8.28 with `via_ir`, the Prague EVM.** Foundry's
    gas estimate for `handleOps` is too low under its own simulation, so the
    anvil script sends with a multiplier of 300%.

## Alternatives considered

- **The payer's configuration as constructor arguments.** The init code, and
  so the address, would then depend on every term of the key, which a node
  would have to read before it could recognise the payer.
- **Storing requests whole.** Four slots per purchase instead of one.
- **Reverting on every binding failure.** A bundler could not estimate gas
  for an operation before $\kappa$ signs it.
- **A count of redemptions only in key mode.** The count's trip would miss
  forged slot-mode tickets.
