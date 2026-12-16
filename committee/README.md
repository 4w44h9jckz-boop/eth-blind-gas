# The Phase 5 run: a committee in operation, and paid reads

`run.py` runs Phase 5 on local chains only: a fresh anvil (Prague, a block a
second, chain 31337) for the ERC-4337 route, and a fresh ethrex, patched as
`frames/README.md` says, for the frames route. The same public key is
registered on both with `contracts/script/Phase5.s.sol`.

## What it does

The key comes from a key generation among four members, and is then reshared
to five and to seven (`crates/ticket-issuer/src/dkg.rs`). Each committee is
named by its history, a list of steps `N:ROUND:SEED`: `4:1:71`, then
`4:1:71/5:2:72`, then `4:1:71/5:2:72/7:3:73`. For each committee in turn:

1. the issuer daemon, `ticket-issuerd`, starts for that committee and watches
   both chains (`docs/spec/03-issuance.md`, section 3.1);
2. the wallet buys slot-mode tickets on both routes, which the daemon
   answers in batches;
3. the daemon stops, the payers are refilled, and one ticket is spent on each
   route.

The run also covers:

- **Blame.** One member of the second committee answers wrongly every time.
  The daemon blames it with signed evidence, and its batches still go through
  (`docs/spec/03-issuance.md`, section 3.2).
- **Expiry and the bond.** The daemon refuses one buyer by policy. Once $B$
  blocks pass, the run expires that request: the buyer is refunded
  $D + f$ exactly, and $b$ of the bond burns. A second key under the same
  public key, with a bond of exactly $b$, is watched by no committee: once its
  one purchase expires, its bond is gone and a further purchase reverts with
  `KeyUnbonded`.
- **Old shares.** After the last reshare, the tickets that each committee
  issued and that were held back are spent on both routes. Then the first
  committee is started again and answers a new purchase on each chain, and
  both tickets are spent.
- **A burst.** The third committee answers sixteen purchases bought at once,
  in one batch.
- **The read.** Read tickets naming the read server, and one naming another
  server, are bought and answered like any other ticket. `ticket-read serve`
  serves a private read of the chain's accounts, and the run sends it a
  valid read, a replay, a forged ticket, a signature over another query, the
  ticket for another server, and a gas ticket
  (`docs/spec/09-reads.md`).

The run uses $B$ = 20 blocks, so that an expiry fits into the run at a block
a second; $D$ = 0.01 ether; $f$ = 0.0001 ether; $b$ = 0.05 ether; a bond of
1 ether; and $K$ = 4. These values are the run's own, not the proposals of
`docs/spec/03-issuance.md`.

## Running it

```bash
frames/setup.sh
```

```bash
cargo build --release -p ticket-tool -p ticket-issuer -p ticket-read -p ticket-vectors
```

```bash
python3 committee/run.py all
```

It takes a few minutes. `run` alone writes `target/phase-5/`, including the
daemon's and the read server's logs; `write` alone turns that into
`results/phase-5/` and `vectors/phase5-run.json`, and adds the resharing
measurements and the crowd test from `ticket-vectors`. `all` does both.
`results/README.md` says what each file shows, and
`crates/ticket-read/tests/phase5_run.rs` checks the recorded tickets and
evidence offline.

The keys it uses are anvil's development keys, which the ethrex genesis
funds too. The daemon's poster key is passed in its environment and never
logged.
