# 05. The frames route (EIP-8141)

This document follows EIP-8141 as read on 2026-12-15: status Draft, last
changed 2026-12-11. EIP-8081 lists it as Scheduled for Inclusion in Hegota.
The draft changed during the last quarter of 2026: proof frames replaced
signature entries, nonce keys became reserved, and `TXPARAM` was renamed. The
earlier public runs listed in `docs/sources.md` used an older draft. Phase 4
built the route against the current text, and ran it on a client that
carries most of it (section 6).

## 1. The transaction

A ticket is spent from a fresh sender, an account with no code and no ether,
in slot mode: $m$ names the sender and its nonce (`01-ticket.md`, section 4).
The wallet's transaction has seven frames, in this order
(`crates/ticket-frames`):

| Index | Frame | Mode, flags | Target | Data |
| --- | --- | --- | --- | --- |
| 0 | the sender's proof | `PROOF` | `SECP256K1_VERIFIER` | the sender, a zero message, the signature |
| 1 | $\kappa$'s proof | `PROOF` | `SECP256K1_VERIFIER` | $\kappa$, a zero message, the signature |
| 2 | `expiry_verify` | `VERIFY`, 0 | `EXPIRY_VERIFIER` | the deadline, 8 bytes |
| 3 | `only_verify` | `VERIFY`, `APPROVE_EXECUTION` | the sender | empty |
| 4 | `pay` | `VERIFY`, `APPROVE_PAYMENT` | the payer | the ticket's `pay` bytes |
| 5 | the user's call | `SENDER` | any | any |
| 6 | the payer's post-op | `DEFAULT`, 0 | the payer | one byte, 4 |

A zero message in a proof frame stands for the transaction's signature hash.
Proof frames come before every other frame and are verified first. The
signature hash covers the nonce, the sender, every frame's mode, flags,
target, limits, value and data except the proofs themselves, and the fees.
So both proofs sign the whole transaction.

The sender has no code, so EIP-8141's default code runs its `only_verify`
frame. The default code approves execution when the transaction proves the
sender's claim over the signature hash, with the verifier
`SECP256K1_VERIFIER`, which frame 0 does. The draft's public mempool
recognises this validation prefix as its "Basic Transaction" through a
paymaster, `[only_verify, pay]`, since proof frames and the expiry frame are
skipped when matching.

## 2. The payer

A frames ticket paymaster becomes the transaction's payer by calling
`APPROVE` with payment scope in its `pay` frame. The payer is written in Yul,
`contracts/src/frames/TicketPayerFrames.yul`, since Solidity cannot emit
EIP-8141's instructions. In its `VERIFY` frame it refuses unless, in this
order:
1. the frame's scope is payment alone, and its data is 181 bytes, in slot
   mode;
2. the transaction's `MAX_FEE`, `TXPARAM(0x04)`, the most it can cost, is at
   most $D$;
3. the transaction carries an expiry frame whose deadline is at most the
   key's `end` $+ G$;
4. the transaction's last frame is this payer's post-op: `DEFAULT` mode, no
   flags, no value, at least 30,000 gas, one byte of data naming the `pay`
   frame, and not batched with the frame before it;
5. $\sigma$ is a ticket on $m$ under the key. The payer rebuilds $m$ from the
   sender, `TXPARAM(0x02)`, and the nonce, `TXPARAM(0x01)`, with its own
   $\chi$, its own address, and the carried $\kappa$ and $\rho$. It hashes
   $m$ to G1 under the scheme's tag (`02-schemes.md`) and checks one pairing;
6. `HASCLAIM(SECP256K1_VERIFIER, kappa, TXPARAM(0x08))` is 1: the
   transaction proves $\kappa$'s claim over its own signature hash, which is
   what `TXPARAM(0x08)` returns. The draft is explicit that a zero operand is
   the digest zero, not the signature hash, so the payer passes
   `TXPARAM(0x08)`. A copy that differs in any covered field has another
   signature hash, and $\kappa$'s proof does not hold for it;

and then approves payment. Its address follows from $\chi$
(`07-admission.md`, A-1). It reads its key, $\chi$, $D$ and `end` $+ G$ from
the end of its own code, where it wrote them as it was built. It reads no
storage and no balance, and calls only precompiles: SHA-256, MODEXP, and
EIP-2537's G1 addition, pairing and map to G1. So it meets the public
mempool's rules for a `VERIFY` frame, under which `SLOAD` may read only the
sender's storage, and `SSTORE`, `BALANCE`, `SELFBALANCE`, `TIMESTAMP` and
`NUMBER` are banned.

**The spent mark is the nonce.** Paying consumes the sender's nonce, so a
slot is spent once, and so is the ticket that names it.

**The spending window is the expiry frame.** `TIMESTAMP` is banned in
validation except in EIP-8141's expiry verifier, which reverts unless the
block's timestamp is at most the deadline in its data. The payer requires that
frame with a deadline no later than `end` $+ G$, so no block after the window
includes a transaction it pays for. No ticket exists before `start`, since
`buy` refuses before it (`03-issuance.md`), so the payer does not check the
window's beginning.

**The count is a post-op.** A `VERIFY` frame runs as a static call and cannot
write. So the redemption count that the circuit breaker reads
(`04-escrow-and-caps.md`, section 3) is kept by a frame of the execution
body. Step 4 makes every transaction the payer pays for end with its post-op.
The post-op adds one to `redeemed` and logs the redemption. It counts only
when it is the last frame and the frame it names is this payer's successful
`pay` frame, so a transaction counts once, and only if this payer paid for
it. The post-op has its own gas and is not batched with any other frame, so a
failed user call does not undo the count. It used 14,726 gas in the run
(`results/phase-4/direct.json`), under the 30,000 it requires.

**No evidence route here.** The payer takes slot-mode tickets only, and the
EVM cannot read whether a slot's nonce has been consumed. So its
`unspentKey` answers zero, and `proveForgery` cannot be shown at a frames
payer. The count still covers it, since `topUp` adds the redemptions of a
key's payers on both routes. Evidence can still be shown at the key's
ERC-4337 payer, which takes key-mode tickets.

EIP-8141 now lets a contract verifier assert its own claims in a proof frame,
in a pure context. The ticket check could become such a claim: a ticket
verifier proves $(\mathrm{verifier}, \chi, H(m))$, and the payer only asks
`HASCLAIM`. This would separate checking from paying. It would not lower the
cost, because proof frames count toward `MAX_VERIFY_GAS`. The commits of
2026-12-09 that added it were partly reverted pending review, and the text of
2026-12-11 had not settled it. So Phase 4 built only the payer that checks
the ticket itself.

## 3. What it costs

Measured on the local chain (`results/phase-4/direct.json`), for a fresh
sender spending one ticket on an ERC-20 transfer:

| Frame | Execution gas | State gas |
| --- | --- | --- |
| each proof | 5,000 | |
| `expiry_verify` | 3,051 | |
| `only_verify` | 100 | |
| `pay` | 125,010 | 183,600 |
| the transfer | 29,891 | 97,920 for a new balance slot |
| the post-op | 14,726 | |

Every frame used the same gas in every transaction of the run. The validation
prefix, frames 0 to 4, used 138,161 gas of execution. The `pay` frame alone
used 125,010, most of it the pairing check, 102,900 at EIP-2537's prices. A
whole transaction used 388,035 to 388,047 gas, by the zero bytes in its
signatures, or 485,955 when the transfer created the recipient's balance
slot.

**A fresh sender's account is paid for by the `pay` frame.** Paying
increments the sender's nonce, and for a fresh sender that creates the
account. The draft charges that creation to the state gas of the frame that
approves payment. The client prices it as EIP-8037 does: 120 bytes at 1,530
gas a byte, 183,600 gas. So the `pay` frame's state limit must be at least
that. Without it the frame reverted with no data, and the client refused the
transaction. The wallet sets it (`Limits::pay_state` in
`crates/ticket-frames`).

## 4. What EIP-8141's limits do to it

The current draft's mempool constants are:
- `MAX_VERIFY_GAS` = 100,000, "including its proof frames";
- `MAX_VERIFY_STATE_GAS` = 500,000;
- `MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER` = 1.

Its mempool policy "removes staking and reputation entirely".

- **The check exceeds `MAX_VERIFY_GAS`.** The prefix used 138,161 gas and the
  `pay` frame alone 125,010 (section 3). Under the draft's budget of 100,000
  the client refused every valid transaction of the run: "prefix gas budget
  exceeds MAX_VERIFY_GAS" (`client_simulation_at_draft_budget` in
  `results/phase-4/direct.json`). The run raised the budget to 500,000 by the
  client's flag. So under the EIP's own value no conforming public mempool
  carries a ticket-paid frame transaction. The state gas, 183,600, fits
  `MAX_VERIFY_STATE_GAS`.
- **A non-canonical paymaster sponsors one pending transaction at a time.**
  In the run, skandha's frame pool refused the second of two transactions
  sent at once through one payer with `ErrFramePaymasterBusy`, and accepted
  it once the first was included (`results/phase-4/skandha.json`). The
  canonical paymaster is exempt. It is recognised by its runtime code, and a
  node reserves each pending transaction's maximum cost against its balance.
  As the draft describes it, the canonical paymaster approves only a `pay`
  frame with empty data, so it cannot carry a ticket.

Both limits have the same remedy, and a public proposal already makes it for
privacy pools. "Frame Transactions and the Three Gates to Privacy" (Nero_eth,
ethresear.ch, 2026-04-16) proposes to "extend the canonical-contract exception
to privacy pools", recognised by code hash, and to "allow e.g. ~400k for
canonical-contract frames", with their number capped in the mempool. A ticket
paymaster fits the same exception better than a pool does:
- its template is fixed and recognisable by its code, the same for every key
  up to the terms appended to it;
- it reads no storage at all;
- a node can reserve each pending transaction's $D$ against its balance, as
  for the canonical paymaster. The draft already requires that reservation of
  every payer.

`docs/notes/eip-8141.md` is the note for EIP-8141's authors. It asks for a
canonical ticket paymaster template under that exception, a validation budget
that fits one pairing check plus hashing to G1, and a pending count bounded
by reservation rather than fixed at one.

## 5. The mempool

A node that admits frame transactions checks the ticket before it simulates
the validation prefix (`07-admission.md`, section 2). Phase 4 built that
profile in skandha's frame pool
(`skandha/patches/0003-framepool-node-eth-blind-gas-s-frames-admission-prof.patch`)
and ran two nodes with it (`results/phase-4/skandha.json`).

## 6. Where it runs

- a local execution client with the current EIP-8141 draft, and its
  validation budget raised as a node flag: ethrex with this repository's
  patches (`frames/README.md`), with the budget at 500,000;
- the public Hegota testnet, when it is up, if the research owner says so;
- never mainnet before Hegota.

## 7. Open in this document

- Whether a key-mode ticket can ever run on this route. A post-op can write a
  spent record, but the payer must refuse a spent ticket in `VERIFY`, where
  the public mempool lets it read only the sender's storage.
- The contract-verifier build of section 2, once the draft settles it.
- The payer's terms under EIP-8298. A node that scanned the payer's whole
  code for `SETCODEFROM` (`0xA7`), skipping only `PUSH` immediates, as the
  draft scans a proof frame's verifier, would read the 352 bytes of terms as
  instructions. 27.1% of random keys put an `0xA7` there
  (`results/phase-6/setcodefrom-scan.json`). Neither draft applies the scan
  to a `pay` frame's target today. If one does, either the scan covers the
  template alone, or the template lays out its terms as `PUSH32` immediates
  after a final `STOP` (`docs/notes/eip-8141.md`, section 3).
