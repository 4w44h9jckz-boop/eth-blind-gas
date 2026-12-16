# Blind gas tickets for Ethereum: what was built, measured and left open

Status: the write-up of Phases 1 to 5, as of 2026-12-16. Nothing has been
deployed to a public network. Every number below names the file under
`results/` that holds it, and each of those names the commit, command and
input it came from. The specification is `docs/spec/`, version 5.

## 1. The problem

A fresh account that holds no ether cannot pay for its first transaction. The
usual ways out link it to someone: funding it from another account, or a
paymaster that sees who it sponsors. That defeats the point of a stealth
address or of a withdrawal from a privacy pool to a new account. A blind gas
ticket is prepaid, unlinkable payment for that first transaction. A wallet
buys tickets in the background. A committee of issuers signs them blindly.
Later a fresh sender spends one, and no one, the issuers included, can tell
which purchase paid for it (`docs/spec/00-overview.md`).

## 2. The design

- **A ticket** is a signature by an issuers' key on a message that names the
  key, the payer that may pay for it, a spent rule, a one-time key $\kappa$
  and a salt: $m = \mathtt{0x01} \Vert \chi \Vert P \Vert \mathrm{mode} \Vert \kappa \Vert \rho\ [\Vert \mathrm{slot}]$
  (`docs/spec/01-ticket.md`).
- **$\kappa$ signs the transaction** the ticket pays for. A copy with any
  covered field changed is not paid for.
- **The scheme is open, the format fixed.** The default is threshold blind
  BLS on BLS12-381, checked on chain through EIP-2537. The scheme comes from
  the registered key, and wallets hold the list of schemes they accept
  (`docs/spec/02-schemes.md`).
- **Issuance is on chain.** A buyer calls `buy` with a blinded request and
  $D + f$. The committee's answer is checked by the issuer contract before the
  money moves; an unanswered request expires after $B$ blocks, refunds the
  buyer and burns part of a bond. So purchases on chain are the one count of
  what is owed, and a buyer gets exactly one ticket per purchase
  (`docs/spec/03-issuance.md`).
- **Escrow and caps.** Each answer adds $D$ to the key's pot. Payers are
  refilled from it up to $K \cdot D$, at most once a block. A circuit breaker
  stops refills and sales on a count of redemptions above issuance, or on
  evidence of unspent tickets, and burns the bond
  (`docs/spec/04-escrow-and-caps.md`).
- **Two spent rules.** Slot mode names the sender and its nonce, so the
  protocol's nonce spends it. Key mode lets a wallet hold a stock, and the
  payer records $\kappa$.
- **Two routes, one format.** On EIP-8141, the payer is a `pay` frame target
  that checks the ticket in `VERIFY` (`docs/spec/05-route-frames.md`). On
  ERC-4337, it is a staked paymaster on EntryPoint v0.9, which credits what
  is left of $D$ to the sender (`docs/spec/06-route-4337.md`). One pot serves
  both, so a purchase does not reveal its route.
- **Admission.** A mempool node checks the ticket and the binding before it
  simulates, holds one pending transaction per ticket, and recognises a payer
  by its code, with no list (`docs/spec/07-admission.md`).
- **Reads.** A ticket of the same key that names a read server pays for a
  private read of account state, so reads and gas share one crowd
  (`docs/spec/09-reads.md`).

## 3. What was built

| Piece | Where |
| --- | --- |
| the ticket core, the issuer with its key generation, resharing, blame and daemon, the wallet | `crates/ticket-core`, `crates/ticket-issuer`, `crates/ticket-wallet` |
| a second implementation of the format, in TypeScript | `ts/ticket` |
| the vectors both implementations and the contracts play | `vectors/`, written by `crates/ticket-vectors` |
| the issuer contract, the ERC-4337 paymaster, the frames payer in Yul | `contracts/` |
| the admission reference, and the ERC-4337 profile's vectors | `crates/ticket-admission`, `vectors/admission-4337.json` |
| frame transactions and the wallet's ticket transaction | `crates/ticket-frames` |
| the bundler skandha, patched for the precompile list and both admission profiles | `skandha/` |
| the EIP-8141 client ethrex, patched to the draft | `frames/` |
| the read server, with SimplePIR | `crates/ticket-read` |
| the runs of each phase | `contracts/measure.py`, `skandha/run.py`, `frames/run.py`, `committee/run.py` |

All of it was written here. The public repositories it was ported from are
listed in `docs/sources.md`; none is vendored.

## 4. What was measured

**Phase 1, the format.** The Rust and TypeScript implementations agreed on
every vector and accepted each other's tickets
(`results/phase-1/cross-implementation.json`). 384 statistical tests on
20,000 requests per message did not tell two messages apart, while a control
with weak blinding was told apart (`results/phase-1/uniformity.json`).
Issuers that count only their own answers gave $n / t$ times the tickets paid
for; answering only recorded purchases gave exactly one each
(`results/phase-1/over-issuance.json`).

**Phase 2, the contracts.** The ERC-4337 paymaster's validation needs 186,329
gas in key mode and 164,033 in slot mode, under ERC-7562's 500,000; checking
the ticket is 122,992 of it (`results/phase-2/gas.json`). An answer checked
on chain costs 279,367 gas alone and 53,421 a ticket in a batch of 16. A
key's whole life ran in 51 transactions, and two fresh EIP-7702 accounts
that never held ether spent tickets (`results/phase-2/lifecycle.json`).

**Phase 3, through a bundler.** skandha, as found, refused the staked
paymaster for a reason other than the ticket: its tracer allowed precompiles
0x01 to 0x09, and the pairing check is 0x10. With the list ERC-7562 already
specifies, the stealth first spend was included in a type-4 bundle, and the
account's next operation was paid from its credit
(`results/phase-3/first-spend.json`). Without the admission profile, a
duplicate under one ticket made skandha cancel a whole bundle, other users'
operations included; with it, every duplicate was refused before simulation
(`results/phase-3/attacks.json`).

**Phase 4, on an EIP-8141 chain.** Fresh senders were paid, and junk and
copies were refused before simulation. The frames check's validation prefix
used 138,161 gas, over the draft's `MAX_VERIFY_GAS` of 100,000, and the
fresh sender's account cost the `pay` frame 183,600 of state gas, under its
500,000. One pending transaction per non-canonical paymaster held, as the
draft says (`results/phase-4/direct.json`, `results/phase-4/skandha.json`).

**Phase 5, the committee and reads.** Three committees of 4, 5 and 7, one
key reshared twice, issued tickets that were spent on both routes, 14 spends
in all. A member that answered wrongly was blamed with signed evidence while
its batches went through. Expiry refunded the buyer exactly and burned $b$,
and a key bonded with exactly $b$ sold no more (`results/phase-5/`). Reshares
from 4 to 31 members kept the key; a member's work for 16 to 31 was 84.4 ms
and the bytes between members 1,130,016, in one process
(`results/phase-5/reshare.json`). A read server answered two private reads
having seen only tickets, and both matched the node; 20,000 requests of each
kind did not tell read tickets from gas tickets
(`results/phase-5/read.json`, `results/phase-5/read-crowd.json`).

**Phase 6, the payer's code under EIP-8298.** The frames payer's template
contains no `SETCODEFROM` read as an instruction, but its terms are scanned
as code by a whole-code scan: 27.1% of 100,000 random keys put an `0xA7`
there, and so did one of Phase 4's two keys
(`results/phase-6/setcodefrom-scan.json`).

## 5. What was shown wrong

Each phase stated, before its work, what would show its claim wrong. Three
results did, and each is reported where it was found:
- **The count-based circuit breaker** did not bound a forgery: it trips only
  once the pot is empty, 92.5% of the value issued drawn for 8 tickets bought
  (`results/phase-2/forgery.json`). The remedy, added after: evidence of
  unspent tickets trips it, and either trip burns the bond.
- **skandha's defaults** refused the ticket paymaster for its precompile
  list (`results/phase-3/first-spend.json`). The patch adopts ERC-7562's list.
- **The first frames profile** refused valid tickets: a malformed
  transaction under a valid ticket failed simulation and burnt the ticket
  (`results/phase-4/skandha-first-run.json`). The remedy, A-9: the payer's
  required shape is checked before the ticket, on both routes.

A fourth was known before the work began. Under EIP-8141's own validation
budget, a node refuses every valid ticket-paid frame transaction: 138,161 gas
against 100,000 (`results/phase-4/direct.json`). The runs raised the budget
with a node flag, as `docs/spec/05-route-frames.md` said they would. Read
against the draft as written, that is a valid ticket refused by a node, and
the note for the draft's authors asks about it.

Phase 5's two "would show it wrong", a reshare that changes the key and a read
server that tells read tickets from gas tickets, did not happen.

## 6. What it does not do

- It does not hide that a purchase was made, or what a transaction does.
- Its crowd is the buyers under one key, in one window. A small market is a
  small crowd.
- The issuers are a new party, trusted for liveness and bounded, not
  prevented, from forging: a forgery takes at most a key's pot, and burns
  the bond once shown.
- BLS is not post-quantum for unforgeability. Blindness is perfect, so past
  purchases stay unlinkable.
- A committee that hands its key on can still sign with its old shares,
  unless its members erase them. Nothing enforces that.

## 7. Open

- **On EIP-8141:** the validation budget; recognition of a ticket payer by
  its template, without the one-pending limit; and how a template's terms
  meet EIP-8298's immutability scan (`docs/notes/eip-8141.md`).
- **On ERC-7562:** a use-once key a paymaster can declare, so that its
  users' duplicates are refused at admission rather than counted against it;
  and a test for each precompile OP-062 allows (`docs/notes/erc-7562.md`).
- **In the design:** how a read server is paid (`docs/spec/09-reads.md`,
  section 5); what a blamed issuer loses; whether the pot is capped at the
  bond; whether a shown forgery moves the bond to the holders it stranded;
  key mode on frames; $K$ for a busy key (each document's last section).

## 8. Decisions that are the owner's

- Deploying the ERC-4337 route to Sepolia, and the frames route to the Hegota
  testnet when it is up. Neither has been done.
- Posting the two notes, and where.
- Merging the phases into `main`. Phase 1's pull request is open; Phases 2
  to 6 are on the working branch.
