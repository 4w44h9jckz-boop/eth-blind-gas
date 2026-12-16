# Blind gas tickets for Ethereum: what was built, measured and left open

This write-up covers Phases 1 to 5, as of 2026-12-16; Phase 6 is this
document, the two notes for standards authors, `docs/notes/eip-8141.md`
and `docs/notes/erc-7562.md`, and one scan of the frames payer's code
(`results/phase-6/`). Nothing has been deployed to a public network.
Every number below names the file under `results/` that holds it, and each
of those files names the commit, command and input it came from. The
specification is `docs/spec/`, version 5. Phase 7, an exploration made
afterwards, is not covered here: a ticket checked by hashing alone, in
`docs/spec/10-hash-ticket.md` and `results/phase-7/`.

## 1. The problem

A fresh account that holds no ether cannot pay for its first transaction.
The usual ways round this link it to someone: another account funds it, or
a paymaster sponsors it and sees whom it sponsors. Either defeats the point
of a stealth address, or of a withdrawal from a privacy pool to a new
account. A blind gas ticket is a prepaid payment for that first
transaction, and it cannot be linked to its purchase. A wallet buys tickets
in the background, and a committee of issuers signs them blindly. Later a
fresh sender spends one, and no one, the issuers included, can tell which
purchase paid for it (`docs/spec/00-overview.md`).

## 2. The design

A ticket is a signature by an issuers' key on a message that names the key,
the payer that may pay for it, a spent rule, a one-time key $\kappa$ and a
salt (`docs/spec/01-ticket.md`):

$$m = \mathtt{0x01} \Vert \chi \Vert P \Vert \mathrm{mode} \Vert \kappa \Vert \rho\ [\Vert \mathrm{slot}]$$

$\kappa$ signs the transaction the ticket pays for, so a copy with any
covered field changed is not paid for.

The format is fixed, but the signature scheme is not. The scheme comes from
the registered key, and wallets keep a list of the schemes they accept. The
default is threshold blind BLS on BLS12-381, checked on chain through
EIP-2537 (`docs/spec/02-schemes.md`).

Issuance happens on chain. A buyer calls `buy` with a blinded request and
$D + f$. The issuer contract checks the committee's answer before the money
moves. A request left unanswered for $B$ blocks expires: the buyer is
refunded and part of a bond is burned. The purchases on chain are therefore
the only record of what is owed, and a buyer gets exactly one ticket per
purchase (`docs/spec/03-issuance.md`).

Each answer adds $D$ to the key's pot. Payers are refilled from the pot up
to $K \cdot D$, at most once a block. A circuit breaker stops refills and
sales, and burns the bond, when redemptions outnumber the tickets issued, or
when someone shows unspent tickets that, together with the redemptions,
outnumber them (`docs/spec/04-escrow-and-caps.md`).

There are two spent rules. In slot mode the ticket names the sender and its
nonce, and the protocol's nonce spends it. In key mode a wallet can hold a
stock of tickets, and the payer records $\kappa$ as spent.

The same format serves two routes. On EIP-8141 the payer is a `pay` frame
target that checks the ticket in `VERIFY` (`docs/spec/05-route-frames.md`).
On ERC-4337 it is a staked paymaster on EntryPoint v0.9, which credits what
is left of $D$ to the sender (`docs/spec/06-route-4337.md`). One pot serves
both, so a purchase does not reveal its route.

A mempool node checks the ticket and the binding before it simulates, holds
one pending transaction per ticket, and recognises a payer by its code, with
no list to keep (`docs/spec/07-admission.md`).

A ticket of the same key that names a read server pays for a private read of
account state, so reads and gas share one crowd (`docs/spec/09-reads.md`).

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
| the runs of each phase | `contracts/measure.py`, `skandha/run.py`, `frames/run.py`, `committee/run.py`, `scripts/scan-setcodefrom.py` |

Everything was written in this repository. The public repositories it draws
on are listed in `docs/sources.md`, and none is vendored.

## 4. What was measured

### Phase 1: the format

The Rust and TypeScript implementations agreed on every vector and accepted
each other's tickets (`results/phase-1/cross-implementation.json`). 384
statistical tests on 20,000 requests per message did not tell two messages
apart, while a control with weak blinding was told apart
(`results/phase-1/uniformity.json`). When issuers counted only their own
answers, buyers got $n / t$ times the tickets they paid for; when issuers
answered only recorded purchases, buyers got exactly one each
(`results/phase-1/over-issuance.json`).

### Phase 2: the contracts

The ERC-4337 paymaster's validation needs 186,329 gas in key mode and
164,033 in slot mode, under ERC-7562's 500,000. Checking the ticket accounts
for 122,992 of it (`results/phase-2/gas.json`). An answer checked on chain
costs 279,367 gas alone, and 53,421 per ticket in a batch of 16. A key's
whole life ran in 51 transactions, and two fresh EIP-7702 accounts that had
never held ether spent tickets (`results/phase-2/lifecycle.json`).

### Phase 3: through a bundler

Unpatched, skandha refused the staked paymaster, and not because of the
ticket: its tracer allowed precompiles 0x01 to 0x09, and the hash to the
curve calls 0x10, EIP-2537's map to G1. With the list ERC-7562 already
specifies, the stealth first spend was included in a type-4 bundle, and the
account's next operation was paid from its credit (`results/phase-3/first-spend.json`). Without the admission
profile, a duplicate under one ticket made skandha cancel a whole bundle,
other users' operations included. With it, every duplicate was refused
before simulation (`results/phase-3/attacks.json`).

### Phase 4: on an EIP-8141 chain

Fresh senders were paid, and junk and copies were refused before
simulation. The frames check's validation prefix used 138,161 gas, over the
draft's `MAX_VERIFY_GAS` of 100,000. Creating the fresh sender's account
cost the `pay` frame 183,600 of state gas, under its limit of 500,000. As the
draft specifies, a node held one pending transaction per non-canonical
paymaster (`results/phase-4/direct.json`, `results/phase-4/skandha.json`).

### Phase 5: the committee and reads

Three committees of 4, 5 and 7 members, sharing one key that was reshared
twice, issued tickets that were spent on both routes, 14 spends in all. A
member that answered wrongly was blamed with signed evidence, and its
committee's batches still went through. Expiry refunded the buyer exactly
and burned $b$, and a key bonded with exactly $b$ could sell no more
(`results/phase-5/`). Reshares from 4 up to 31 members kept the key. From 16
to 31 members, a member's work was 84.4 ms and the members exchanged
1,130,016 bytes, measured in one process (`results/phase-5/reshare.json`). A
read server answered two private reads having seen only tickets, and both
answers matched the node. 20,000 requests of each kind did not tell read
tickets from gas tickets (`results/phase-5/read.json`,
`results/phase-5/read-crowd.json`).

### Phase 6: the payer's code under EIP-8298

The frames payer's template contains no `SETCODEFROM` read as an
instruction, but a scan of the whole code also reads the payer's terms as
code. For 27.1% of 100,000 random keys the terms contain an `0xA7`, and so
did those of one of Phase 4's two keys
(`results/phase-6/setcodefrom-scan.json`).

## 5. What was shown wrong

Before its work, each phase stated what would show its claim wrong. Three
results did, and each is reported where it was found.

- The count-based circuit breaker did not bound a forgery. It trips only
  once the pot is empty: 92.5% of the value issued was drawn with 8 tickets
  bought (`results/phase-2/forgery.json`). The remedy, added afterwards: evidence
  of unspent tickets also trips it, and either trip burns the bond.
- skandha's defaults refused the ticket paymaster because of its precompile
  list (`results/phase-3/first-spend.json`). The patch adopts ERC-7562's
  list.
- The first frames profile refused valid tickets: a malformed transaction
  under a valid ticket failed simulation, and the ticket was burnt
  (`results/phase-4/skandha-first-run.json`). The remedy, A-9, checks the
  payer's required shape before the ticket, on both routes.

A fourth was known before the work began. Under EIP-8141's own validation
budget, a node refuses every valid ticket-paid frame transaction: 138,161
gas against 100,000 (`results/phase-4/direct.json`). The runs raised the
budget with a node flag, as `docs/spec/05-route-frames.md` said they would.
Under the draft as written, then, a node refuses a valid ticket, and the
note for the draft's authors asks about it.

Neither of Phase 5's two "would show it wrong" outcomes happened: no reshare
changed the key, and the read server could not tell read tickets from gas
tickets.

## 6. What it does not do

- It does not hide that a purchase was made, or what a transaction does.
- Its crowd is the buyers under one key in one window, so a small market
  gives a small crowd.
- It adds the issuers as a new party. They are trusted to answer. They can
  forge, but a forgery takes at most a key's pot and, once shown, burns the
  bond.
- BLS is not post-quantum for unforgeability. Blindness is perfect, so past
  purchases stay unlinkable. Phase 7 explored a ticket checked by hashing
  alone; its blindness is computational, so it is not listable
  (`docs/spec/10-hash-ticket.md`, section 7).
- A committee that hands its key on can still sign with its old shares
  unless its members erase them, and nothing enforces erasure.

## 7. Open

For EIP-8141 (`docs/notes/eip-8141.md`):
- the validation budget;
- recognising a ticket payer by its template, without the one-pending limit;
- how a template's terms fare under EIP-8298's immutability scan.

For ERC-7562 (`docs/notes/erc-7562.md`):
- a use-once key a paymaster can declare, so that its users' duplicates are
  refused at admission instead of being counted against it;
- a test for each precompile that OP-062 allows.

In the design, each listed at the end of its document in `docs/spec/`:
- how a read server is paid (`docs/spec/09-reads.md`, section 5);
- what a blamed member loses;
- whether the pot is capped at the bond;
- whether a shown forgery moves the bond to the holders it stranded;
- key mode on frames;
- $K$ for a busy key.

## 8. Decisions for the research owner

- Whether to deploy the ERC-4337 route to Sepolia, and the frames route to
  the Hegota testnet once it is up. Neither has been done.
- Whether and where to post the two notes.
- Merging the phases into `main`. Phase 1's pull request is open; Phases 2
  to 7 are on the working branch.
