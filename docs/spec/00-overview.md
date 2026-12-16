# 00. Overview

## The problem

A sender that holds no ether cannot pay for its own gas. The usual fixes link
it to someone. Funding the address from another account puts that link on
chain. A sponsoring paymaster that checks a signature or an API key learns who
asked. A relayer learns who sent what. For a fresh address whose purpose is
to stay unlinked, such as an ERC-5564 stealth address that has just received a
token, each fix gives away the link the address exists to avoid.

A blind ticket separates paying from spending. The wallet pays for tickets in
the open, from any account, ahead of time. Later, a fresh sender spends one
ticket to have its gas paid. The issuers signed the ticket without seeing it,
so neither they nor anyone else can match the purchase to the spend. That
holds as long as other buyers bought tickets under the same key and spent them
in the same period.

The idea has public precedents. Vitalik Buterin's "An incomplete guide to
stealth addresses" (2023-01-20) describes tickets sold by an aggregator and
"encoded using a Chaumian blinding scheme". Toni Wahrstaetter's "Gas
Ticketing: A Backstage Pass to Ethereum Blocks" (HackMD) describes blind
tickets redeemed by a coordinator that funds an unfunded account. This
specification makes the ticket a common format checked on chain by two kinds
of payer, issues it from a threshold of issuers through a contract that holds
the money, and has the mempool check it first.

Other public work sits close by:
- **eth-stealth-gas-tickets** (kassandraoftroy, crates.io, MIT, January 2025)
  is a Rust library for stealth gas tickets on blind RSA signatures, with a
  single issuer.
- **"ZK API Usage Credits: LLMs and Beyond"** (Crapis and Buterin,
  ethresear.ch, 2026-02-11) prepays a server with a deposit. It spends
  unlinkable credits under a rate-limiting nullifier, and returns unused value
  through signed refund tickets.
- **The Coordination Network's stealth-address specification** sponsors
  stealth accounts with a Semaphore-checked ERC-4337 paymaster.
- **A draft ERC for a wallet "privacy paymaster" capability** gives dapps a way
  to ask for privacy-preserving gas payment without choosing the mechanism.
- **"Frame Transactions and the Three Gates to Privacy"** (Nero_eth,
  ethresear.ch, 2026-04-16) asks EIP-8141's mempool to treat canonical privacy
  contracts as it treats the canonical paymaster.

`docs/sources.md` lists them. `05-route-frames.md` and `06-route-4337.md` say
where the last three meet this design.

## The actors

| Actor | What it does |
| --- | --- |
| buyer | a wallet that pays for tickets, blinds each request and unblinds each answer; usually the same user as the spender, buying in the background |
| spender | a fresh sender: a frame transaction's sender, or a `UserOperation`'s sender |
| issuers | a committee holding one key in shares, $t$ of $n$; any $t$ can answer a request, and no one holds the key whole |
| issuer contract | one per chain: the key registry, the purchase records, the checked answers, the escrow, the bond, and the refills of the payers |
| payer | one per key and route: a frames ticket paymaster or an ERC-4337 ticket paymaster, which checks a ticket and pays at most $D$ for the transaction carrying it |
| mempool node | checks a ticket before it simulates the transaction that carries it, and holds at most one pending transaction per ticket |
| read server | answers a private read of account state in exchange for a ticket under the same key whose payer field names the server instead of a payer (`09-reads.md`) |

## A ticket's life

1. **Register.** The issuers register a key with the issuer contract: its
   scheme, public key, epoch window, $D$, $f$ and a bond. The contract checks
   the key against its scheme's rules (`02-schemes.md`). The key is fixed for
   its window.
2. **Buy.** The buyer builds the ticket's message $m$ (`01-ticket.md`), blinds
   it into a request, and calls `buy` with the request and $D + f$. The
   request reveals nothing about $m$.
3. **Answer.** Any $t$ issuers answer the request. The combined answer is
   posted to the issuer contract, which checks it against the request and the
   key before it accepts it. Only then does $D$ move to the key's escrow and
   $f$ to the issuers' fees. An unanswered request can be expired after $B$
   blocks, which refunds $D + f$ and burns part of the bond
   (`03-issuance.md`).
4. **Unblind.** The buyer unblinds the answer into the ticket: a signature by
   the key on $m$. It checks the ticket against the key before it keeps it.
5. **Spend.** A fresh sender attaches the ticket to a transaction and has the
   one-time key $\kappa$ that $m$ names sign the transaction. A mempool node
   checks the ticket and the binding before it simulates (`07-admission.md`).
   The route's payer checks both again on chain, pays at most $D$, and marks
   the ticket spent (`05-route-frames.md`, `06-route-4337.md`).
6. **Settle.** Anyone refills a payer from the key's escrow, at most once a
   block and up to a cap of $K$ tickets' worth (`04-escrow-and-caps.md`). The
   issuers withdraw their fees, and their bond once the window and a hold
   have passed, unless a forgery was shown, which burns it. Nobody withdraws
   the escrow.

## What is fixed and what is left open

The format fixes everything the payers and the escrow depend on:
- the message;
- the binding to a one-time key;
- the spent rules;
- the key registry;
- the escrow and its count;
- the caps;
- the expiry rule;
- an interface with bounded gas.

It leaves the blind signature scheme open, behind four functions and three
constants (`02-schemes.md`). The scheme comes from the registered key, never
from the ticket or the transaction. The issuers choose a key, but not the
scheme: wallets hold the list of schemes they accept. Blindness protects the
buyer from the issuers, and nothing on chain shows when it fails, so the
issuers must not be the ones who pick the scheme. This follows the split that
EIP-8184 (LUCID) makes for an encrypted mempool, which fixes what every node
must agree on and leaves the encryption scheme open.

Threshold blind BLS is the default and the only scheme Phase 1 builds.
Blind Schnorr is specified as the second entry, for chains or wallets that
want verification by `ecrecover` alone. It allows only one open request per
key at a time (`02-schemes.md`, section 4.2).

## What the design does not do

- It does not hide that you bought. A purchase is a public transaction.
  What is hidden is which ticket you later spend. A buyer who spends right
  after buying is linked by timing.
- Its crowd is the buyers under one key. A key's anonymity set is the
  tickets issued under it and spent in its window. One key per denomination
  and epoch keeps that set from splitting further. The set is only as large
  as the market under that key.
- It does not hide what the transaction does, only who paid for it.
- BLS is not post-quantum. Blindness is perfect, so past purchases stay
  unlinkable against a quantum adversary. Unforgeability is not: a quantum
  forger could mint tickets. The escrow and the caps bound that loss to one
  key's pot, and a key lives for one epoch window. The successor is a
  zero-knowledge ticket, and the scheme interface leaves room for it. Phase
  7 explored a ticket checked by hashing alone, scheme `0x05`
  (`10-hash-ticket.md`); its blindness is computational, so it is not
  listed.
- The issuers are a new party to trust, for liveness and for the money:
  $t$ colluding issuers can mint tickets, bounded as above. They cannot link a
  ticket to its buyer, however many collude, because blindness is perfect.
