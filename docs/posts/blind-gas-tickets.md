# Blind Gas Tickets on Frames and ERC-4337

> Thanks [names] for useful discussion and feedback.

## TLDR;

This post follows [Ephemeral Rollup: The New "L1.5" of Ethereum](https://ethresear.ch/t/ephemeral-rollup-the-new-l1-5-of-ethereum/26187), where gas-less payments with blind gas tickets were the first of three directions we sketched. Here we build that direction and measure it: one ticket format, issued blindly by a committee through an issuer contract that holds the money, and spent on both [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transactions and [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) (EntryPoint v0.9). A ticket checked by hashing alone, a first step towards a post-quantum ticket, is left to a follow-up post.

> We have an accompanying [repo](https://github.com/4w44h9jckz-boop/eth-blind-gas/tree/ef53c9a) with the specification, the code (Rust, Solidity and Yul, TypeScript), the test vectors and every measured result. Everything ran on local chains, and nothing is deployed.

A fresh account that holds no ether cannot pay for its first transaction. The usual fixes link it to someone:
- another account funds it, and the link is on chain
- a sponsoring paymaster checks a signature or an API key, and learns who asked
- a relayer submits it, and learns who sent what

For an address that exists to stay unlinked, such as an [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564) stealth address that has just received a token, or a fresh account withdrawing from a privacy pool, each fix gives that link away.

A blind gas ticket allows:
- a wallet to buy tickets in the open, from any account, ahead of time and in the background
- a fresh account to spend one ticket later, to have its gas paid
- nobody, the issuers included, to tell which purchase paid for which spend, as long as other buyers bought and spent under the same key in the same period

Blind gas tickets were proposed before: Vitalik's [guide to stealth addresses](https://vitalik.eth.limo/general/2023/01/20/stealth.html) has an aggregator selling tickets "encoded using a Chaumian blinding scheme", Toni's [Gas Ticketing](https://hackmd.io/@Nerolation/rkp8LyRUh) has a coordinator fund an unfunded address when a ticket is redeemed, and kassandra's [eth-stealth-gas-tickets](https://crates.io/crates/eth-stealth-gas-tickets) implements them on blind RSA. Each has a single issuer. Here the ticket is a common format checked on chain by two kinds of payer, issued by a threshold of issuers through a contract that holds the money, and checked by the mempool before simulation.

```
 BUYER (any account)                          ISSUERS (any t of n)
 m = 0x01|chi|P|mode|kappa|rho                 x_i: share of x, pk = x*g2
 B = r*H(m)                                          |
      |                                              |
      | buy(B) with D + f                            | S_i = x_i*B
      v                                              v
 [ISSUER CONTRACT] <-- S = sum lambda_i*S_i; e(S, g2) == e(B, pk)?
      |   yes: D -> the pot of key chi, f -> issuers
      |   no answer by a deadline: refund D + f, burn part of the bond
      |
      | refill from the pot, up to K*D, at most once a block
      v
 [PAYER] frames `pay` target, or ERC-4337 paymaster (one pot for both)
      ^
      | checks sigma on m and kappa's signature; marks spent; pays <= D
      |
 [MEMPOOL NODE] the same checks before simulating; one pending tx per ticket
      ^
      | tx + (mode, kappa, rho, sigma = r^-1 * S), signed by kappa
      |
 SPENDER (a fresh account with no ether, usually the buyer's own)

 unlinkable : purchase -> spend, issuers included      [ HOLDS ]
 purchase   : that you bought, when, under which key   [ EXPOSED ]
 tx         : what the transaction does                [ EXPOSED ]
```

> The gas and byte figures below come from local runs at one commit, and will change as EIP-8141 and its clients change. Let us focus more on the mechanism than on the exact costs.

## What Works Today

Nothing is deployed, and nothing is audited. Where each route stands:
- **ERC-4337 works end to end on a local chain.** Two fresh [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) accounts that never held ether each had their first operation paid by a ticket, in bundles of 329,621 and 290,226 gas, one under each of the two spent rules described below, and the first account's next operation, paid from what was left of its ticket, used 69,700 ([lifecycle](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-2/lifecycle.json)). Mainnet has both EIP-2537 and EIP-7702 since Pectra ([EIP-7600](https://eips.ethereum.org/EIPS/eip-7600)), so the protocol already has what this route needs.
- **EIP-8141 is blocked by the draft as written.** A valid ticket-paid frame transaction needs more than the draft's validation budget, and each payer may have only one pending transaction at a node. Our runs on ethrex raised the budget with a node flag; the figures and what we would ask for are below.

Before a real deployment on ERC-4337, four things are missing:
- **bundlers** that allow EIP-2537's precompiles. ERC-7562 already allows them, but we tested only skandha, whose defaults refused the paymaster, and no other bundler
- **admission that refuses duplicates**, as our patched skandha does. Otherwise one buyer, at the cost of one ticket, can hurt the reputation of the paymaster that every buyer under the key shares
- **a committee** that runs the issuer daemon and posts a bond, and an audit of the contracts
- **enough buyers under each key.** A ticket hides among the tickets bought and spent under its key in the same window, so a new key gives little privacy until its market grows. This one is not a technical problem

## The Ticket

Let us first fix the syntax of a threshold blind signature scheme:
- $(\{x_i\}, pk) \leftarrow KeyGen(\lambda, t, n)$
- $(B, r) \leftarrow Blind(pk, m)$
- $S_i \leftarrow Answer(x_i, B)$, and $S \leftarrow Combine(\{S_i\}_{i \in T})$ for any $t$ issuers $T$
- $\sigma \leftarrow Unblind(r, S)$
- $\{0,1\} \leftarrow Ver(pk, m, \sigma)$

A ticket is $\sigma$ on a message that names everything a payer needs:

$$
m = \mathtt{0x01} \Vert \chi \Vert P \Vert \mathrm{mode} \Vert \kappa \Vert \rho \thinspace [\Vert \thinspace \mathrm{slot}]
$$

- $\chi$ identifies the key: a hash of the chain, the issuer contract, the scheme, $pk$, the epoch window, the denomination $D$ and the fee $f$
- $P$ is the payer that may pay for it, one per key and route
- mode is the spent rule: in *slot mode* the ticket names the sender and its nonce, and the protocol's nonce spends it; in *key mode* the payer records $\kappa$ as spent, so a wallet can keep a stock of tickets
- $\kappa$ is the address of a one-time secp256k1 key the buyer chose, which must sign the transaction the ticket pays for, so a copy of that transaction with a covered field changed is not paid for
- $\rho$ is a salt the issuers cannot predict

> Notice that the format is fixed but the signature scheme is not. The scheme sits behind four functions (`checkKey`, `checkRequest`, `checkAnswer`, `verify`), and wallets, not issuers, keep the list of schemes they accept, since nothing on chain shows when blindness fails.

### The Math

The default scheme is Boldyreva's threshold blind BLS ([PKC 2003](https://doi.org/10.1007/3-540-36288-6_3)) on BLS12-381, signatures in $\mathbb{G}_1$ and keys in $\mathbb{G}_2$, checked on chain with [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537):
- the issuers run a distributed key generation, end with shares $x_i$ of $x$, $t$ of $n$, and register $pk = x \cdot g_2$
- the buyer takes a nonzero scalar $r$ and requests $B = r \cdot H(m)$, with $H$ RFC 9380's hash to $\mathbb{G}_1$
- each answering issuer returns $S_i = x_i \cdot B$; any $t$ answers combine to $S = \sum_i \lambda_i S_i$, and the issuer contract checks $e(S, g_2) = e(B, pk)$ before it accepts
- the buyer unblinds $\sigma = r^{-1} \cdot S$, and keeps it only if $e(\sigma, g_2) = e(H(m), pk)$

For any $m$, $B$ is uniform over the nonzero points of $\mathbb{G}_1$, so blindness is perfect: however many issuers collude, even with a quantum computer, a request says nothing about its $m$. In our runs 384 statistical tests on 20,000 requests per message could not tell two messages apart ([uniformity](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-1/uniformity.json)). Unforgeability is not post-quantum: a quantum forger could mint tickets, though the pot below bounds what it can take.

## Issuing on Chain

The buyer calls `buy` with $B$ and $D + f$, and any $t$ issuers answer. The issuer contract checks the combined answer with one pairing check, and only then moves $D$ to the key's pot and $f$ to the issuers. A request left unanswered past a deadline refunds the buyer and burns part of the issuers' bond. So the purchases on chain are the only record of what is owed, and a buyer gets exactly one ticket per purchase.

> Reality check: Counting off chain does not work. When each issuer counted only its own answers, buyers got $n/t$ times the tickets they paid for ([over-issuance](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-1/over-issuance.json)).

Payers are refilled from the pot up to $K \cdot D$, at most once a block. A circuit breaker stops refills and sales, and burns the bond, when redemptions outnumber the tickets issued, or when someone shows unspent tickets that, with the redemptions, outnumber them. So $t$ colluding issuers can forge, but a forgery takes at most one key's pot, and once shown it burns their bond.

An answer checked on chain costs 279,367 gas, or 53,421 per ticket in a batch of 16 ([gas](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-2/gas.json)), and a key's whole life, from deployment to the bond's withdrawal, ran in 51 transactions ([lifecycle](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-2/lifecycle.json)).

## Spending on Two Routes

One pot serves both routes, and $P$ is inside the blinded message, so a purchase does not reveal where its ticket will be spent.

**On EIP-8141**, the payer is a `pay` frame target: a fixed Yul template followed by 352 bytes of terms (the key, $\chi$, $D$ and the end of the window). It reads no storage and no balance, calls only precompiles, and lets ether out only as payment for a transaction. A fresh sender spends in slot mode:

```
[0] PROOF    SECP256K1_VERIFIER   the sender's signature over the sig hash
[1] PROOF    SECP256K1_VERIFIER   kappa's signature over the sig hash
[2] VERIFY   EXPIRY_VERIFIER      a deadline within the key's window
[3] VERIFY   the sender           only_verify: default code approves execution
[4] VERIFY   the payer            pay: the ticket, HASCLAIM(kappa); approves payment
[5] SENDER   any                  the user's call, e.g. an ERC-20 transfer
[6] DEFAULT  the payer            post-op
nonce:       the slot the ticket names
```

> The draft's mempool matches this as its "Basic Transaction" through a paymaster, `[only_verify, pay]`. On ethrex patched to the draft, fresh senders were paid; the `pay` frame used 125,010 gas of execution and 183,600 of state gas, the cost of creating the sender's account ([direct](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-4/direct.json)).

**On ERC-4337**, the payer is a staked paymaster on EntryPoint v0.9. $\kappa$ signs `userOpHash`, and its signature travels in `paymasterSignature`. In key mode the paymaster records $\kappa$ as spent, and `postOp` credits what is left of $D$ to the sender's deposit, which pays for its next operation. Validation needs 186,329 gas in key mode and 164,033 in slot mode, under ERC-7562's 500,000, of which the ticket check is 122,992 ([gas](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-2/gas.json)). Through the bundler skandha, a fresh [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) account's first spend was included in a type-4 bundle, and its next operation was paid from the credit ([first spend](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-3/first-spend.json)).

### The mempool

A key-mode ticket's holder can sign many operations with $\kappa$, from different senders, and each passes validation alone. Our admission profile checks the ticket and the binding to $\kappa$ before simulation, holds at most one pending transaction per ticket, and recognises a payer by its code, so nobody keeps a list of payers. It has a Rust reference with shared vectors, and runs as [patches](https://github.com/4w44h9jckz-boop/eth-blind-gas/tree/ef53c9a/skandha) to skandha's ERC-4337 mempool and frame pool.

> Reality check: Without the profile, a second operation under one ticket made skandha drop a whole bundle, two other users' valid operations included. With it, every duplicate was refused before simulation ([attacks](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-3/attacks.json)).

## Committees and Reads

A committee hands its key on by resharing, and $pk$ stays the same: three committees of 4, 5 and 7 members, under one key reshared twice, issued tickets spent on both routes, and a member that answered wrongly was blamed with signed evidence ([committee](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-5/committee.json)). A ticket can also name a read server instead of a payer and pay for a private read of account state ([SimplePIR](https://eprint.iacr.org/2022/949)), so reads and gas share one crowd; 20,000 requests of each kind did not tell the two apart ([read crowd](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-5/read-crowd.json)).

## What Went Wrong

Before each piece of work we wrote down what would show its claim wrong. Three results did:
- **The first circuit breaker did not bound a forgery.** It counted redemptions only, so it tripped only once the pot was empty: a forger drew 92.5% of the value issued with 8 tickets bought ([forgery](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-2/forgery.json)). Evidence of unspent tickets now trips it too.
- **skandha's defaults refused the paymaster, and not because of the ticket.** Its tracer allowed precompiles 0x01 to 0x09, and the hash to the curve calls 0x10, EIP-2537's map to $\mathbb{G}_1$. [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562)'s OP-062 already allows up to 0x11, and with that list the operation went through.
- **Our first frames profile burnt valid tickets.** A malformed transaction under a valid ticket failed in simulation, and the ticket was burnt ([first run](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-4/skandha-first-run.json)). The profile now checks the payer's required shape first.

> Reality check: One more we knew before starting. Under EIP-8141's `MAX_VERIFY_GAS` of 100,000, a node refuses every valid ticket-paid frame transaction: the validation prefix needs 138,161 gas, and the pairing check alone is 102,900 at EIP-2537's prices ([direct](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-4/direct.json)). Our runs raised it with a node flag. And with one pending transaction per non-canonical paymaster, a key's whole market would spend one ticket at a time at each node ([skandha](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-4/skandha.json)).

## Asks for EIP-8141 and ERC-7562

For EIP-8141 ([note](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/docs/notes/eip-8141.md)):
- **a validation budget that fits the check**, about 140,000 gas; the 400,000 or so for canonical-contract frames proposed in [Frame Transactions and the Three Gates to Privacy](https://ethresear.ch/t/frame-transactions-and-the-three-gates-to-privacy/24666) covers it
- **a canonical ticket paymaster template**, recognised by its code as the canonical paymaster is, with each key's terms after it
- **a pending count bounded by reservation:** a payer holds at most $K \cdot D$, so the draft's reservation rule already limits it to $K$ pending transactions, not one
- **[EIP-8298](https://eips.ethereum.org/EIPS/eip-8298)'s immutability scan on the template only:** the payer never runs its terms, yet for 27.1% of 100,000 random keys the terms hold an `0xA7` byte that a scan of the whole code reads as `SETCODEFROM` ([scan](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/results/phase-6/setcodefrom-scan.json))

For ERC-7562 ([note](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/ef53c9a/docs/notes/erc-7562.md)):
- **a use-once key a paymaster can declare**, under which the mempool holds at most one pending operation. Today a duplicate fails in the bundle and counts against the paymaster, so one buyer, for the price of one ticket, can hurt the reputation of a paymaster that every buyer under the key shares
- **a test for each precompile OP-062 allows**, so a bundler that is behind the rule finds out before a deployed paymaster does

## Retrospective

- the ticket format is fixed and the scheme sits behind a small interface; the default, threshold blind BLS, is perfectly blind and checked on chain
- issuance is a fair exchange on chain: money moves only against a checked answer, and an unanswered request is refunded
- the money sits in a pot per key, so a forgery takes at most one pot, and once shown burns the bond
- one format and one pot serve EIP-8141 and ERC-4337, so a purchase does not reveal its route
- the mempool checks a ticket before simulating it, one pending transaction per ticket
- it does not hide that you bought, or what your transaction does; spending right after buying links the two by timing, and a small market under a key gives a small crowd
- the issuers are a new party, trusted for liveness and, up to one key's pot, for the money; an old committee can still sign with its shares unless its members erase them
- BLS tickets stay unlinkable against a quantum adversary, but one could forge them, up to one key's pot; a follow-up post tries a ticket checked by hashing alone

As the drafts stand, EIP-8141's validation budget refuses ticket-paid frame transactions and its pending limit lets each payer have one at a time, and ERC-7562 lets one buyer damage a shared paymaster's reputation. Feedback on the asks above is very welcome.
