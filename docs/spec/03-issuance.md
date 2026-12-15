# 03. Issuance

Tickets are bought and answered through one issuer contract per chain. The
issuers sign off chain, and the contract checks each answer before it takes
the buyer's money. So a purchase is a fair exchange, and the purchases
recorded on chain are the one count of what each buyer is owed, which every
issuer reads.

## 1. The issuer contract

| Call | Who | What it does |
| --- | --- | --- |
| `register(scheme, pk, start, end, D, f, B, b)` | the issuers' registrant | runs `checkKey`, applies the overlap rule of `01-ticket.md`, takes the bond as the call's value, and records the key under $\chi$ |
| `deployPayer(chi, route)` | anyone | deploys the key's payer for a route with `CREATE2`, using the route's template as init code and a salt made from $\chi$ and the route, so its address follows from $\chi$ (`07-admission.md`, A-1) |
| `buy(chi, req)` | anyone | takes exactly $D + f$, runs `checkRequest`, refuses after `end`, and records the request with its buyer and block. It names no route, because the route is inside $m$ |
| `answer(chi, ids, resps)` | anyone, usually one issuer for the committee | for each open request in `ids`, runs `checkAnswer`; on success it moves $D$ to the key's escrow and $f$ to its fees, and logs the answer |
| `expire(id)` | anyone | once a request has been open more than $B$ blocks, refunds $D + f$ to its buyer and burns $b$ of the key's bond |
| `topUp(payer)` | anyone | refills either of a key's payers from its one escrow, until the key's spending window ends (`04-escrow-and-caps.md`) |
| `withdrawFees(chi)` | the registrant | sends the key's accrued fees to the registrant |

Events log every registration, purchase, answer, expiry and refill, with the
request and the answer in full. A wallet reads its answer from the log.

**The issuers' log is the contract.** A blinded request carries nothing that
lets an issuer match it to another. An issuer that counts only its own
answers cannot tell a quorum it joined from one it did not. A buyer that sends
each request to a different quorum would collect more tickets than it paid
for. `kohaku-frame-ticket` shows this happening (`docs/sources.md`). Here,
each answer settles one paid request recorded on chain, so a buyer gets
exactly one ticket per purchase, whoever answered. Phase 1 ran both rules on
shares from Commonware's key generation, with each request sent to another
quorum of $t$ among $n$ issuers. Issuers that counted their own answers gave
$n / t$ times the tickets paid for, in each of four runs. Issuers that
answered only recorded requests, each once, gave exactly the tickets paid for
(`results/phase-1/over-issuance.json`).

**The answer is checked before the money moves.** With the default scheme,
`checkAnswer` is the pairing check $e(S, g_2) = e(B, \mathrm{pk})$. A batch of
answers is checked in one pairing check, under coefficients the contract
derives by hashing the whole batch (`02-schemes.md`, section 4.1).

## 2. Expiry and the bond

A request left unanswered for more than $B$ blocks can be expired by anyone.
The buyer gets back $D + f$ exactly. The key's bond loses $b$. A key whose
bond falls below $b$ sells no more.

- **The bond is burned, not paid to the buyer.** If the buyer were paid, a
  buyer could profit from keeping the issuers offline.
- **A refusal to issue is public and costs the issuers.** With the default
  scheme, any well-formed request can be answered. So an expiry means the
  issuers were down or chose not to answer that buyer, and either costs them
  $b$. A key's issuers MAY apply a policy to buyers at purchase. That policy
  sees the buyer, and pays for each refusal. The spend stays blind whatever
  the policy.
- **The bond sizes the cost of censoring.** Choosing $b$ and $B$ is a Phase 2
  question, measured against how fast a committee answers.

## 3. The committee behind a key

- **Key generation.** The issuers run a distributed key generation for each
  key, so no one ever holds $x$ whole. Phase 1 uses Commonware's
  (`commonware-cryptography`'s `dkg` module), as `kohaku-frame-ticket` does.
- **Answering.** Each issuer watches the contract's purchases and answers the
  open requests in order: $S_i = x_i \cdot B$. Any issuer can combine $t$
  answers and post them. Each partial answer is checkable against that
  issuer's public share, so an issuer that answers wrongly is identified.
- **Handing the key on.** A committee can reshare $x$ to a new committee
  without changing $\mathrm{pk}$, so the payers and every node's check stay the
  same. With linear secret sharing, an old quorum that kept its shares can
  still sign after the handoff. Ephemerality then rests on the old members
  erasing their shares, which nothing enforces. Phase 5 measures resharing and
  records this.
- **Who registers.** The registrant is an account the committee controls
  jointly, such as a threshold or multisig account. It receives fees and
  posts nothing secret.

## 4. What issuance reveals

The purchase is public: who bought, under which key, when and how many. The
request and the answer are blinded and reveal nothing about $m$. A buyer that
buys right before it spends is linked by timing. A wallet SHOULD keep a stock
of key-mode tickets bought in the background, and SHOULD let some time pass,
drawn at random, between a purchase and the spend of the ticket it bought.

## 5. Alternatives considered

Answers checked on chain are the default (`decisions/0003`). Phase 2 prices
two alternatives beside it. In both, the purchase and its blinded request are
still recorded on chain. So the count stays exact as long as each issuer
answers only requests recorded there.
- **Answers off chain.** The issuers send the answer to the buyer directly.
  This was the arrangement in the first frames experiments
  (`docs/sources.md`). It saves the pairing check. But the contract cannot
  tell an answered request from an ignored one, so there is no refund and no
  burn of the bond. A buyer who gets no answer, or a wrong one, must trust
  the issuers.
- **Answers posted unchecked, with a challenge.** An issuer posts the answer
  without the contract checking it, and the money moves once a challenge
  window has passed. Within the window, anyone can show the answer wrong with
  the pairing check, which refunds the buyer and burns $b$. This keeps the
  refund, and saves the check when no one cheats.
- **Issuance one session at a time.** This is required for blind Schnorr
  (`02-schemes.md`, section 4.2), and unnecessary for the default scheme.

## 6. Open in this document

- $B$, $b$ and the bond's size, in Phase 2.
