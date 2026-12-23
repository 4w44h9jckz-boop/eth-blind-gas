# 03. Issuance

Tickets are bought and answered through one issuer contract per chain. The
issuers sign off chain, and the contract checks each answer before it takes
the buyer's money. A purchase is therefore a fair exchange, and the
purchases recorded on chain are the only record of what each buyer is owed,
which every issuer reads.

## 1. The issuer contract

| Call | Who | What it does |
| --- | --- | --- |
| `register(scheme, pk, start, end, D, f, B, b)` | the issuers' registrant | runs `checkKey`, applies the overlap rule of `01-ticket.md`, section 1, takes the bond as the call's value, and records the key under $\chi$. It refuses unless $0 <$ `start` $<$ `end`, $D$, $B$ and $b$ are not zero, and the bond is at least $b$ |
| `deployPayer(chi, route)` | anyone | deploys the key's payer for a route with `CREATE2`, using the route's template as init code and a salt made from $\chi$ and the route, so its address follows from $\chi$ (`07-admission.md`, A-1). On the ERC-4337 route, the call's value becomes the payer's EntryPoint stake |
| `buy(chi, req)` | anyone | takes exactly $D + f$, runs `checkRequest`, refuses outside `start` to `end`, once the key is stopped, or once its bond is below $b$, and records the hash of the request with its buyer and block. It names no route, because the route is inside $m$ |
| `answer(chi, ids, reqs, resps)` | anyone, usually one issuer for the committee | takes the requests again and checks each against its recorded hash; checks the answers to the open ones in one weighted pairing check, halving down to the bad ones; for each correct answer it moves $D$ to the key's escrow and $f$ to its fees, and logs the answer. A request whose answer is wrong stays open |
| `expire(id)` | anyone | once a request has been open more than $B$ blocks, refunds $D + f$ to its buyer and burns $b$ of the key's bond, or what is left of it. A refund the buyer's address refuses is held for it to withdraw |
| `topUp(payer)` | anyone | refills either of a key's payers from its one escrow, until the key's spending window ends; trips the circuit breaker instead if the key's payers have redeemed more tickets than were issued (`04-escrow-and-caps.md`) |
| `proveForgery(payer, pays)` | anyone | trips the circuit breaker on evidence of a forgery, and burns the whole bond (`04-escrow-and-caps.md`, section 3) |
| `declareCompromised(chi)` | the registrant | stops the key's sales and refills |
| `withdrawFees(chi)` | the registrant | sends the key's accrued fees to the registrant |
| `withdrawBond(chi)` | the registrant | returns what is left of the bond after `end` $+ G$ and a hold of seven days, once no request is open (section 2) |
| `unlockStake(payer)`, `withdrawStake(payer)` | whoever staked the payer | after `end` $+ G$, unlocks and then withdraws an ERC-4337 payer's stake |

Events log every registration, purchase, answer, expiry and refill, with the
request and the answer in full. A wallet reads its answer from the log.

The contract stores the hash of a request rather than the request. A request
is a G1 point, 128 bytes in EIP-2537's encoding, so storing it would take four
storage slots per purchase. The answering call carries the requests again in
its calldata instead, and the contract checks them against the hashes.

The issuers' log is the contract. A blinded request carries nothing that
lets an issuer match it to another. An issuer that counts only its own
answers cannot tell a quorum it joined from one it did not. A buyer that sends
each request to a different quorum would collect more tickets than it paid
for. kohaku-rs's `frame-ticket` crate shows this happening
(`docs/sources.md`). Here, each answer settles one paid request recorded on
chain, so a buyer gets exactly one ticket per purchase, whoever answered.
Phase 1 ran both rules on shares from Commonware's key generation, with each
request sent to a different quorum of $t$ among $n$ issuers. Issuers that
counted their own answers gave $n / t$ times the tickets paid for, in each of
four runs. Issuers that answered only recorded requests, each once, gave
exactly the tickets paid for (`results/phase-1/over-issuance.json`).

The answer is checked before the money moves. With the default scheme,
`checkAnswer` is the pairing check $e(S, g_2) = e(B, \mathrm{pk})$. A batch of
answers is checked in one pairing check, under coefficients the contract
derives by hashing the whole batch (`02-schemes.md`, section 4.1).

## 2. Expiry and the bond

A request left unanswered for more than $B$ blocks can be expired by anyone.
The buyer gets back $D + f$ exactly. The key's bond loses $b$. A key whose
bond falls below $b$ sells no more.

- The bond is burned, not paid to the buyer. If it were paid to the buyer,
  a buyer could profit from keeping the issuers offline.
- A refusal to issue is public and costs the issuers. With the default
  scheme, any well-formed request can be answered. An expiry means the
  issuers were down or chose not to answer that buyer, and either costs them
  $b$. A key's issuers MAY apply a policy to buyers at purchase. That policy
  sees the buyer, and pays for each refusal. The spend stays blind whatever
  the policy.
- The bond sizes the cost of censoring. Phase 2 proposes $B$ = 300
  blocks, an hour at 12-second slots, and $b$ = 0.03 ether
  (`results/phase-2/parameters.json`). An hour lets a committee batch its
  answers: on a local Prague chain an answer alone used 279,367 gas, and a
  batch of 16 used 53,421 a ticket (`results/phase-2/gas.json`, receipts,
  which move by tens of gas between runs with the random requests in their
  calldata). At 100 gwei, an answer alone costs 0.0279 ether, so $b$ above
  that makes refusing a buyer cost the issuers more than answering.
- $B$ is set by batching and outages, not by speed. Phase 5 ran a
  committee's daemon against a chain with a block a second. It answered each
  purchase within 1 to 3 blocks, and a request waited at most about 3 seconds
  from the daemon seeing it to its answer's inclusion, most of it the
  daemon's own wait to fill a batch (`results/phase-5/committee.json`). A
  committee that is up answers far inside $B$ = 300 blocks. A long $B$ gives
  time to fill a batch, which lowers the cost per ticket: the daemon's batch
  of 16 used 53,414 gas a ticket, and its batches of 2 at least 145,983. It
  also gives time to ride out an outage without burning $b$. Phase 5 keeps
  the proposal.
- The bond comes back if nothing went wrong. `withdrawBond` returns what
  is left of it to the registrant once `end` $+ G$ and a hold of seven days
  have passed and no request under the key is open. A shown forgery burns all
  of it first (`04-escrow-and-caps.md`, section 3). Burning a bond that would
  never have come back would cost the issuers nothing more, which is why it
  is returned otherwise. The hold leaves time to show a forgery with tickets
  left unspent at the end of the window.

## 3. The committee behind a key

- **Key generation.** The issuers run a distributed key generation for each
  key, so no one ever holds $x$ whole. This repository uses Commonware's
  (`commonware-cryptography`'s `dkg` module, its `feldman_desmedt`
  protocol), as kohaku-rs's `frame-ticket` crate does, with a quorum of
  $n - \lfloor (n-1)/3 \rfloor$ of $n$ members
  (`crates/ticket-issuer/src/dkg.rs`).
- **Answering.** Each issuer watches the contract's purchases and answers the
  open requests in order: $S_i = x_i \cdot B$. Any issuer can combine $t$
  answers and post them. Section 3.1 describes the daemon that does this.
- **Blame.** Each partial answer is checkable against that issuer's public
  share, $e(S_i, g_2) = e(B, \mathrm{pk}_i)$, so an issuer that answers
  wrongly is identified. Section 3.2 makes that evidence others can check.
- **Handing the key on.** A committee can reshare $x$ to a new committee
  without changing $\mathrm{pk}$, so the payers and every node's check stay the
  same. With linear secret sharing, an old quorum that kept its shares can
  still sign after the handoff. Ending the old committee's power then rests
  on its members erasing their shares, which nothing enforces. Section 3.3
  measures both.
- **Who registers.** The registrant is an account the committee controls
  jointly, such as a threshold or multisig account. It receives fees and
  posts nothing secret.

### 3.1 The daemon

`ticket-issuerd` (`crates/ticket-issuer/src/bin/ticket-issuerd.rs`) is one
committee's answering loop. It is configured with the committee's history,
the chains it watches, and for each the issuer contract and the $\chi$s it
answers for. Then:
1. it replays the history (a key generation and then each reshare, from
   their seeds) into the current members' shares. A history that ended in
   another key would show at once, since the contract checks every answer
   against the registered one;
2. it reads the contract's `Bought`, `Answered` and `Expired` logs, and keeps
   the purchases still open, in the order they were bought;
3. it drops a purchase from a buyer its policy refuses. The refusal costs the
   committee $b$ once the request expires (section 2);
4. each member computes its partial answer and signs it (section 3.2), and
   the daemon checks every partial, blames the wrong ones, combines a quorum
   of correct ones and checks the result against $\mathrm{pk}$;
5. it posts the answers in one call to `answer` once it holds `batch_max` of
   them, or once the oldest has waited `batch_wait`, and records the receipt.

It logs each step as one JSON line, and never logs the poster's key. Here the
members run in one process, one thread each; a deployment puts each on its
own machine, and only the partials and their signatures cross between them.
The same daemon answers the same key on two chains at once: Phase 5 ran it on
the ERC-4337 chain and the frames chain with one public key registered on
both (`results/phase-5/committee.json`).

### 3.2 Blame with evidence

A member signs its partial answer with its identity key, the Ed25519 key
Commonware's key generation already names it by, over

$$\chi \Vert \mathrm{id} \Vert B \Vert i \Vert S_i$$

under the namespace `ETH_BLIND_GAS_PARTIAL_V1`, with `id` the purchase's 8
bytes, $B$ the 128-byte request, $i$ the member's 4-byte index and $S_i$ its
128-byte answer (`crates/ticket-issuer/src/blame.rs`). Anyone holding the
committee's public output, which the key generation publishes, can check a
signed partial:
- a valid signature over an answer that fails $e(S_i, g_2) = e(B, \mathrm{pk}_i)$
  is evidence that member $i$ answered wrongly (`WrongAnswer`);
- a signature that does not verify blames no one (`Unsigned`), so evidence
  cannot be made against a member by relabelling another's partial.

The daemon checks every partial before it combines, and combines only
correct ones. A wrong member costs a request nothing while a quorum of
correct members answers. Phase 5 made one member of the second committee
answer wrongly every time: the daemon blamed it on each request it saw, and
every batch was still accepted. The evidence is kept in
`vectors/phase5-run.json`, and `crates/ticket-read/tests/phase5_run.rs`
checks it offline. What a blamed member loses is open (section 6).

### 3.3 Resharing, measured

A reshare runs the same protocol with the old members as dealers, each
dealing from its old share, and the new members as players. Phase 5 ran a key
generation and then a reshare for several sizes, five runs each, all members
in one process with no network (`results/phase-5/reshare.json`):

| Committee | Quorum after | Messages | Bytes | Bytes, commitments broadcast once | A member's work, ms | One process, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 to 4 | 3 | 48 | 9,264 | 5,796 | 6.8 | 22 |
| 4 to 7 | 5 | 84 | 21,192 | 9,648 | 8.9 | 48 |
| 7 to 7 | 5 | 147 | 37,086 | 16,884 | 15.4 | 82 |
| 7 to 10 | 7 | 210 | 66,024 | 23,625 | 18.2 | 138 |
| 10 to 16 | 11 | 480 | 211,560 | 53,010 | 34.6 | 417 |
| 16 to 16 | 11 | 768 | 338,496 | 84,816 | 57.6 | 647 |
| 16 to 31 | 21 | 1,488 | 1,130,016 | 161,856 | 84.4 | 1,979 |

Messages are counted between members: from each dealer to each player, a
public commitment and a private share, and from each player an
acknowledgement back; each dealer then publishes one signed log. A member's
work is the slowest dealer's plus the slowest player's, plus checking every
log once, which is what a member waits on when the members run in parallel.
Times are the median of the five runs, on one core of the machine the run
names; the network's round trips come on top.

In every run:
- the key did not change, and the new committee signed;
- an old quorum still signed after the reshare, under the same key;
- a quorum mixing old and new shares did not.

The handoff is cheap, and it does not take signing power from the old
committee. Phase 5 showed this on chain too: after the key had passed from
the first committee to the second and then the third, the first committee
answered a new purchase on each chain, and both tickets were spent, one on
each route (`results/phase-5/committee.json`). Nothing on chain tells its
answers from the current committee's. An old quorum that kept its shares is
one more set of $t$ colluding issuers, bounded as `08-threats.md` says.

Erasure can at least be tied to a signal. Note 000001 of
`anthropics/crypto-notes` (at commit `a9d52cd`,
`ideas/across/old-shares.md`, "The erasure rule", read 2026-12-23) gives
one. Each new member checks its share, stores it durably and only then
sends the others an echo that names the sharing; a report on the new
committee, carrying an order number higher than any assigned before for the
key, is signed; and an old member that sees the signed report destroys, in
one step, everything it holds for lower-numbered committees. The note's
first form has the new committee sign the report under the group key, in a
message domain that no application can get approved. That form does not
fit a blind key: every purchase is an evaluation $x \cdot B$ at a point the
buyer chooses, so a buyer can obtain the group key's signature on any
report it writes, and with it make members erase before the new shares are
safe. The note's second form fits: each new member signs its echo with its
own key, as each dealer already signs its log, and $f + 1$ old members that
dealt sign as well, with $f = \lfloor (n-1)/3 \rfloor$ for an old committee
of $n$, all over the key, the committee and its number. Either form gives
members a trigger, not a guarantee: a member that does not erase still
signs.

### 3.4 Reveals, counted

In Commonware's protocol a dealer waits for each player's acknowledgement
of its dealing, and reveals in its signed log the dealing of every player
whose acknowledgement did not reach it in time. A share revealed this way
is public. `08-threats.md`, section 1, sets out what $f$ Byzantine members
can build from such reveals across reshares when honest members'
acknowledgements arrive late. Since Phase 8, every round counts the shares
that could be known, from public data only, after the dealers' logs are
fixed and before any member finalizes (`crates/ticket-issuer/src/reveals.rs`;
`decisions/0032` on the branch `plan`). Let $t$ be the new committee's
quorum, so that each dealing has degree $t - 1$, $f_d$ the faults the old
committee tolerates and $f_p$ those of the new one.
- A selected dealer is *fixable* if its previous share was marked by the
  last round's count and its log revealed at least $t - 1 - f_p$ dealings.
  With the dealings sent to $f_p$ Byzantine players, that is $t$ points of
  the polynomial it dealt from.
- A player is *marked* if at most $f_d$ selected dealers neither revealed
  its dealing nor are fixable. Those few could be Byzantine and hand their
  dealings over.

The count assumes nothing about who is Byzantine, so it can mark a share
that no one knows. It does not see a share leaked some other way.

**The refusal.** A round in which the count marks any player is not
finalized: every member keeps its current share, and the reshare may be
tried again under a new round number. After three refused attempts in a
row for one key, the committee asks for a fresh key generation under a new
key. The rule refuses at the first marked share, and not once the count
could reach $t$, because reveals alone never reach it: they leave the
adversary at most $f$ honest shares of a round besides its own $f$, one
short of $2f + 1$ (the module documentation cited in `08-threats.md`,
section 3). What they change is how many more shares the key needs: $f + 1$
without them, one with them. A refused round exposes no share in use, since
points of a dealing whose constant term is unknown do not fix it. The
daemon replays its committee's history with the count on, and a round of
that history that the count would refuse stops the replay with the marked
players named (`crates/ticket-issuer/src/dkg.rs`).

**The harness.** `ticket-reveals` (`crates/ticket-issuer/src/harness.rs`)
plays $f$ Byzantine members of a committee of $3f + 1$ that reshares its key
to itself, six reshares a run. They follow the protocol, acknowledge every
dealing, reveal nothing and pool what they hold. The adversary also controls
delivery: it delays chosen honest acknowledgements, so that the dealers
reveal those dealings, and chosen dealers' logs, so that the selection is
the one it wants. With no honest share known, it has $f + 1$ honest dealers
selected, each revealing the dealings of the other $f$ honest members. Once
it knows $k \le f$ honest shares, it has their holders selected with
$f + 1 - k$ more honest dealers, which reveal the dealings of the $f$ honest
members left out; each known holder spends its $f$ reveals on the other
honest members, which fixes its polynomial. From every dealing to a
Byzantine player, the Byzantine dealers' polynomials, every revealed dealing
and every share it knows, the harness works out each dealing and share it
can by interpolation, checks each against the true value, and tries the key
against the public key. The key is generated with every acknowledgement in
time; the attack is on reshares. The runs, with the count off and on
(`results/phase-8/reveals.json`):

| Run | Members | Count | Honest shares worked out, in use | Not listed by Commonware | Not marked | The key | Refused | Fresh keys |
| --- | ---: | --- | --- | ---: | ---: | --- | ---: | ---: |
| reveals | 4 | off | 6, one each reshare | 5 | 0 | not in six reshares | 0 | 0 |
| reveals | 4 | on | none; 6 of refused rounds | | | no | 6 of 6 | 2 |
| reveals | 7 | off | 12, two each reshare | 10 | 0 | not in six reshares | 0 | 0 |
| reveals | 7 | on | none; 12 of refused rounds | | | no | 6 of 6 | 2 |
| reveals and one leak | 4 | off | 1 | 0 | 0 | the first reshare | 0 | 0 |
| reveals and one leak | 4 | on | 5; 1 of a refused round | 5 | 5 | no | 1 | 0 |
| reveals and one leak | 7 | off | 2 | 0 | 0 | the first reshare | 0 | 0 |
| reveals and one leak | 7 | on | 10; 2 of a refused round | 10 | 10 | no | 1 | 0 |

- **Count off.** The harness worked out $f$ honest shares in every reshare:
  in the first, from $f + 1$ reveals each, which Commonware lists; from the
  second on, from the known holders' fixed polynomials and one reveal each,
  which it does not. The count marked every one. The key did not fall in
  six reshares: the adversary held $2f$ shares of each sharing, one short of
  $2f + 1$. Every share worked out was checked against the true one.
- **One leak, count off.** One honest member's share, of the first reshare
  with reveals, given to the adversary after it, gave the key in that
  reshare.
- **Count on.** Every attacked reshare was refused before any member
  finalized, and the committee asked for a fresh key after the third and
  the sixth. The would-be shares of a refused round, $f$ honest ones, are
  held by no member; with the Byzantine members' own, they are $2f$ points
  of a polynomial of degree $2f$, and the key did not follow from them.
- **One leak, count on.** The first reshare was refused, so the share
  leaked is the one its holder kept. From the second reshare on, the
  harness fixed that holder's polynomial and worked out $f$ honest shares a
  reshare, none of which the count marked, since it cannot see the leak;
  the key did not fall, as the adversary held $2f$ shares of each sharing.
  The record said before any run that the count does not see a leak
  (`decisions/0032`, item 2). Read as written, the plan's first test of
  what would show this wrong, a share worked out that the count had not
  marked, is met in these runs. In the runs with reveals alone it is not.
- **Every acknowledgement in time, count on.** Phase 5's history
  `4:1:71/5:2:72/7:3:73`, and committees of 4, 5 and 7 each resharing to
  itself six times: no dealer revealed, nothing was marked, and no round
  was refused. The replayed committees are those Phase 5 ran.
- **One member silent**, added after those runs to show the cost below: at
  4 and at 7 members, a member that acknowledged nothing was marked and the
  round refused; the retry that left it out of the players passed, under
  the same key.

**What the count costs.** A member that does not acknowledge, crashed or
Byzantine, has its dealing revealed by every honest dealer, which marks it.
So one Byzantine member that stays silent makes a round refused, and a
reshare must not list as a player a member that cannot answer: it should
reshare to a committee without it (`decisions/0032`, item 5). Under an
adversary that keeps delaying acknowledgements, every reshare is refused,
and a fresh key every three attempts is a new key to buyers, with a crowd
that starts again.

Commonware 2026.11.0 also has a non-interactive key generation and reshare,
its `dkg::golden` module, marked ALPHA there. Each dealer publishes one
message that anyone can check and from which each player recovers its
share, so there is no acknowledgement and nothing to reveal. It is not built
here.

## 4. What issuance reveals

The purchase is public: who bought, under which key, when and how many. The
request and the answer are blinded and reveal nothing about $m$. A buyer that
buys right before it spends is linked by timing. A wallet SHOULD keep a stock
of key-mode tickets bought in the background, and SHOULD let some time pass,
drawn at random, between a purchase and the spend of the ticket it bought.

## 5. Alternatives considered

Answers checked on chain are the default. Phase 2 prices two alternatives
beside it (`results/phase-2/alternatives.json`). Checked on chain, an answer
alone costs 287,598 gas of execution, and 57,700 a ticket in a batch of 16.
In both alternatives, the purchase and its blinded request are still
recorded on chain. The count stays exact as long as each issuer answers only
requests recorded there.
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
  refund, and saves the check when no one cheats: an estimated 153,552 gas
  for an answer alone and 31,472 a ticket in a batch of 16, the measured
  answer call less its measured weighted check. A challenge costs 105,397
  gas. The settlement after the window needs a second write per request, or
  a lazy settlement on refill, which is not built here.
- **Issuance one session at a time.** This is required for blind Schnorr
  (`02-schemes.md`, section 4.2), and unnecessary for the default scheme.

## 6. Open in this document

- The bond's size. Since a shown forgery burns it, a bond at least the key's
  pot makes a forgery cost the issuers at least what it can take
  (`04-escrow-and-caps.md`, section 3). Whether the contract caps the pot at
  the bond, or a wallet refuses to buy past it, is still open: Phase 5 did
  not decide it.
- What a blamed member loses. The evidence of section 3.2 is checkable by
  anyone, but nothing on chain takes it: the contract knows the committee's
  key, not its members. A bond per member, slashed on evidence, would need
  the members' public shares registered with the key.
- Erasing old shares after a reshare (section 3.3). Nothing enforces it.
- Which members a retry leaves out after a refusal (section 3.4). A member
  that stays silent is marked and has to be left out, but under delayed
  acknowledgements honest members are marked too, and leaving them out
  shrinks the committee.
