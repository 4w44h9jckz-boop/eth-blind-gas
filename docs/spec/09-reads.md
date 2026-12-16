# 09. Reads paid with a ticket

A wallet that reads its own balance from an RPC node tells the node which
account is its own. Private information retrieval (PIR) answers a read without
the server learning what was read. But someone has to pay the server, and
paying from an account tells it who reads, when and how often. Here a read is
paid with a ticket of this repository's format, bought under the same key as
gas tickets. So a read purchase is a ticket purchase, and reads and gas share
one crowd.

exp-frames experiment 37 built this first, with its own read-ticket message
under a namespace of its own (`docs/sources.md`). This document keeps its
shape and changes the ticket: a read ticket is a ticket of `01-ticket.md`.
`crates/ticket-read` implements it.

## 1. The read ticket

A read ticket is a key-mode ticket whose payer field names the read server
$S$:

$$m = \mathtt{0x01} \Vert \chi \Vert S \Vert \mathtt{0x01} \Vert \kappa \Vert \rho$$

106 bytes, as for any key-mode ticket (`01-ticket.md`, section 2).
- **It is bought and answered as every ticket is.** The buyer calls
  `buy(chi, req)`, which names no route, and the key's committee answers it
  under the same $\chi$ and the same $\mathrm{pk}$. The wallet derives
  $\kappa$, $r$ and $\rho$ from its seed with $P = S$ and key mode
  (`01-ticket.md`, section 3.1).
- **Key mode, because a read has no slot.** A read has no sender and no nonce.
  The server keeps a record of the $\kappa$s it has seen, as a key-mode payer
  does.
- **The payer field keeps reads and gas apart without a second domain.** A
  payer rebuilds $m$ with its own address in $P$ (`01-ticket.md`, section 5),
  so a ticket naming a server is not valid at any payer, and a gas ticket is
  not valid at any server. Naming the server also lets each server keep its
  own spent record: another server would not know the ticket was spent.
  exp-frames experiment 37 kept the two apart with a namespace of their own;
  here they stay one family of messages under one hash to G1, so that nothing
  but $P$, which the issuers never see, separates them.
- **$\kappa$ signs the read.** $\kappa$ signs
  `keccak256("ETH_BLIND_GAS_READ_V1" || S || keccak256(query))`, with $S$ as
  20 bytes, in the 65-byte form of `01-ticket.md`, section 5, with its refusal codes.
  Whoever intercepts a read on its way cannot spend its ticket on a query of
  their own first.
- **The reader sends** `pay` = mode $\Vert\ \kappa \Vert \rho \Vert \sigma$,
  181 bytes as on the gas routes, $\kappa$'s signature, and the query.

## 2. What the server checks, in order

The server checks before it does any PIR work, cheapest first, and names the
first check that fails.

| Step | Check | Refusal |
| ---: | --- | --- |
| 1 | `pay` decodes: its length, and $\sigma$ as a G1 point under `01-ticket.md`, section 6 | `ErrReadMalformed` |
| 2 | the mode is key mode | `ErrReadNotKeyMode` |
| 3 | $\kappa$ is not in the server's spent record | `ErrReadSpent` |
| 4 | $\kappa$ signed this server and this query | `ErrReadBinding` |
| 5 | $e(\sigma, g_2) = e(H(m), \mathrm{pk})$, with $m$ built with $P = S$, the server's own address | `ErrReadNotForThisServer` |

Then it records $\kappa$ as spent and answers. A forged ticket fails step 5,
and so do a ticket for another server and a key-mode gas ticket, since each
names another $P$. A refusal costs the server at most one
pairing check, and no PIR work. The server records only $\kappa$.

The server built here does not check the key's spending window. A server
SHOULD refuse a ticket outside `start` to `end` $+ G$, as a payer does.

## 3. The private read

The PIR scheme is SimplePIR (Henzinger, Hong, Corrigan-Gibbs, Meiklejohn and
Vaikuntanathan, USENIX Security 2023), written afresh in
`crates/ticket-read/src/pir.rs`, with the paper's LWE parameters: secret
dimension $n = 1024$, modulus $q = 2^{32}$, and a rounded Gaussian error of
width $6.4$. The plaintext modulus is $p = 256$, one byte an entry. Its
security is the paper's argument, not re-estimated here.

- **The table.** Each account is a record of 44 bytes: its address (20), its
  balance (16) and its nonce (8). The server hashes each account into one of
  `cols` columns, by `keccak256(salt || address)`, and a column holds at most
  `per_bucket` records, so the database $D$ is `per_bucket` $\cdot 44$ rows by
  `cols` columns of bytes. The server tries salts in turn,
  `keccak256("ETH_BLIND_GAS_READ_V1_SALT" || counter)`, until no column
  overflows. A reader computes its column from its address and the salt.
- **The public matrix** $A$, `cols` by $n$, is expanded with ChaCha20 from
  `keccak256("ETH_BLIND_GAS_READ_V1_A" || salt)`. The server publishes the
  hint $H = D \cdot A$ once per table.
- **The query** for column $c$ is $A s + e + \Delta u_c$ with
  $\Delta = q / p$: a uniform secret $s$, an error $e$, and $u_c$ the unit
  vector at $c$. The answer is $D \cdot \mathrm{query}$, and the reader
  recovers column $c$ by subtracting $H s$ and rounding. Under LWE the query
  says nothing about $c$.
- **The reader's randomness** comes from ChaCha20 seeded with
  `keccak256("ETH_BLIND_GAS_READ_V1_PIR" || kappa_secret || ...)`, which is
  secret and, since $\kappa$ is used once, used once.

The server serves `GET /manifest` (the table's shape, the salt, the
parameters and the key), `GET /hint`, and `POST /read`, which answers only for
a ticket (section 2). Its log keeps, per request, the verdict, the sizes and
the times, and never the peer's network address.

## 4. One crowd for reads and gas

A read purchase and a gas purchase are the same call with the same shape:
`buy(chi, req)`, the same value $D + f$, the same length of input, and a
request that is a blinded G1 point. A request is uniform whatever $m$ is
(`02-schemes.md`, section 4.1), so neither the issuers nor anyone reading the
chain can tell which purchases were for reads. The crowd of a read ticket is
every purchase under $\chi$, gas and read.

The read server sees the ticket, $\kappa$'s signature and the query, and the
time of the read. Linking $\sigma$ to the blinded answer on chain that it came
from needs the blinding factor $r$, which only the wallet holds. So a read
server, even with every issuer, learns no more about the reader than the
timing of purchases under $\chi$ against the timing of reads. The timing
advice of `03-issuance.md`, section 4, applies to reads as to gas. A server
also sees the reader's network address, which is out of scope here, as it is
for a node on the gas routes (`08-threats.md`).

What tells read tickets apart, and where:
- **At the spend**, a ticket names its server or its payer. That is seen only
  by the one that checks it.
- **On chain**, read tickets add to $\mathrm{issued}_\chi$ and never to any
  payer's redemptions. So $\mathrm{issued}_\chi$ minus the redemptions counts
  unspent gas tickets and read tickets together, and does not tell them apart.

Phase 5 measured that the purchases do not split the crowd: the read
tickets' purchases had the same shape as the gas tickets', and 20,000
requests of each kind were not told apart by Phase 1's statistical tests (`results/phase-5/read.json`,
`results/phase-5/read-crowd.json`).

## 5. Paying the server: open

In this build a read ticket's $D$ goes to the key's pot, as every ticket's
does, and nothing pays it out to the server: the pot refills payers only. So
the server here is not paid on chain. Paying it needs a route of its own:
- **A read payer.** The server posts the read tickets it took to a contract
  that checks each as a payer does and draws $D$ from the pot for it. This
  shows on chain no more than a gas spend shows. But it pays the server for
  a read whether or not it delivered the answer, so the exchange of a ticket
  for a read is not fair to the reader.
- **A settlement with attesters.** exp-e2e-frames experiment 16 settles a read
  server's tickets with a committee of attesters that see each read delivered,
  one write a batch, and a refund for a read not delivered
  (`docs/sources.md`). It is the public design to start from.

Until one is built, a read ticket's $D$ stays in the pot like an unspent
ticket's (`04-escrow-and-caps.md`, section 5). This loosens the circuit
breaker's count by the number of read tickets sold, as unspent gas tickets
already do: a forger can redeem that many forged gas tickets before the
redemptions exceed $\mathrm{issued}_\chi$. The trip by evidence is unchanged
(`04-escrow-and-caps.md`, section 3).

## 6. Measured

Phase 5 ran one read server on the ERC-4337 chain's key, with tickets issued
by the third committee after two reshares (`results/phase-5/read.json`):
- the reads answered matched the node's balance and nonce;
- a forged ticket, a signature over another query, a spent ticket, a ticket
  for another server and a gas ticket were each refused at the step of
  section 2 named for it;
- the purchases of read tickets and of gas tickets had the same target,
  value, selector and input length.

The table held 22 accounts: 5,632 bytes, as 352 rows by 16 columns. The
hint was 1,441,792 bytes, a query 64 bytes and an answer 1,408 bytes.
Checking a ticket that passed took the server about 1 millisecond, nearly all
of it the pairing check, and answering took 3 microseconds. On a table this
small the ticket's check is the server's cost, as exp-frames experiment 37
found (`docs/sources.md`).

## 7. Open in this document

- How a read server is paid (section 5).
- The window check at the server (section 2).
- Which accounts the table holds, and how often it is rebuilt. The hint is
  `rows` $\cdot\ n \cdot 4$ bytes, so it grows with the rows and not the
  columns. A larger table SHOULD have about as many rows as columns.
