# 10. A blind ticket checked by hashing alone: scheme `0x05`

Phase 7, an exploration (`PLAN.md` on the branch `plan`), extended in Phase 8
with R4 under Sylvanite's oblivious PRF and three parameter sets with
$k = 31$ (sections 4 to 7). A key is one FORS
instance. The buyer fetches the leaves its message selects by a private
retrieval, so that the issuer learns neither the message nor the leaves, and
the payer checks the ticket by hashing alone. The message $m$, $\chi$,
$\kappa$, $\rho$, both spent rules, the pot and the ERC-4337 route are the
ones of `01-ticket.md` and `06-route-4337.md`; only $\sigma$ and its check
change. This document states the mechanism, argues its bound, and says what
was measured (`results/phase-7/`, `results/phase-8/`) and what was not
built.

It is not a scheme a wallet lists as written: section 7 checks it against
`02-schemes.md`, section 2, and it fails two of the five conditions.

## 1. The idea

FORS (Bernstein et al., SPHINCS+, ACM CCS 2019; FIPS 205, section 8) signs a
message by revealing, in each of $k$ Merkle trees of $t = 2^a$ secret
leaves, the leaf that the message's digest selects, with its authentication
path. The signer needs nothing but the $k$ leaves. If the buyer fetches
those $k$ leaves by a symmetric private retrieval, getting exactly one leaf
per tree and the issuer learning nothing of which, the result is a blind
signature whose verification is the plain FORS check.

A FORS instance is a few-time signature: each signature reveals leaves, and
enough revealed leaves let anyone sign. So a key answers at most $q$
purchases, and $q$ enters the bound of section 4. Nothing certifies the
instance through a hypertree: $\chi$ already commits to the key, so the
instance is registered on chain as the key itself.

## 2. The key and the digest

The hashing is leanSPHINCS's (`4w44h9jckz-boop/lean-sphincs` at `164608f`,
`evm/sphincs.py`, MIT or Apache-2.0), with the instance at layer 0, tree 0,
key pair 0:
- $n = 18$ bytes for every hash value;
- `th(pp, adrs, x) = keccak256(pp || adrs || x)[..18]`, with FIPS 205's
  22-byte compressed address: byte 9 is the type, bytes 14 to 17 the height
  and bytes 18 to 21 the index, both big-endian, and the rest zero;
- the secrets of tree $c$ are one SHAKE256 output cut in 18-byte pieces,
  `shake256(pp || adrs(FORS_PRF = 6, 0, c << a) || seed)`;
- leaf $i$ of tree $c$ is `th(pp, adrs(FORS_TREE = 3, 0, (c << a) + i), x)`,
  and node $i$ at height $z$ is hashed at
  `adrs(FORS_TREE, z, (c << (a - z)) + i)`;
- the root is the $k$ tree roots compressed at `adrs(FORS_ROOTS = 4, 0, 0)`.

`pk` is 42 bytes: `k (1) || a (1) || q (4, big-endian) || pp (18) || root (18)`.
$\chi$ commits to it as to any key (`01-ticket.md`, section 1), with
scheme `0x05`, so the shape and the budget $q$ are part of the key's
identity.

The digest of $m$ is this scheme's own:
$d_j$ = `keccak256("ETH_BLIND_GAS_FORS_V1" || keccak256(pk) || be32(j) || m)`
for $j = 0, 1, \dots$, as many words as $k a$ bits need, read as one
big-endian bit string. Index $i_c$ is bits $c a$ to $(c+1) a$. Binding the
key into the digest makes a digest query useful against one key only.

$\sigma$ is, for each tree, the leaf then its $a$ siblings from the bottom,
$k (a + 1) \cdot 18$ bytes, and `pay` is `mode || kappa || rho || sigma`.

## 3. The check

`verify(pk, m, sigma)`: refuse unless `pk` is 42 bytes with
$1 \le k \le 64$ and $1 \le a \le 24$ and $\sigma$ has
$k (a + 1) \cdot 18$ bytes; compute the indices; in each tree hash the leaf
and climb with the siblings; compress the $k$ roots; accept if the result is
the key's root. That is $k (a + 1) + 1$ calls of `th` and
$\lceil k a / 256 \rceil$ digest words, and nothing else.

`crates/ticket-hash/src/fors.rs` and `contracts/src/ForsVerifier.sol`
implement it, and `vectors/fors.json` fixes it: both accept and refuse the
same cases. `contracts/src/HashTicketPaymaster.sol` is `TicketPaymaster`
with this check in place of the pairing check; the message, the binding by
$\kappa$, the spent rule, the credit and the payer's terms are unchanged.

## 4. The bound

A buyer, or any coalition of buyers and observers, ends up knowing for each
tree $c$ a set $S_c$ of leaf secrets: those it fetched and those revealed by
spent tickets. Every leaf it knows came from a purchase, and a purchase
gives one leaf per tree (section 5), so $|S_c| \le q$ once the key has
answered its $q$ purchases. Where a retrieval caps only the total, so that
$\sum_c |S_c| \le k q$, the bound below still holds, since then
$\prod_c |S_c| \le q^k$ by the inequality of arithmetic and geometric means.

To make a ticket on a message $m^*$ that it did not buy, with a $\kappa^*$
and $\rho^*$ of its choice, the forger needs for every tree either
$i_c(m^*) \in S_c$, or another value whose path reaches the same root, which
is a second preimage of `th` at a fixed, address-tweaked point. Leaving
second preimages aside (their cost is that of leanSPHINCS's own analysis at
$n = 18$), model the digest as a random oracle. Each query on a fresh $m^*$
gives $k$ independent uniform indices, so it lands with probability

$$\Pr[\text{land}] = \prod_{c=1}^{k} \frac{|S_c|}{t} \le \left(\frac{q}{t}\right)^k = 2^{-k (a - \log_2 q)}.$$

The forger chooses its purchases, so it can make each $S_c$ as large as
$q$, or, where only the total is capped, trade one tree's leaves for
another's; neither raises the product above $q^k$. It cannot steer the
indices of a fresh message except by trying more messages. $Q$ digest
queries land with probability at most $Q \cdot 2^{-k (a - \log_2 q)}$, so
$k (a - \log_2 q)$ is the security in bits against a classical search. A
quantum search over messages finds a landing in about the square root of
as many queries, as for any hash-based signature; FIPS 205's first category
takes the same view, comparing with a search for an AES-128 key.
Modelling keccak256 as a random oracle to quantum queries rests on the
sponge: over an ideal permutation, a sponge of capacity 512, as keccak256
and SHA3-256 are, cannot be told from a random oracle with advantage 1/2 in
fewer than about $2^{167}$ calls (note 000094 of `anthropics/crypto-notes`,
at commit `a9d52cd`, read 2026-12-23). The bound above makes no
computational assumption, so it carries over without the loss that note
describes for proofs that do. It is not a claim about Keccak-f itself.

For 128 bits, each budget $q$ and $k \in \{16, 32\}$ take the least $a$
with $k (a - \log_2 q) \ge 128$:

| Set | $q$ | $k$ | $a$ | bits | $\sigma$ | leaf table |
| --- | --- | --- | --- | --- | --- | --- |
| `q8-k32-a12` | $2^8$ | 32 | 12 | 128 | 7,488 B | 2.36 MB |
| `q8-k16-a16` | $2^8$ | 16 | 16 | 128 | 4,896 B | 18.9 MB |
| `q10-k32-a14` | $2^{10}$ | 32 | 14 | 128 | 8,640 B | 9.44 MB |
| `q10-k16-a18` | $2^{10}$ | 16 | 18 | 128 | 5,472 B | 75.5 MB |
| `q12-k32-a16` | $2^{12}$ | 32 | 16 | 128 | 9,792 B | 37.7 MB |
| `q12-k16-a20` | $2^{12}$ | 16 | 20 | 128 | 6,048 B | 302 MB |

Phase 8 adds three sets with $k = 31$, the number of inputs one request of
Sylvanite's batch suite B192 carries, so that one request fetches a
ticket's leaves (section 5). For each $q$, the least $a$ with
$31 (a - \log_2 q) \ge 128$ gives 155 bits:

| Set | $q$ | $k$ | $a$ | bits | $\sigma$ | leaf table |
| --- | --- | --- | --- | --- | --- | --- |
| `q8-k31-a13` | $2^8$ | 31 | 13 | 155 | 7,812 B | 4.57 MB |
| `q10-k31-a15` | $2^{10}$ | 31 | 15 | 155 | 8,928 B | 18.3 MB |
| `q12-k31-a17` | $2^{12}$ | 31 | 17 | 155 | 10,044 B | 73.1 MB |

They are parameter sets of `0x05`, not a new scheme: $m$, $\chi$, $\kappa$,
$\rho$, both spent rules and the pot are unchanged.

Smaller $k$ gives a shorter $\sigma$ and a cheaper check, and a table
$2^{128/k}$ times larger per tree: the cost moves from the chain to the
retrieval.

At reduced parameters the bound is tested directly (`results/phase-7/forge.json`):
with $k = 2$, $a = 6$, $q = 4$, 400 buyers each buy $q$ tickets by R1 with
indices distinct in every tree, the best a buyer can do, and then hash
100,000 fresh messages each. Every landing is turned into $\sigma$ and
checked. The bound there is $(4/64)^2 = 1/256$ a query, and this strategy
meets it exactly, so the test asks whether the landings exceed it. Of
40,000,000 queries, 156,612 landed and every one verified, against 156,250
expected at the bound: $z = 0.92$, a one-sided p-value of 0.18 against a
threshold of 0.001. The bound holds.

## 5. The retrievals

For each purchase the buyer must get, for each tree, the secret at its index
and nothing else, and the issuer must learn nothing about the indices. Four
ways are compared, each measured per ticket and per key for each set
(`results/phase-7/retrievals.json`).

- **R1, the whole masked table.** For each tree $c$ and bit position $b$,
  one random 1-out-of-2 oblivious transfer gives the buyer one of two
  16-byte keys, $K_{c,b,0}$ or $K_{c,b,1}$, the one its index's bit picks.
  Entry $i$ of tree $c$ is the secret XOR
  `keccak256(TAG || be32(c) || be32(i) || K_{c,0,i_0} || ... || K_{c,a-1,i_{a-1}})[..18]`
  (Naor and Pinkas, Journal of Cryptology 18(1), 2005), and the issuer sends
  every entry. The buyer can unmask exactly one entry per tree. The
  transfer is Masny and Rindal's over ML-KEM-768 (ACM CCS 2019, ePrint
  2019/706), $k a$ of them, one message each way.
- **R2, R1's masks and SimplePIR.** The buyer fetches its $k$ entries by
  `crates/ticket-read`'s SimplePIR instead of downloading the table. The
  masks are fresh for each purchase, so the hint is too, and it is sent
  with the answers. The table's layout trades hint size against query size.
- **R3, R1's masks and a PIR with no hint**: YPIR+SP (Menon and Wu, USENIX
  Security 2024, ePrint 2024/270), $k$ records a ticket, measured by YPIR's
  own benchmark at each set's table size.
- **R4, a fixed table and an oblivious PRF.** Each entry is masked once per
  key, under one PRF key for all trees whose input names the tree, the leaf
  and the row, and the masked table is public: the buyer downloads it once
  per key, or fetches its entries by SimplePIR with a hint kept for the key.
  Its $k$ masks come from evaluations of a post-quantum oblivious PRF, Pool
  (Davidson, Deo and Tremblay Thibault, ACM CCS 2025, ePrint 2025/1816). A
  Pool evaluation is one row of 8 bits, so a mask of 128 bits, hashed to 18
  bytes, takes 16 rows, and a purchase $16 k$ rows, which the issuer counts.
  Pool runs inside each purchase by a driver derived from Pool's code
  (`ext/r4/`), and the rest of the purchase in Rust
  (`crates/ticket-hash/src/pool.rs`).

The authentication paths come from the public leaf hashes: either all of
them, downloaded once per key, or by SimplePIR on each height's nodes, a hint
per height per key and $k$ queries per height per ticket. A buyer that
downloads them checks them against the root; a buyer that fetches paths
checks each path against the root.

Bytes moved per ticket, up and down together, for one purchase at each set
(`results/phase-7/retrievals.json`, commit `350c63a`). Every retrieval ran
end to end: R3 by YPIR's own benchmark, R4 with Pool's oblivious PRF inside
the purchase and one PRF key for all trees.

| Set | R1 | R2 | R3 | R4, table | R4, PIR |
| --- | --- | --- | --- | --- | --- |
| `q8-k32-a12` | 4.09 MB | 3.99 MB | 17.7 MB | 379 kB | 1.53 MB |
| `q8-k16-a16` | 20.0 MB | 5.64 MB | 9.84 MB | 190 kB | 2.46 MB |
| `q10-k32-a14` | 11.5 MB | 6.54 MB | 18.5 MB | 379 kB | 2.69 MB |
| `q10-k16-a18` | 76.8 MB | 10.3 MB | 12.7 MB | 190 kB | 4.73 MB |
| `q12-k32-a16` | 40.1 MB | 11.3 MB | 21.5 MB | 379 kB | 5.06 MB |
| `q12-k16-a20` | 303 MB | 19.4 MB | 23.9 MB | 190 kB | 9.74 MB |

Every retrieval takes one round trip a ticket. Beyond these, each buyer
downloads once per key what the key's tickets share:
- in R1 to R3, the leaf hashes, as large as the table (2.36 to 302 MB);
- in R4 by table, twice that, the masked table and the leaf hashes;
- in R4 by PIR, the leaf hashes and the hint (3.47 to 310 MB);
- in R4, also Pool's preprocessing with the issuer. By Pool's own
  benchmark (Silent OT, $2^{16}$ rows) it is 1.68 MB both ways, and covers
  128 tickets at $k = 32$ and 256 at $k = 16$. As the driver runs it, for
  one ticket's rows only (IKNP, then KKRT), it was 3.5 MB at $k = 16$ and
  5.5 MB at $k = 32$.

R1's bytes are mostly the table it sends; R2's are the hint and the
queries, which grow as the square root of the table; R3's are YPIR's
queries, one a tree, 487 to 1,391 kB up and 12 kB down each; R4's are the
oblivious PRF's, 740 bytes a row and 16 rows a tree, with 64 bytes of
framing a ticket.
R2 moves fewer bytes than R1 at every set, R3 at four of the six, and R4
fewer than any other at every set. The issuer spends 0.05 to 4.8 s a ticket
on R1, 0.23 to 22 s on R2 and 2.3 to 11 s on R3, since the masked table, in
R2 its hint and in R3 YPIR's offline step are made afresh for each ticket.
R4 builds its table once per key, in 0.67 to 87 s, almost all of it the PRF
computed in the clear for $16 k t$ rows, and, by PIR, its hint in 0.17 to
17 s more. It then answers a ticket's PRF requests in 0.28 to 1.1 ms, and
by PIR its queries in up to 0.44 s. The buyer spends at most 0.024 s on R1,
0.13 to 1.9 s on R2, 0.68 to 1.4 s on R3, at most 2.5 ms on R4 by table and
0.14 to 1.9 s by PIR. All on four threads of a Xeon at 2.30 GHz, in one
process, with no network.

Fetching the paths by PIR replaces a per-key download of the leaf hashes,
2.36 to 302 MB, with a per-key hint of 3.83 to 29.7 MB and 3.84 to 31.7 MB a
ticket. It pays only for a buyer with few tickets under a large key: it
moves fewer bytes than the download for up to one ticket at `q8-k16-a16` and
`q12-k32-a16`, three at `q10-k16-a18` and eight at `q12-k16-a20`, and for
none at the two other sets.

**What was measured.** Every retrieval ran end to end at every set. R1, R2
and R4 run in one process, every message serialized and counted, and each
recovered leaf is checked against its leaf hash; the $\sigma$ each gives
equals the issuer's own. R4's masks come from Pool's oblivious PRF, run
inside the purchase by a driver derived from Pool's code at its pinned
commit (`ext/r4/r4.cpp`; `decisions/0028` on the branch `plan`), with both
parties in one process over a localhost socket that counts every byte. A
row's request is 724 bytes, 482 values of 12 bits and one byte, and its
response 16 bytes: 740 bytes against Pool's formula,
$(n \log_2 q + \log_2 \Delta + \Delta \log_2 p) / 8 = 739.5$. Pool's paper also
counts 256 bits of session values a mask, which the driver does not send.
The driver checks every row it serves against the PRF computed in the
clear: 4,608 rows over twelve runs, two key choices at six sets, none wrong
(`results/phase-7/r4.json`). It replaces Pool's random oracle: Pool's code
asks Blake2b for 964 bytes, more than the 64 it gives, and the rest is copied
from memory past its state. The driver seeds an AES-CTR generator with a
16-byte Blake2b instead.

Pool's own benchmark was run once as well (`results/phase-7/pool.json`). A
row took 2.2 microseconds for the client and 1.1 for the server, on average
over 10 rows. Its preprocessing, counted on its sockets, is 811,069 bytes
from the client and 870,973 from the server for $2^{16}$ rows, 4,096 masks,
between one buyer and one PRF key. One preprocessing cannot serve two keys,
since the server's correction bits are its key XOR its choice bits, and two
of them would show the XOR of two keys. That benchmark checks its outputs
with an assertion that its release build compiles out.

R3 is YPIR's own benchmark at its pinned commit, run at each set on a
database of the table's size (`results/phase-7/ypir.json`). A query is
487,424 to 1,390,592 bytes up and 12,288 down, answered in 45 to 126 ms
after an offline step of 0.92 to 4.3 s on the table. The offline step needs
nothing from the buyer, but it runs for each ticket, since the table is
masked afresh. With R1's transfers R3 moves 9.84 to 23.9 MB a ticket: fewer
than R1 at four sets, and more than R2 at all six. The figures its paper
states for 1 GB, kept beside as `r3_modelled`, overstate R3 at five sets
and understate it at `q12-k16-a20`.

**What the issuer sees.** In R1 and R2 the buyer sends $k a$ receiver
messages, each two strings in ML-KEM's key space of which one is uniform and
the other is a real key minus a hash, and in R2 also $k$ SimplePIR queries.
Both are indistinguishable from uniform under module-LWE and LWE. The issuer's
view of R2 was recorded for 5,000 sessions under each of two fixed messages
whose indices differ in every tree, at $k = 4$, $a = 8$, $q = 16$, and
tested with a family of 168 tests in the manner of Phase 1. For each
transfer of tree 0, it tests the low bit of the first eight coefficients of
both strings, and the first coefficient's distribution by a
Kolmogorov-Smirnov test. For each PIR query, at the two columns the two
messages select, it tests bits 24 and 31 of the word, where the selection
adds $2^{24}$, and the top byte's distribution. The
smallest p-value was 0.0018, 0.30 after Bonferroni's correction, against a
threshold of 0.001: not told apart. A control with the PIR queries sent
unmasked is told apart by the same family, with an adjusted p-value of 0
(`results/phase-7/view.json`). As in Phase 1, such a test can show only a
gross dependence; blindness rests on the argument above.

**Selective failure.** An issuer that wants to learn something can corrupt
part of a table, or one side of a transfer, for one buyer. The buyer detects
it, since each leaf is checked against its leaf hash before use, and must
then discard the message: $m$ holds a fresh $\kappa$ and $\rho$, so a failed
purchase's indices belong to a ticket that is never spent. But a purchase
that succeeds tells the issuer that the indices avoided what it corrupted.
Against R1, R2 and R3 this leaks at most $\log_2 (1 / \Pr[\text{success}])$
bits a purchase, and only at the price of failures that the buyers see.
R4's table is the same for everyone and can be committed to; corrupting the
PRF for one buyer fails every index alike and leaks nothing about which. A
buyer who reports failures in public bounds the leak further; nothing here
enforces that.

**Post-quantum status.** The oblivious transfer (module-LWE), SimplePIR and
YPIR (LWE, RLWE), Pool, the masks and the check (keccak256) are all
post-quantum. Pool rests on two things: its transfers, over Kyber base
transfers (module-LWE) extended with a hash, hide the buyer's input, since
each row of a request is masked by the transfer messages the issuer did not
receive (`ext/r4/r4.cpp`); LWR keeps the issuer's key from the buyer.
As the driver computes it, a row is the top 8 bits of
$\langle a, s \rangle \bmod 2^{12}$, with $a$ from a random oracle and $s$
the key, a vector of 482 bits, so the rows under one key are samples of
$\mathrm{LWR}(482, m, 2^{12}, 2^8)$, rounding down, with a binary secret,
where $m$ counts the rows evaluated. Note 000062 of `anthropics/crypto-notes`
(at commit `a9d52cd`, Theorem 3.4, read 2026-12-23) reduces
$\mathrm{LWE}(481, m, 2^{12}, \xi)$, with $\xi$ uniform on $[-15, 0]$, to
$\mathrm{LWR}(482, m, 2^{12}, 2^8)$ with a uniform secret, for every $m$, at
a loss of $2^{-481}$. No reduction there covers a binary secret, and its
cost is not estimated here. The binding of a ticket to its
operation is not: $\kappa$ signs with ECDSA over secp256k1 as in `0x01`,
and a quantum adversary that sees a pending operation could take its
$\kappa$ and bind the ticket to its own. A post-quantum binding would make
$\kappa$ a hash-based one-time key, which changes $m$; that is outside this
phase.

**Pool is secure against a semi-honest buyer only**, as its paper states. A
buyer that deviates from the protocol could learn more of the PRF key
than one output, and so more leaves than it paid for. R4 with Pool is
therefore not a construction for an open market; a maliciously secure
post-quantum OPRF would be needed. Phase 8 measured one, Sylvanite (below).

**Eight bits a row.** Even a maliciously secure single-row OPRF would not
be enough. The issuer counts rows, and it cannot tell whether a buyer's 16
rows are those of one input. A buyer can instead spend $16 - u$ rows on each
of several leaves and guess each leaf's other $8u$ bits, checking each guess
against the leaf hash. It then knows up to $16 k q / (16 - u)$ leaves in
all, for $2^{8u}$ hashes each, and by the inequality of section 4 a digest
query lands with probability at most
$\left(16 q / ((16 - u) t)\right)^k$. The forger pays the larger of the
guessing and the digest search, and chooses $u$ to make it smallest: about
$2^{90}$ hashes at the sets with $k = 32$, at $u = 9$, and $2^{102}$ to
$2^{105}$ at those with $k = 16$, rather than $2^{128}$. These figures are
argued here, not measured. Closing the gap needs an oblivious PRF whose one
evaluation gives the whole mask, or rows bound to one input. Sylvanite's
evaluation gives 56 bytes (below).

**One PRF key for all trees.** The issuer counts $16 k$ rows a purchase
under the one key, not one mask a tree, so a buyer could spread its rows
unevenly across trees. Section 4's bound needs only the total, so it holds.
One key needs one preprocessing a buyer instead of $k$, and one
preprocessing covers 128 tickets at $k = 32$ and 256 at $k = 16$. A key per
tree was run as well, for comparison (`results/phase-7/r4.json`): for a
single ticket, one key cut the preprocessing from 52.5 to 5.5 MB at
$k = 32$ and from 26.3 to 3.5 MB at $k = 16$, and left the online bytes as
they were; the issuer's time differed by no more than it does between
runs. The owner chose one key (`decisions/0029`
on the branch `plan`).

**R4 with Sylvanite (Phase 8).** Sylvanite (note 000005 of
`anthropics/crypto-notes` at commit `a9d52cd`, MIT or CC0) is a two-message
verifiable oblivious PRF with a 56-byte output. R4 ran with it in Pool's
place (`crates/ticket-hash/src/sylv.rs`, `ext/r4s/`; `decisions/0031` on the
branch `plan`). The issuer generates one Sylvanite key for all trees,
evaluates the PRF in the clear on `be32(c) || be32(i)` with an empty tag for
every entry $(c, i)$, takes the first 18 bytes of each output as the
entry's mask, and publishes the masked table, the key and the key's proof.
The buyer checks the proof once a key, gets its $k$ outputs by oblivious
evaluation, and checks each unmasked leaf against its leaf hash, as under
Pool. Two of Sylvanite's suites ran:
- B192, 31 inputs a request, at the three sets with $k = 31$: one request
  a ticket;
- V192, one input a request, at Phase 7's six sets: $k$ requests a ticket,
  sent together.

Bytes a ticket, counted on the driver's socket with its framing, and what a
buyer downloads once a key by table: the masked table, the leaf hashes, and
the key with its proof, 713,690 bytes for B192 and 415,954 for V192
(`results/phase-8/r4s.json`, commit `222a64e`):

| Set | Suite | Requests | Up | Down | R4, table | R4, PIR | Once a key, by table |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `q8-k31-a13` | B192 | 1 | 183,280 | 2,637 | 186 kB | 1.81 MB | 9.86 MB |
| `q10-k31-a15` | B192 | 1 | 183,000 | 2,637 | 186 kB | 3.35 MB | 37.3 MB |
| `q12-k31-a17` | B192 | 1 | 183,056 | 2,637 | 186 kB | 6.59 MB | 147 MB |
| `q8-k32-a12` | V192 | 32 | 1,990,356 | 4,580 | 1.99 MB | 3.15 MB | 5.13 MB |
| `q8-k16-a16` | V192 | 16 | 997,700 | 2,292 | 1.00 MB | 3.27 MB | 38.2 MB |
| `q10-k32-a14` | V192 | 32 | 1,999,036 | 4,580 | 2.00 MB | 4.31 MB | 19.3 MB |
| `q10-k16-a18` | V192 | 16 | 997,868 | 2,292 | 1.00 MB | 5.54 MB | 151 MB |
| `q12-k32-a16` | V192 | 32 | 1,990,580 | 4,580 | 2.00 MB | 6.68 MB | 75.9 MB |
| `q12-k16-a20` | V192 | 16 | 998,148 | 2,292 | 1.00 MB | 10.6 MB | 604 MB |

A B192 request was 181,424 to 183,944 bytes in these runs, its length
varying from one request to the next, and its answer 2,629 bytes for all 31
outputs. A V192 request is about 62.2 kB and its answer 139 bytes. So B192 at $k = 31$ moves 186 kB a
ticket, half of Pool's 379 kB at $k = 32$ and the same $q$ (Phase 7, at
`350c63a`), while V192 moves 1.00 MB at $k = 16$ and 2.00 MB at $k = 32$,
five times Pool's. By PIR, the PIR's queries and hint come on top, as in
Phase 7. One round trip a ticket.

The issuer builds the table once a key: 253,952 to 16,777,216 evaluations at
89 to 124 microseconds each, added over threads. That is 27.7 to 460 s for
B192 and 11.7 to 2,076 s for V192, or 3.0 to 530 s of wall time on four
threads, against 0.67 to 87 s for Pool's table, plus 0.6 to 2.1 s for the
key. It then answers a ticket in 0.055 to 0.061 s with B192 and 0.065 to
0.137 s with V192. The buyer checks the key's proof in 0.025 to 0.053 s once
a key, and spends 0.096 to 0.121 s a ticket with B192 and 0.38 to 0.84 s
with V192, nearly all of it making its requests. Every output was checked
against the key's evaluator and none was wrong; every unmasked leaf matched
its leaf hash, and each $\sigma$ equalled the issuer's own and verified. One
ticket fetched by B192 at `q8-k31-a13`, 181,936 bytes up and 2,637 down, was
spent through `HashTicketPaymaster` and EntryPoint v0.9.0 on anvil from a
fresh EIP-7702 account that held no ether: the type-4 bundle used 452,845
gas and carried 8,804 bytes of calldata, and the payer recorded $\kappa$ as
spent (`results/phase-8/spend.json`).

What Sylvanite claims, from its README (read 2026-12-23):
- against a malicious issuer, under a key the buyer has validated, privacy
  is statistical in the random oracle model and rests on no hardness
  assumption. A session is within statistical distance $2^{-b}$ of one that
  carries no input, with $b$ from 93 to 97 by suite, plus terms in the
  number of hash queries, and the distances of sessions add up. The length
  of an input is treated as public; here every input is 8 bytes;
- with its check slots, accepted outputs shown later to the server cannot
  be linked to their sessions among the accepted sessions under the same
  key, tag and input length. A spend shows its leaves, and with the masked
  table the first 18 bytes of their outputs, so it is the check slots that
  keep a spend from its purchase;
- against a malicious client, security rests on module-LWE and on the
  power-residue PRF, "which has seen relatively little cryptanalysis";
- an altered answer passes the hidden checks with probability $2^{-39}$ an
  attempt in V192 and $2^{-42}$ in B192, adding up over all clients. Here
  an altered output that passed them would still fail the leaf check;
- a key is retired after $2^{55}$ to $2^{63}$ requests; a `0x05` key
  answers at most $q \le 2^{12}$ purchases.

One evaluation gives a whole output, so the gap of eight bits a row
closes: the issuer counts requests, each gives one output an input, and
section 4's bound needs only the total. The buyer does not fetch
Sylvanite's 57-byte key reference from an authenticated source: it checks
the whole key and its proof, and $\mathrm{pk}$ stays 42 bytes, since no
output leaves the buyer except through leaves that the root in $\chi$
already binds (`decisions/0031`). Sylvanite has no threshold mode, so R4
with it is a single issuer's.

**Altered answers.** The issuer altered its answer in 10,000 trials at each
suite, four ways in turn, 2,500 trials each: one slot's value scaled; each
slot scaled with probability one half; the request decrypted under another
key; one bit of the answer flipped. The three alterations of slot values
are built from Sylvanite's core functions, as its own test of a cheating
server builds one. Every trial had a fresh request, and 400 of them were
also answered honestly, as controls. The buyer accepted none of the 20,000
altered answers and all 800 honest ones (`results/phase-8/alter.json`). At
$2^{-39}$ and $2^{-42}$ an attempt, no acceptance was expected in 10,000
trials: the trials show that the checks are in place, not how small their
error is.

**What the issuer sees.** In a purchase the issuer receives one B192
request and nothing else. Its view was recorded for 5,000 sessions under
each of two fixed messages at `q8-k31-a13`, whose indices differ in every
tree and in every bit of tree 0's index, and tested with a family of
2,902,850 tests (`decisions/0031`): every bit of the request, counted from
its start and from its end over the shortest request's length, and, by
Kolmogorov-Smirnov tests, the distributions of the request's length, of its
Hamming weight and of 64 words spread across it. The requests were 181,424
to 183,944 bytes long. The smallest p-value was $4.3 \cdot 10^{-8}$, 0.12
after Bonferroni's correction, against a threshold of 0.001: not told
apart. A control whose requests start with the buyer's first index, 1,000
sessions a message, is told apart by the same family, with an adjusted
p-value of 0 (`results/phase-8/view.json`). Such a test can show only a
gross dependence; the claim rests on Sylvanite's argument.

## 6. On chain

On the ERC-4337 route a `0x05` ticket is checked in the paymaster's
validation, as `0x01` is. Measured at commit `350c63a`
(`results/phase-7/gas.json`; the check's execution gas under
`forge test --isolate`, the least validation limit by bisection):

| Set | Check | keccak calls | Least validation limit | Operation | `paymasterAndData` | Its calldata gas |
| --- | --- | --- | --- | --- | --- | --- |
| `q8-k32-a12` | 114,454 | 419 | 178,264 | 327,316 | 7,668 B | 121,224 |
| `q8-k16-a16` | 74,588 | 274 | 138,135 | 285,911 | 5,076 B | 79,932 |
| `q10-k32-a14` | 130,710 | 483 | 194,608 | 344,264 | 8,820 B | 139,704 |
| `q10-k16-a18` | 83,240 | 307 | 146,840 | 294,903 | 5,652 B | 89,040 |
| `q12-k32-a16` | 147,302 | 547 | 211,326 | 361,553 | 9,972 B | 157,956 |
| `q12-k16-a20` | 91,752 | 339 | 155,406 | 303,756 | 6,228 B | 98,316 |
| `0x01`, Phase 2 | 122,992 | | 186,329 | | | |

"Operation" is the gas the operation used with tight limits, and calldata
gas is EIP-2028's, 4 and 16 a zero and a nonzero byte. All six sets fit
ERC-7562's `MAX_VERIFICATION_GAS` of 500,000 with room to spare, and all
but `q10-k32-a14` and `q12-k32-a16` validate for less than `0x01`. The check
alone fits the frames draft's `MAX_VERIFY_GAS` of 100,000 for the three sets
with $k = 16$.
Phase 4's frames payer spent 15,169 gas beyond its check; with as much
added, `q8-k16-a16` and `q10-k16-a18` would still fit and `q12-k16-a20`
would not. That is an estimate: no `0x05` frames payer was built.

The three sets with $k = 31$, measured the same way at commit `222a64e`
(`results/phase-8/gas.json`):

| Set | Check | Least validation limit | Operation | `paymasterAndData` | Its calldata gas |
| --- | --- | --- | --- | --- | --- |
| `q8-k31-a13` | 119,130 | 182,960 | 332,183 | 7,992 B | 126,336 |
| `q10-k31-a15` | 134,848 | 198,772 | 348,575 | 9,108 B | 144,084 |
| `q12-k31-a17` | 151,426 | 215,458 | 365,833 | 10,224 B | 162,156 |

Each fits `MAX_VERIFICATION_GAS` of 500,000, and none fits the frames
draft's 100,000. Against $k = 32$ at the same $q$, one tree fewer but one
level more in each costs 4,124 to 4,676 more gas in the check and 252 to
324 more bytes of $\sigma$.

$\sigma$ is 38 to 77 times as long as `0x01`'s 128 bytes, and its calldata
costs about as much gas as its check. The check is compiled Solidity at
about 270 gas a keccak call. leanSPHINCS's README (at `164608f`, read
2026-12-16) states at most 82,109 gas for its whole signature, FORS and
hypertree, 5,646 bytes in 812 keccak calls, about 101 a call; a verifier
generated the same way would bring the check here under half its cost. A
`0x05` signature needs no hypertree, since $\chi$ registers the instance,
but its FORS trees are larger, because one instance answers $q$ purchases.

One ticket fetched by R4 by table, the retrieval with the fewest bytes a
ticket at every set, was spent through `HashTicketPaymaster` and EntryPoint
v0.9.0 on anvil, from a fresh EIP-7702 account that never held ether
(`results/phase-7/spend.json`). Its masks came from Pool's oblivious PRF,
run by the driver inside `ticket-hash issue` with one PRF key for all trees:
370,720 bytes up and 8,224 down. The type-4 bundle used 443,076 gas and
carried 8,484 bytes of calldata. After it the payer had counted one
redemption and recorded $\kappa$ as spent, the same `pay` found no unspent
key, and the account held no ether.

No frames payer for `0x05` was built. EIP-8288's leanSPHINCS dependency
(Draft, `ethereum/EIPs` at `141441e`, read 2026-12-16) prices one leanSPHINCS
verification at 3,000 gas, but its parameters are fixed, and a `0x05` key is
a lone FORS instance sized for $q$: a payer would check it by hashing in its
own `VERIFY` frame.

## 7. Against the conditions for listing

`02-schemes.md`, section 2, lists five conditions.
1. **Blind against a malicious issuer.** Partly. The buyer checks the key
   (the leaf hashes against the registered root) and each answer (each leaf
   against its leaf hash). Selective failure leaks a bounded amount against
   R1 to R3 (section 5). With Sylvanite, the buyer also checks the PRF's
   key by its proof, and Sylvanite's hidden checks reject an altered answer
   before the leaf check does (section 5). The masked table is the same for
   every buyer, so a corrupted entry fails whichever buyer's index lands on
   it, not a buyer the issuer picks.
2. **Perfectly or statistically blind: not met.** Blindness rests on
   module-LWE (the transfers of R1 and R2, and Pool's base transfers in R4)
   and on LWE and RLWE (the PIRs of R2, R3 and R4 by PIR). These are
   post-quantum assumptions, but a later algorithm against them would link
   past purchases, which is what this condition is there to prevent. R1
   could meet it with an oblivious transfer whose receiver is statistically
   hidden, such as the dual-mode transfer of Peikert, Vaikuntanathan and
   Waters (CRYPTO 2008) in its decryption mode, which needs a common
   reference string. R2, R3 and R4 by PIR cannot: a single-server PIR that
   hides the query statistically must send the whole table (Chor, Goldreich,
   Kushilevitz and Sudan, Journal of the ACM 45(6), 1998). That bound does
   not reach R4 by table, which sends the whole table anyway, since it is
   public: its blindness is the oblivious PRF's alone. Pool's is
   computational, so R4 by table could meet the condition only with an
   oblivious PRF whose requests hide the input statistically. Sylvanite
   claims such requests with no hardness assumption, under a key the buyer
   has validated, with SHAKE256 as a random oracle to classical or quantum
   queries (note 000005 of `anthropics/crypto-notes` at commit `a9d52cd`,
   claims C8 and C12 of its `SOUNDNESS.md`, read 2026-12-23). Phase 8 built
   and measured it (section 5). Restated for R4 by table with Sylvanite,
   condition 2 asks whether the following is enough. Under a key the buyer
   has validated, a session is within statistical distance $2^{-b}$ of one
   that carries no input, $b$ from 93 to 97 by suite, plus terms in the
   number of hash queries the adversary makes, in the random oracle model;
   the distances add up over sessions; and with the check slots, a spent
   ticket's outputs cannot be linked to their session among the accepted
   sessions under the key. Nothing here rests on module-LWE, LWE or the
   power-residue PRF: an adversary that records the requests and breaks
   any of them later learns nothing from them. What grows with time is the
   hash work an adversary can spend, and the bound grows with it, as any
   bound in the random oracle model does. Whether a bound counted in hash
   queries meets this condition is put to the owner; until it is decided,
   the condition counts as not met.
3. **Publicly checkable answers: not met.** Only the buyer can open an
   answer, so issuance is off chain (`03-issuance.md`, section 5): no refund
   for a request left unanswered and no burn of the bond for a wrong answer.
4. **A stated concurrency.** Purchases are independent, so any number may
   be open at once; the total per key is $q$.
5. **A verification that fits.** Yes, on the ERC-4337 route at every set.

## 8. What the issuer contract would need, not built

- **A purchase cap.** The contract counts purchases per key and refuses the
  $(q+1)$-th, so that the bound of section 4 holds for what was sold. An
  issuer that runs more retrievals off the books mints for itself, which is
  the threat the circuit breaker answers (`04-escrow-and-caps.md`).
- **Payment without a request or an answer on chain.** A purchase records a
  session and moves $D$ to the pot; the retrieval runs off chain. A buyer
  that gets no answer, or a wrong one, has no recourse on chain.
- **A template per scheme**, so that `deployPayer` deploys
  `HashTicketPaymaster` for a `0x05` key.
- **The crowd is at most $q$.** Every ticket of a key hides among that key's
  purchases, at most $q$ of them, where a `0x01` key's crowd is unbounded.
  At $q = 2^8$ that is 256.

The phase used a stand-in that deploys the payer as the issuer contract
does (`contracts/test/utils/HashHost.sol`, `decisions/0027` on the branch
`plan`).

## 9. A committee

A single issuer holds the instance. A committee would have to hold the leaf
secrets so that no member learns them. PRAWNS (Boneh, Buenz, D., Litchev and
Nazirkhanova, ePrint 2026/2142) thresholdizes FORS with a context-aware
threshold PRF: a combiner holds every leaf masked, and signers return PRF
shares at the message's positions. It is not blind, since the signers see the
message, and its key generation needs a dealer or a multi-party computation
of the one-way function. R4 has the same shape with an oblivious PRF in place
of the threshold PRF, so a threshold oblivious PRF, evaluated by $t$ members
at positions they do not learn, would make R4 a committee's. A lattice
threshold OPRF exists (T-LeOPaRd, ePrint 2026/3292, read at abstract level
in `docs/notes/pq-blind-signatures.md`); combining it with this scheme is
open. Kondi and Kumar (ePrint 2026/2194) rule out black-box fully
distributed key generation and signing for hash-based schemes, so the
masked table's creation would still need a dealer or non-black-box
computation.

## 10. Open

- Whether R4 by table with Sylvanite meets condition 2: a bound counted in
  hash queries (section 7). The owner decides.
- A threshold oblivious PRF for R4, so that a committee holds the table's
  key (section 9). Sylvanite has no threshold mode.
- R4's preprocessing kept across a buyer's tickets; the driver runs it for
  one ticket at a time.
- Pool's random oracle, which reads past Blake2b's output (section 5): not
  reported upstream, since posting is the owner's.
- A statistically receiver-private transfer for R1 (section 7).
- A verifier generated as leanSPHINCS's is, to close the gas gap recorded in
  `results/phase-7/gas.json`.
- The issuer contract's support (section 8), and a `0x05` frames payer.
- A post-quantum binding by $\kappa$, which changes $m$.
