# Blind Gas Tickets - Checked by Hashing Alone

> Thanks [names] for useful discussion and feedback.

## TLDR;

This post is the 2nd post on blind gas tickets. See [Blind Gas Tickets on Frames and ERC-4337](blind-gas-tickets.md) for the 1st post, which builds the ticket on threshold blind BLS and spends it on both routes.

A BLS ticket stays unlinkable against a quantum adversary, since its blindness is perfect, but a quantum forger could mint tickets, up to one key's pot. Here we try a ticket that the payer checks by hashing alone. A key is one FORS instance, and the buyer fetches the leaves its message selects by a private retrieval, so the issuer learns neither the message nor the leaves. We compare four retrievals at six parameter sets, spend one ticket through the ERC-4337 paymaster, and explain why wallets should not accept it yet.

> We have an accompanying [repo](https://github.com/4w44h9jckz-boop/eth-blind-gas/tree/c37ebeb): the scheme is [`docs/spec/10-hash-ticket.md`](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/docs/spec/10-hash-ticket.md), and every figure below links to its file under `results/phase-7/`. Everything ran on local chains.

> The numbers in this post come from one machine and one commit, and the PIR and OPRF schemes behind them are moving fast. Let us focus more on where the costs sit than on the costs themselves.

## Why Not a PQ Blind Signature

We first went through the published post-quantum blind signatures ([survey](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/docs/notes/pq-blind-signatures.md)). In short:
- none has an EVM verifier at a cost near the BLS check's; the two lattice schemes whose final signature is a plain signature are 4.70 KB ([ePrint 2026/1690](https://eprint.iacr.org/2026/1690)) and 31.78 KB ([ePrint 2026/1084](https://eprint.iacr.org/2026/1084)), and neither fits the drafted precompiles
- the mature route is Fischlin's (CRYPTO 2006): the issuer signs a commitment and the ticket proves knowledge of that signature, at 26 KB and up as implemented. At 16 gas a non-zero byte, its calldata alone costs hundreds of thousands of gas before any verification
- [EIP-8288](https://eips.ethereum.org/EIPS/eip-8288) could change this for a STARK proof, but its leanSTARK scheme is reserved and not yet defined

So this post goes the other way: keep the signature a plain FORS signature, which the EVM checks with keccak, and move the blinding into how the buyer gets its leaves.

## The Ticket

Let us first fix the syntax of FORS ([FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf), section 8), with $k$ trees of $t = 2^a$ leaves:
- $(sk, pk) \leftarrow KeyGen(\lambda, k, a)$, where $sk$ is the $k t$ secret leaves and $pk$ commits to the $k$ tree roots
- $(i_1, \dots, i_k) \leftarrow Idx(pk, m)$, the indices that the digest of $m$ selects, one per tree
- $\sigma \leftarrow Sign(sk, m)$, for each tree $c$ the secret leaf at $i_c$ and its authentication path
- $\{0,1\} \leftarrow Ver(pk, m, \sigma)$, which hashes each leaf up its path and compares the roots with $pk$

Intuitively, $Sign$ needs nothing from $sk$ but $k$ leaves. If the buyer can fetch exactly one leaf per tree, the leaf at $i_c$, with the issuer learning nothing of which, then the buyer signs by itself, taking the authentication paths from the leaf hashes the issuer publishes, and the result is a blind signature that the payer checks with plain $Ver$.

```
 ISSUER (key = one FORS instance)            BUYER
 k trees of t = 2^a secret leaves            m = 0x01|chi|P|mode|kappa|rho
 pk = (k, a, q, pp, root)                    (i_1..i_k) = Idx(pk, m)
      |                                            |
      |<============ private retrieval ===========>|
      |   the buyer gets leaf i_c of each tree c    |
      |   the issuer learns nothing of i_1..i_k    |
      v                                            v
 [ISSUER CONTRACT] D -> the key's pot         sigma = k leaves + k paths
                   (a cap of q purchases:           |
                    not built)                      v
 [ERC-4337 PAYMASTER] Ver: k(a+1)+1 keccak calls, compare with root

 unlinkable  : purchase -> spend            [ HOLDS, computationally ]
 unforgeable : (q/t)^k per digest query     [ HOLDS, from hashing ]
 answers     : checkable on chain           [ NO ]
```

The message $m$, $\chi$, $\kappa$, $\rho$, the spent rules, the pot and the paymaster's credit are the BLS ticket's; only $\sigma$ and its check change, and the scheme, `0x05`, is part of the key's identity $\chi$.

### The Math

The hashing is leanSPHINCS's: keccak256 cut to $n = 18$ bytes, tweaked by FIPS 205's compressed address. The digest binds the key, so that a digest query is useful against one key only: word $j$ of it is `keccak256("ETH_BLIND_GAS_FORS_V1" || keccak256(pk) || be32(j) || m)`, and the words, read as one bit string, are cut into $k$ indices of $a$ bits. $\sigma$ is $k (a + 1) \cdot 18$ bytes.

A FORS instance is a few-time signature: every signature reveals leaves. So a key answers at most $q$ purchases, and a buyer, or any coalition of buyers, knows at most the leaves it bought, a set $S_c$ in each tree $c$. To sign a fresh $m^*$ it needs $i_c(m^*) \in S_c$ in every tree, so a digest query lands with probability

$$
\Pr[\text{land}] = \prod_{c=1}^{k} \frac{|S_c|}{t} \le \left(\frac{q}{t}\right)^k = 2^{-k (a - \log_2 q)}.
$$

If a retrieval caps only the total, $\sum_c |S_c| \le k q$, the bound still holds by the inequality of arithmetic and geometric means. We take the least $a$ with $k (a - \log_2 q) \ge 128$, for $q \in \{2^8, 2^{10}, 2^{12}\}$ and $k \in \{16, 32\}$. Smaller $k$ gives a shorter $\sigma$ and a cheaper check, but a table $2^{128/k}$ times larger per tree, which the retrieval pays for.

> Reality check: The bound is tight, and we tested it. At reduced parameters ($k = 2$, $a = 6$, $q = 4$, a bound of $1/256$ per query), 400 buyers bought $q$ tickets each with indices chosen to help a forgery, then hashed 100,000 fresh messages each. Of 40,000,000 queries, 156,612 landed and every one verified, against 156,250 expected at the bound, a one-sided p-value of 0.18 ([forge](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/forge.json)).

## Four Retrievals

For each purchase the buyer must get, in each tree, the secret leaf at its index and nothing else, and the issuer must learn nothing about the indices:
- **R1, the whole masked table.** For each tree and index bit, a random 1-out-of-2 oblivious transfer gives the buyer one of two 16-byte keys, the one its bit picks; each entry is masked with a hash of the $a$ keys of its index (Naor and Pinkas, Journal of Cryptology 2005), and the issuer sends every entry. The transfers are [Masny and Rindal](https://eprint.iacr.org/2019/706)'s over ML-KEM-768, $k a$ of them, one message each way
- **R2, R1's masks and [SimplePIR](https://eprint.iacr.org/2022/949)** for the $k$ entries. The masks are fresh for each purchase, so the hint is too, and it is sent with the answers
- **R3, R1's masks and [YPIR+SP](https://eprint.iacr.org/2024/270)**, a PIR with no hint, measured with YPIR's own benchmark at each set's table size
- **R4, a fixed table and an oblivious PRF.** Each entry is masked once per key under one PRF key, and the masked table is public. The buyer gets its $k$ masks from [Pool](https://eprint.iacr.org/2025/1816), a post-quantum oblivious PRF, run inside the purchase by a driver built from Pool's code. A Pool evaluation is 8 bits, so a 128-bit mask is 16 evaluations, which the issuer counts

| Set ($q$, $k$, $a$) | Leaf table | $\sigma$ | R1 | R2 | R3 | R4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| $2^8$, 32, 12 | 2.36 MB | 7,488 B | 4.09 MB | 3.99 MB | 17.7 MB | 379 kB |
| $2^8$, 16, 16 | 18.9 MB | 4,896 B | 20.0 MB | 5.64 MB | 9.84 MB | 190 kB |
| $2^{10}$, 32, 14 | 9.44 MB | 8,640 B | 11.5 MB | 6.54 MB | 18.5 MB | 379 kB |
| $2^{10}$, 16, 18 | 75.5 MB | 5,472 B | 76.8 MB | 10.3 MB | 12.7 MB | 190 kB |
| $2^{12}$, 32, 16 | 37.7 MB | 9,792 B | 40.1 MB | 11.3 MB | 21.5 MB | 379 kB |
| $2^{12}$, 16, 20 | 302 MB | 6,048 B | 303 MB | 19.4 MB | 23.9 MB | 190 kB |

The retrieval columns are bytes per ticket, up and down together, each retrieval run end to end ([retrievals](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/retrievals.json), [YPIR](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/ypir.json), [R4](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/r4.json)). R2 moves fewer bytes than R1 at every set, R3 at four of the six, and R4 fewer than any other at every set.

The bytes per ticket are not the whole cost ([retrievals](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/retrievals.json), [Pool](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/pool.json)):
- **per key, every buyer** downloads the leaf hashes once to check its leaves, as large as the leaf table; with R4 by download, the masked table too
- **per ticket, the issuer** spends 0.05 to 4.8 s on R1, 0.23 to 22 s on R2 and 2.3 to 11 s on R3, since the masks, and so the table, the hint or YPIR's offline step, are fresh for each purchase
- **per key, the R4 issuer** spends 0.67 to 87 s building its table, almost all of it the PRF computed in the clear for every row, then answers a ticket's PRF requests in 0.28 to 1.1 ms
- **per buyer and key, R4** needs Pool's preprocessing: 1.68 MB by Pool's own benchmark, which covers 128 tickets at $k = 32$ and 256 at $k = 16$

> Notice that R4 moves the cost from the ticket to the key: the issuer pays once to build a public table, and each ticket is then a few hundred kB of PRF traffic. The other three pay for the whole table, or a PIR over it, on every purchase.

We also checked that the issuer's view of an R2 session does not depend on the message: at reduced parameters ($k = 4$, $a = 8$), 168 statistical tests on 5,000 sessions for each of two messages did not tell them apart, while a control that sent the PIR queries unmasked was told apart ([view](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/view.json)).

## On Chain

| Set ($q$, $k$, $a$) | Check (gas) | Least validation limit | `paymasterAndData` | Its calldata gas |
| --- | ---: | ---: | ---: | ---: |
| $2^8$, 32, 12 | 114,454 | 178,264 | 7,668 B | 121,224 |
| $2^8$, 16, 16 | 74,588 | 138,135 | 5,076 B | 79,932 |
| $2^{10}$, 32, 14 | 130,710 | 194,608 | 8,820 B | 139,704 |
| $2^{10}$, 16, 18 | 83,240 | 146,840 | 5,652 B | 89,040 |
| $2^{12}$, 32, 16 | 147,302 | 211,326 | 9,972 B | 157,956 |
| $2^{12}$, 16, 20 | 91,752 | 155,406 | 6,228 B | 98,316 |

The check is the paymaster's execution gas, compiled Solidity at about 270 gas a keccak call ([gas](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/gas.json)). Every set fits ERC-7562's `MAX_VERIFICATION_GAS` of 500,000, and the three sets with $k = 16$ check in less than BLS's 122,992 ([BLS gas](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-2/gas.json)) and fit the frames draft's 100,000, though no frames payer for `0x05` was built. $\sigma$ is 38 to 77 times as long as a BLS ticket's 128 bytes, and its calldata costs about as much as its check.

One ticket fetched by R4, with Pool run inside the purchase, was spent through the ERC-4337 paymaster and EntryPoint v0.9 on anvil, from a fresh EIP-7702 account that never held ether. The retrieval moved 370,720 bytes up and 8,224 down, and the bundle used 443,076 gas ([spend](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/results/phase-7/spend.json)).

## Why Wallets Should Not Accept It Yet

The specification lists five conditions for a scheme that wallets accept ([schemes](https://github.com/4w44h9jckz-boop/eth-blind-gas/blob/c37ebeb/docs/spec/02-schemes.md), section 2). `0x05` fails two of them, perfect or statistical blindness and answers checkable on chain, and has more limits besides:
- **Blindness is computational.** It rests on module-LWE (the transfers, Pool's base transfers included) and on LWE and RLWE (the PIRs), so a later attack on them would link past purchases. Pool's LWR protects the issuer's key, not the buyer. R1 could be made statistically blind with a dual-mode oblivious transfer in its decryption mode (Peikert, Vaikuntanathan and Waters, CRYPTO 2008), which needs a common reference string. R2, R3 and R4 by PIR cannot, since a single-server PIR that hides the query statistically must send the whole table (Chor, Goldreich, Kushilevitz and Sudan, JACM 1998). R4 by table sends its whole table anyway, so its blindness is the oblivious PRF's alone, and Pool's is computational.
- **Answers cannot be checked on chain.** Only the buyer can open an answer, so issuance moves off chain: no refund for a request left unanswered, and no burnt bond for a wrong answer.
- **The crowd is at most $q$.** A ticket hides among its key's purchases, 256 at $q = 2^8$, where a BLS key's crowd has no such limit.
- **A malicious issuer learns a little against R1 to R3.** It can corrupt part of a table for one buyer, and a purchase that succeeds tells it the indices avoided what it corrupted: at most $\log_2 (1 / \Pr[\text{success}])$ bits, at the price of failures the buyers see. R4's table is the same for everyone and leaks nothing this way.
- **Pool is secure against a semi-honest buyer only**, and its evaluations are 8 bits. A buyer who deviates can spend fewer rows on a leaf and guess the rest against the leaf hash, which by our argument (not measured) lowers the forgery cost to about $2^{90}$ hashes at $k = 32$ and $2^{102}$ to $2^{105}$ at $k = 16$.
- **The binding is not post-quantum.** $\kappa$ still signs with ECDSA, so a quantum adversary that sees a pending operation could bind its ticket to its own.
- **The issuer contract would need changes we did not build**: a cap of $q$ purchases per key, and payment without an on-chain answer. Our runs deployed the payer through a stand-in.

## Retrospective

- a ticket checked by hashing alone is cheap on chain: 74,588 to 147,302 gas for the check, about as much again for the calldata
- the cost moves into the retrieval, from 190 kB a ticket for R4 to 303 MB for R1 at the largest table
- R4 is the cheapest per ticket, but it rests on an oblivious PRF that is semi-honest only and gives 8 bits an evaluation
- blindness is computational and answers cannot be checked on chain, so `0x05` stays an exploration

What would make it usable, and where we would welcome pointers:
- a post-quantum oblivious PRF that is secure against a malicious client and gives a whole mask in one evaluation
- a statistically private retrieval for R1 without a common reference string
- or a post-quantum blind signature whose answers the issuer contract can check, for instance Fischlin's route with a leanSTARK proof once EIP-8288 defines it
