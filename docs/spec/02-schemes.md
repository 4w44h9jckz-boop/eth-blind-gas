# 02. Schemes

## 1. The interface

A scheme is listed by implementing four functions and stating three
constants. Everything else in the format is the same for every scheme.

| Function | Called by | What it checks |
| --- | --- | --- |
| `checkKey(pk)` | the issuer contract, at `register` | the key is well formed for the scheme: on its curve, in its subgroup, not the identity |
| `checkRequest(pk, req)` | the issuer contract, at `buy` | the blinded request is well formed, and the scheme allows another open request |
| `checkAnswer(pk, req, resp)` | the issuer contract, at `answer` | the answer is the key's correct response to the request |
| `verify(pk, m, sigma)` | each payer, and each mempool node | the ticket is the key's signature on $m$ |

| Constant | Meaning |
| --- | --- |
| `concurrency` | how many requests may be open at once under one key; a positive integer, or unbounded |
| `verifyGas` | an upper bound on `verify`'s gas on chain, which each route's payer must fit in its validation budget |
| `sigBytes` | the length of $\sigma$ as a transaction carries it |

`checkAnswer` lets the issuer contract settle a purchase as a fair exchange:
the buyer's $D$ moves to escrow only against a correct answer, and a request
left unanswered is refunded (`03-issuance.md`). A scheme whose answers
cannot be checked publicly cannot be listed.

## 2. The conditions for a scheme to be listed

A wallet lists a scheme only if all of the following hold:
1. **Blind against a malicious issuer.** The buyer can itself check
   everything its blindness depends on: the key's validity, and the answer's
   correctness. It does not have to trust that the issuers chose an honest
   key.
2. **Perfectly or statistically blind.** Not computationally blind. A
   blindness that fails later, to a better algorithm or a quantum computer,
   would link every past purchase at once. The record on chain cannot be
   withdrawn.
3. **Publicly checkable answers**, as section 1 requires.
4. **A stated concurrency, with a published argument.** Some blind schemes are
   secure only if requests are answered one at a time (section 4).
5. **A verification that fits.** `verifyGas` fits the validation budget of at
   least one route.

## 3. Who holds which list

- The wallet's list protects blindness. A wallet refuses to buy under a key
  whose scheme is not on its list. This is the list that matters. The issuers
  are the adversary of blindness, so they must not be the ones who choose the
  scheme.
- The issuer contract's list holds `checkKey`, `checkRequest` and
  `checkAnswer`. It is fixed when the contract is deployed. A new scheme means
  a new version of the contract.
- A payer's code holds `verify`. A payer verifies one scheme: its key's.

Issuers cannot hurt unforgeability by choosing a scheme. A forgery is paid out
of their own key's escrow, so for unforgeability they are not the adversary.
That is why they may choose the key, but not the scheme.

## 4. The entries

| Entry | Scheme | Concurrency | Verification on chain | Status |
| --- | --- | --- | --- | --- |
| `0x01` | threshold blind BLS on BLS12-381 | unbounded | hashing to G1 and one pairing check of two pairs, on EIP-2537 | **the default**: built from Phase 1 |
| `0x02` | blind Schnorr on secp256k1 | 1 | one `ecrecover` and one hash | specified here, not built in Phase 1 |
| `0x03` | blind RSA, salted | unbounded | an RSA verification on `MODEXP` | reserved |
| `0x04` | a zero-knowledge ticket | unbounded | a proof verification | reserved: the post-quantum successor |
| `0x05` | a FORS instance read by private retrieval | unbounded, at most $q$ purchases a key | $k (a + 1) + 1$ hashes and the digest | explored in Phases 7 and 8: built for the ERC-4337 route, not listable (`10-hash-ticket.md`) |

### 4.1 `0x01`: threshold blind BLS (the default)

The blind version of BLS signatures is Boldyreva's ("Threshold Signatures,
Multisignatures and Blind Signatures Based on the Gap-Diffie-Hellman-Group
Signature Scheme", PKC 2003). This entry uses its minimal-signature form:
signatures in G1, keys in G2. EIP-2537's precompiles make it checkable on
chain.

**The key.** The issuers run a distributed key generation and end with shares
$x_i$ of a secret $x$, $t$ of $n$, which no one holds whole. The registered
key is $\mathrm{pk} = x \cdot g_2$. Each issuer's public share is
$\mathrm{pk}_i = x_i \cdot g_2$. Issuer $i$, counted from 0, holds the
sharing polynomial's value at $i + 1$, as Commonware's key generation numbers
its shares.

**Hashing (version 1).** $H(m)$ is RFC 9380's hash to G1, suite
`BLS12381G1_XMD:SHA-256_SSWU_RO_`, of the framed message

$$\mathtt{0x17} \Vert \texttt{ETH\_BLIND\_GAS\_TICKET\_V1} \Vert m$$

under the domain separation tag `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_`.
The first byte is the namespace's length, 23, as a varint. This is exactly how
`commonware-cryptography` 2026.11.0 hashes a message under a namespace for
its minimal-signature variant, so the issuers and the wallet verify with that
library unchanged, and the Rust implementation calls it. The namespace sits in
the hashed bytes, and the tag is the standard one of the proof-of-possession
suite in the IRTF CFRG's BLS signature draft
([draft-irtf-cfrg-bls-signature-05](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/)).
`vectors/hash_to_g1.json` fixes it.

**Issuing one ticket.**
1. The buyer takes a nonzero scalar $r$, derived from its seed
   (`01-ticket.md`, section 3.1) or drawn at random, and requests
   $B = r \cdot H(m)$.
2. Each answering issuer returns $S_i = x_i \cdot B$. Anyone can check one
   answer: $e(S_i, g_2) = e(B, \mathrm{pk}_i)$.
3. Any $t$ answers combine by Lagrange interpolation at zero:
   $S = \sum_i \lambda_i S_i$. The issuer contract checks
   $e(S, g_2) = e(B, \mathrm{pk})$ before it accepts the answer.
4. The buyer unblinds $\sigma = r^{-1} \cdot S$, and keeps $\sigma$ only if
   $e(\sigma, g_2) = e(H(m), \mathrm{pk})$.

**Why it is blind.** For any message, $B$ is uniform over the nonzero points
of G1 when $r$ is uniform. A request says nothing about the $m$ inside it,
whatever the issuers compute, and blindness is perfect. When $r$ is derived
from the wallet's seed, blindness rests in addition on the seed's secrecy
(`01-ticket.md`, section 3.1). Phase 1 tested requests for two fixed messages
and could not tell them apart (`results/phase-1/uniformity.json`). The
buyer's checks in steps 3 and 4 also need $\mathrm{pk}$ to be in G2's
prime-order subgroup. `checkKey` and the wallet both check that.

**Verifying.** `verify` checks

$$e(\sigma, -g_2) \cdot e(H(m), \mathrm{pk}) = 1$$

with EIP-2537's pairing check, after hashing $m$ to G1:
- `expand_message_xmd` on the SHA-256 precompile;
- two reductions modulo $p$ on `MODEXP`;
- two calls to `BLS12_MAP_FP_TO_G1`;
- one `BLS12_G1ADD`.

At EIP-2537's prices (read 2026-12-15), the pairing check costs
$32600 k + 37700$ gas, so 102,900 for $k = 2$. A map costs 5,500 and an
addition 375. The whole check was measured at 122,006 gas inside a frames
`VERIFY` frame by exp-frames experiment 36 (`docs/sources.md`). Phase 4's
frames payer, which also checks the transaction's shape and $\kappa$'s claim,
used 125,010 gas in its `pay` frame (`results/phase-4/direct.json`). On the
ERC-4337 route, Phase 2 measured `verify` at 122,992 gas of execution for a
key-mode message, of which hashing to G1 is 18,251
(`results/phase-2/gas.json`).

**Many tickets at once.** Tickets under one key, on distinct messages,
aggregate: $e(\sum_i \sigma_i, g_2) = e(\sum_i H(m_i), \mathrm{pk})$ is still
one pairing check of two pairs, however many tickets there are. A node or an
issuer contract that checks many tickets or answers can weight each by a
128-bit coefficient, check the weighted sums in one pairing check, and find a
bad one by bisection. Unweighted sums are not enough: two tickets with their
signatures swapped pass an unweighted check, and `vectors/batch.json` has
that case.

Version 1 draws the coefficients from the batch itself, so a node needs no
randomness and two implementations agree on every step:

$$\mathrm{seed} = \mathrm{keccak256}(\texttt{ETH\_BLIND\_GAS\_BATCH\_V1} \Vert \mathrm{pk} \Vert \mathrm{item}_0 \Vert \dots \Vert \mathrm{item}_{k-1})$$

and $c_i$ is the first 16 bytes of $\mathrm{keccak256}(\mathrm{seed} \Vert i)$,
with $i$ as 4 bytes, and with a zero replaced by one. For tickets an item is
$m \Vert \sigma$; for answers it is $B \Vert S$. The batch passes if

$$e\Big(\sum_i c_i \sigma_i, -g_2\Big) \cdot e\Big(\sum_i c_i H(m_i), \mathrm{pk}\Big) = 1$$

Otherwise it is split in halves, each checked with the same coefficients,
down to single items. Every item is fixed before the coefficients are known,
so a bad batch passes only if its error is cancelled by coefficients the
submitter could not choose, with probability about $2^{-128}$ for each try.

**Unforgeability.** Boldyreva proves it from the chosen-target computational
Diffie-Hellman assumption, in the random oracle model. The argument puts no
limit on how requests interleave, so `concurrency` is unbounded. The
assumption is not post-quantum (`08-threats.md`).

### 4.2 `0x02`: blind Schnorr

Blind Schnorr signatures on secp256k1 can be verified on chain with one
`ecrecover`, by passing values that make the precompile compute
$s \cdot G - c \cdot X$ and comparing the result with the address of the
commitment $R$. A ticket is then $\mathrm{addr}(R) \Vert s$, 52 bytes.

**One request at a time.** Benhamouda, Lepoint, Loss, Orru and Raykova ("On
the (in)security of ROS", EUROCRYPT 2021) show how to forge blind Schnorr
signatures in polynomial time once enough sessions are open concurrently. So
this entry's `concurrency` is 1. The issuer contract opens one session per key
at a time. A gate key, distinct from the ticket key, signs each session's $R$,
so that no one can open a session with an $R$ whose discrete logarithm nobody
knows. The ticket key cannot be the gate, because a blind signer signs
whatever it is shown. Throughput is one ticket per session, and sessions are
sequential.

The entry is specified so that the format is not tied to BLS. It is not built
in Phase 1.

### 4.3 Reserved entries

- **`0x03`, blind RSA.** RFC 9474 standardises it, and it allows concurrent
  sessions. A malicious signer can choose a key under which blindness fails.
  RFC 9474 notes that such a signer "can construct an invalid public key", and
  Lysyanskaya (PKC 2023) analyses the consequence. Listing it needs a proof of
  the key's validity that the buyer checks, such as Goldberg, Reyzin, Sagga and
  Baldimtsi's certification of RSA moduli (ASIACRYPT 2019).
- **`0x04`, a zero-knowledge ticket.** A proof of membership in a set of
  purchases, with a nullifier, instead of a signature. It is the post-quantum
  successor, once a proof system's verification fits a validation budget.
  Note 000012 of `anthropics/crypto-notes` (at commit `a9d52cd`, read
  2026-12-23) builds post-quantum shielded ledgers of this shape from hashes
  and lattices: a final hash-based proof of 60 kB, or 120 bytes a payment
  when 500 payments share one; it also finds that a wallet can leak a
  secret by refusing to pay. One such proof per ticket would cost far more
  calldata than a validation budget allows (`docs/notes/pq-blind-signatures.md`,
  section 11.2), so the direction is one proof shared by a bundle. ERC-4337
  shares only accounts' signatures, through an aggregator, so a shared
  ticket proof would need a route of its own.

### 4.4 `0x05`: a ticket checked by hashing alone

A key is one FORS instance of $k$ trees of $t = 2^a$ leaf secrets,
registered as its root, and a ticket is the $k$ leaves that its message's
digest selects, with their paths. The buyer fetches the leaves by a private
retrieval, so the issuer learns neither the message nor the leaves, and the
payer checks the ticket by hashing alone. A key answers at most $q$
purchases, and a forger holding them succeeds with probability at most
$(q/t)^k$ per digest query. `10-hash-ticket.md` specifies it, argues the
bound, and records what Phases 7 and 8 measured.

It is not listable. Only the buyer can open an answer, which fails
condition 3. Its retrievals' blindness rests on module-LWE and LWE, which
fails condition 2, except for R4 by table with Sylvanite's oblivious PRF,
whose blindness is statistical under a bound counted in hash queries. Whether
that meets condition 2 is the owner's to decide.
Section 7 of `10-hash-ticket.md` checks it against each condition.
