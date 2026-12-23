# Post-quantum blind signatures and anonymous tokens: a survey for blind gas tickets

A survey of published work, made for Phase 7 (`PLAN.md` on the branch
`plan`). Every figure is quoted from the paper or code it names, or marked
as derived; none was measured here. This repository's own post-quantum
scheme and its measurements are in `docs/spec/10-hash-ticket.md` and
`results/phase-7/`.

The sources were read between 2026-12-15 and 2026-12-16. The setting: a buyer
pays an issuer on chain and obtains a ticket blindly, and later a smart
contract (EVM) or a mempool node verifies the ticket. The scheme in use is
threshold blind BLS (Boldyreva, PKC 2003), which is not post-quantum (PQ).

## 0. How this was read

- Papers were read from IACR ePrint through the mirror
  `https://opencryptology.org/<year>/<number>` (page) and `.pdf` (paper), in
  the version the mirror served on 2026-12-15 or 2026-12-16, converted to text
  with `pdftotext -layout`. Each entry gives the ePrint number; the venue is
  given only where the paper itself, or a citing paper, states it.
- Every figure names its paper and table or section. Figures marked
  "derived" are arithmetic done here on quoted figures; they are not
  measurements.
- Text extraction drops superscripts. Exponents such as $2^{32}$ or $2^{50}$
  were restored from context; where that is uncertain it is said.
- EIPs were read from `ethereum/EIPs` at commit
  `141441ed76dd195ed3cdf05a6897ddd6410df05f` (branch `master`), on 2026-12-16.
- Entries marked "added 2026-12-23" come from notes of
  `anthropics/crypto-notes` at commit `a9d52cd`, read on that date. Their
  figures are the notes' own; none was measured here.
- Implementations: repository URL, the HEAD commit seen with `git ls-remote`
  on 2026-12-15 or 2026-12-16, and the licence file as found. Code was read
  where stated, never run.
- "Moves" counts messages in one issuance. A two-move (round-optimal) scheme
  is concurrently secure as soon as it is secure, because each session is a
  single request and a single answer; ROS-type attacks target schemes with
  three or more moves.

## 1. Summary

What is practical today for this setting, and what is not.

1. **No PQ blind signature has an EVM verifier at a cost near the BLS path.**
   The BLS frames check costs 122,006 gas (`docs/sources.md`, the frames
   check). The two PQ schemes whose final signature is a plain lattice
   signature, with no proof inside, are the NTRU-GPV scheme of Blazy, Mallordy
   and Wen (ePrint 2026/1690; 4.70 KB, Table 2) and BRaccoon (ePrint
   2026/1084; a Raccoon signature of 31.78 KB, abstract and Table 1). Neither
   fits the draft precompiles as written: EIP-8052 is fixed to Falcon-512, and
   EIP-7885 requires the ring $\mathbb{Z}_q[X]/(X^n+1)$ with $n$ a power of
   two and $q$ a prime, $q \equiv 1 \bmod 2n$, while 2026/1690 uses
   $x^n - x^{n/2} + 1$ with $n = 1296$. Both are 2026 papers with parameter
   scripts only, and the security of 2026/1690 rests on two assumptions about
   its building blocks that BRaccoon Table 1 lists as non-standard.
2. **The mature route is Fischlin's (CRYPTO 2006).** The issuer signs a
   commitment, and the ticket is a non-interactive proof of knowledge of that
   signature. It is two-move, so concurrent security comes for free. It is
   implemented at 26 to 41 KB (Jeudy and Sanders, ePrint 2024/1289 and
   2026/083), 85.6 to 173.3 KB (Policharla et al., ePrint 2023/414, STARK
   over zkDilithium) and 87.9 KB (Feneuil, Provin and Rivain, ePrint
   2026/2961, with unmodified ML-DSA-44 as the issuer). On the EVM the
   contract must verify the proof. The calldata alone costs 16 gas per
   non-zero byte (EIP-7623), which is about $3.5 \times 10^5$ to
   $2.8 \times 10^6$ gas for 22 to 173 KB (derived), before any
   verification. Not viable on L1 today.
3. **EIP-8288 (Draft) changes this for the STARK route.** A transaction
   declares a leanSTARK dependency at a fixed 30,000 gas, and the block's
   recursive STARK carries the proof. A Fischlin ticket whose issuer signs
   with a hash-based signature and whose proof is a leanSTARK would then cost
   about 30,000 gas plus contract logic. However, the EIP text reserves
   `LEANSTARK_SCHEME` and declares it invalid until `get_deps_hash` is
   defined for it. No paper instantiates this design, so its proof size and
   proving time are unmeasured. Security from hash functions alone is
   possible for this design (Herranz and Louiso, ePrint 2025/2097; Ciampi,
   Della Monica and Visconti, ePrint 2026/145). Katz, Schroder and Yerukhimovich
   (TCC 2011) show that the hash must then be used inside the proof, never as
   a black box.
4. **Threshold issuance is thin.** There is one lattice threshold blind
   signature: Faller, Niot and Reichle (ePrint 2025/1566, S&P 2026). It has
   three moves and gives 66 to 115 KB signatures (Table 1), and its compact
   parameter set has 87-bit forgery security (Table 4). The threshold
   hash-based signatures (PRAWNS, ePrint 2026/2142; Cheon et al., ePrint
   2026/2360) are not blind as they stand: signers see the message, and the
   leaf index links issuance to redemption. Both become usable as the issuer
   inside Fischlin's construction, where the committee signs only a
   commitment and the signature and leaf index stay hidden in the proof
   (Section 8).
5. **Many published schemes are broken or have had their proofs repaired.**
   - CSI-Otter, BLAZE+ and BlindOR are broken by the parallel-ROS (pROS)
     attack (ePrint 2023/1603).
   - The blindness of HKLN20 is broken (ePrint 2026/2402).
   - The LIP-based scheme is broken (ePrint 2026/3286).
   - The Rainbow-based multivariate scheme is broken (ePrint 2024/720).
   - The lattice token Atlantis discloses attacks on itself (ePrint 2026/1248).
   - The definition behind AKSY22 has been revised (ePrint 2021/1565).
   - LaBRADOR parameter selection can fail completeness (ePrint 2026/2898).

   Any candidate should be read in its latest version.

Not practical for this setting:

- Isogeny schemes: verification takes seconds (Tanuki, ePrint 2025/1100,
  Table 2).
- HKLN20: 7.73 MB signatures and 7 sessions per key.
- LNP22: 16 MB of communication.
- Non-interactive blind signatures: 68 to 308 KB.
- FHE blinders: not instantiated. Threshold FHE signing takes 238.5 s per
  SPHINCS+ signature (ePrint 2026/2360, Table 4).

## 2. Comparison table

"Conc." is concurrent security. "Sig." is the size of the final signature or
token, "Comm." the issuance traffic, and "pk" the public or verification key.
"Thr." says whether a threshold or multi-issuer version exists. A dash means
the paper gives no figure.

| Scheme | Assumption (model) | Moves | Conc. | Sig. | Comm. | pk | Thr. | Code | Status |
|---|---|---|---|---|---|---|---|---|---|
| HKLN20, 2020/769, CRYPTO 2020 | RSIS (ROM) | 3 | no: 7 sessions (Sec. 6) | 7.73 MB (Fig. 9) | 34037.3 KB (2026/1084 T.1) | 443.7 KB (2026/1084 T.1) | no | none | blindness attacked, 2026/2402 |
| AKSY22, 2021/1565, CCS 2022 | OM-ISIS, MLWE, MSIS, NTRU (ROM) | 2 | yes | 45.19 KB (Sec. 5) | 1.37 KB (Sec. 5) | 0.8 KB (2026/1084 T.1) | no | estimator script only | Def. 4.1 revised (distinct targets) |
| LNP22, 2022/006, PKC 2022 | MSIS, MLWE (ROM), stateful signer | 2 | yes, $N = 2^{18}$ signatures max (Sec. 6) | 150 KB (Fig. 4) | 16 MB (Fig. 4) | 1.3 MB (Fig. 4) | no | none found | - |
| dPK22, 2022/834, CRYPTO 2022 | MSIS, MLWE, NTRU (QROM) | 2 | yes | 102.6 KB (Sec. 4.5) | 851 KB (34 MB unoptimised; Sec. 4.5) | about 56 KB (2026/1084 T.1) | no; partially blind variant | none found | - |
| BLNS23, 2023/077, CCS 2023 | R/MSIS, R/MLWE, NTRU (ROM) | 2 | yes, $Q_s = 2^{20}$ (2026/1084 T.1) | 22 KB (Sec. 3) | 60 KB est. (abstract); about 110 KB per 2026/1289 (as reported in 2026/1084 T.1) | 1 KB (Table 3) | no | none | - |
| Bootle et al. in LaZer, 2024/1846, CCS 2024 | ISIS-f (ROM) | 2 | yes | 27 KB (2026/1084 T.1) | 22 KB (2026/1084 T.1) | 1 KB (2026/1084 T.1) | no | lazer, MIT text | Bootle et al. paper not read |
| Jeudy-Sanders, 2024/1289, CRYPTO 2025 | MSIS, MLWE (ROM) | 3 (2-move variant, Sec. 6) | yes, $Q = 2^{32}$ | 41.12 KB (Table 5.2) | 59.63 KB (Table 5.2) | 53.94 KB (Table 5.2) | no | GPL-3.0 | - |
| Jeudy-Sanders, 2026/083 | MSIS, MLWE (ROM) | 2 when $b_2 = 0$ | yes | 26.19 KB (Table 4.4) | 36.15 KB (Table 4.4) | - | no | none found | OMUF 122 bits (Table 4.4) |
| BMW26, 2026/1690 | MSIS, MLWE, NTRU (ROM) + 2 instantiation assumptions | about 2.2 expected (1.1 attempts, Table 2) | yes | 4.70 KB, plain NTRU-GPV (Table 2) | about 120 KB (Table 2) | 4.85 KB (2026/1084 T.1) | no | parameter script | 116-bit set (Table 2) |
| BRaccoon, 2026/1084 | Raccoon, MLWE, MSIS (ROM) | 4 | yes, $Q_s = 2^{32}$ | 31.78 KB, plain Raccoon (T.1) | about 862 KB (abstract) | 5.39 KB (T.1) | no | parameter scripts | - |
| KLR26, 2025/1886, CRYPTO 2026 | lattice instantiation | 4 | yes | about 350 KB (2026/1084 T.1) | about 9000 KB (2026/1084 T.1) | about 122,750 KB (2026/1084 T.1) | no | - | ePrint version read is DL-based |
| FNR, 2025/1566, S&P 2026 | OM-ISIS (ROM) | 3 | yes, $Q_S = 2^{50}$ (exponent restored) | about 66 KB compact, 115 KB easy (Table 1) | 30.7 / 24.6 KB per party (Table 1) | - | **yes, up to T = 16** | MIT | compact set: 87-bit forgery (Table 4) |
| FPR, 2026/2961 | ML-DSA-44 issuer + SmallWood+ (ROM) | 2 (Fischlin) | yes | 87.9 KB (Tables 1, 10) | - | ML-DSA-44 | via threshold ML-DSA only | prototype, Python orchestration | - |
| Baum-Beckmann, 2026/2473 | ML-DSA issuer + VOLEitH | 2 (Fischlin) | yes | 1011.9 KB (2026/2961 T.1) | - | ML-DSA | multi-issuer hiding | vole-mole PR 49, BSD-3 | - |
| Policharla et al., 2023/414 | zkDilithium + STARK (ROM) | 2 (Fischlin) | yes | 85.6-173.3 KB (Table 1) | 2.4 KB (Table 1) | zkDilithium2 | no | MIT | 115-bit conjectured proof security |
| BCGY24 NIBS, 2024/614, ASIACRYPT 2024 | rOM-ISIS (ROM) | 1 (0 B R->S with PKI) | yes | 68 KB (Table 1) | 0.96 KB S->R (Table 1) | - | no | none found | weaker privacy notion |
| BGY batched NIBS, 2025/1771, PKC 2026 | lattice + PRF (ROM) | 1 | yes | 308 KB (abstract) | < 1 KB (abstract) | - | no | - | - |
| CSI-Otter, 2023/1239, CRYPTO 2023 | GAIP (ROM) | 3 | **no** | 8 KB (Table 2) | 16 KB (Table 2) | 128 B (Table 2) | no | - | **broken**: 2023/1603, 2023/1588 |
| Tanuki-3, 2025/1100, ASIACRYPT 2025 | OM-GAIP (ROM) | 3 | yes | CSIDH 4.50 KB; LESS 64.7 KB (Table 1) | - | 4.4 KB; 936 KB (Table 1) | no | proof of concept | sign 11.3-13.3 s CSIDH (Table 2) |
| LEAF, 2025/1585 | OM-GAIP, LESS (ROM) | 3 | yes | 4.42 KB (Table 1) | - | 936 KB (Table 1) | no | C | - |
| Wombat, 2026/928 | GAIP (ROM) | 3 | yes | 8.89 KB CSIDH; 8.84 KB LESS (Table 1) | - | 4.38 KB; 1.86 MB (Table 1) | no | - | - |
| Bouillaguet et al., 2025/895, S&P 2026 | UOV / MAYO / Wave EUF-CMA (ROM) | 2 | yes | 3,772-12,524 B (Table 4) | 0.4-34 MB issuance proof (Table 5) | 5,488 B to 66.6 KB (Table 4) | no | - | - |
| PoMFRIT, 2026/109 | one-more MAYO or plain MAYO, VOLEitH (ROM) | 2 | yes | 6.73 KB one-more; 16.51-24.32 KB plain (Table 3) | 0.45 KB (abstract, Table 3) | 1.420 KB MAYO | no | repo, no licence file found | - |
| PSM17, 2017/131, FC 2017 | Rainbow | 2 | - | - | - | - | no | - | **broken**: 2024/720 |
| Herranz-Louiso, 2025/2097 | CRHF (programmable ROM) | 2 | yes | about 250 KB est. (Sec. 4.2); 519 MB PoC (Table 2) | - | 32 B PoC (Table 2) | no | `blind_MSS`, no licence file | - |
| Ciampi et al., 2026/145 | OWF (non-programmable RO), UC | 2 | yes | about 250 KB est. (appendix) | - | - | no | - | - |
| Boneh-Kim, 2026/574 | FHE + any signature | 2 | yes | same as the base signature | - | base | threshold FHE possible | - | not instantiated |
| Atlantis token, 2026/1248 | OM-ISIS, LWE (ROM) | 2 | - | 129 KB (abstract) | 70 KB (abstract) | Falcon-512 | no | - | **attacks disclosed** (App. D) |

## 3. Lattice-based schemes

### 3.1 Blinded identification schemes

- **Rueckert** (ePrint 2008/322, ASIACRYPT 2010): the first lattice blind
  signature. HKLN20 (ePrint 2020/769) Section 1.2 shows that its proof is
  flawed. The same section shows BLAZE (ePrint 2019/1167, FC 2020) is not
  one-more unforgeable, using a restart attack, and lists flawed proofs in
  BLAZE+ and related work.
- **HKLN20** (ePrint 2020/769, CRYPTO 2020): three moves, SIS in the ROM.
  Blindness is proven only against an honest signer key. Because a lattice
  analogue of ROS was possible, the proof allows only 7 signing queries per
  key (Section 6). The signature is 7.73 MB for $n = 1024$, $m = 200$ and
  $q \approx 2^{3550}$ (Fig. 9).
  - Lai and Yu (ePrint 2026/2402, version 2026-11-11) find a bug in the
    blindness proof. They give an attack with an honest key and an
    honest-but-curious signer that exploits correlations between tree leaves
    (abstract), and they discuss a repair.
- **BlindOR** (ePrint 2021/1385) and **BLAZE+** are broken in polynomial time
  by the pROS attack of Katsumata, Lai and Reichle (ePrint 2023/1603;
  PKC 2024 per the bibliography of ePrint 2025/1566).
- **KLR26** (ePrint 2025/1886; CRYPTO 2026 per the bibliography of ePrint
  2026/1084). The ePrint version read gives a discrete-log instantiation.
  BRaccoon Table 1 reports a lattice instantiation with four moves, a
  signature of about 350 KB, communication of about 9000 KB and a
  verification key of about 122,750 KB. Its Appendix F says these figures
  were computed by BRaccoon's authors.

### 3.2 Fischlin-type ("NIZK in the signature")

The user commits to the message. The signer returns a short preimage or
signature on the commitment, and the user outputs a zero-knowledge proof of
knowledge of the signature and of the commitment's opening.

- **AKSY22** (Agrawal, Kirshanova, Stehle, Yadav; ePrint 2021/1565, CCS 2022)
  - Assumptions: one-more-ISIS, Ring/Module-LWE, MSIS and NTRU, in the ROM.
  - Two moves.
  - Signature 45.19 KB, of which the proof is 37.18 KB. Transcript 1.37 KB.
    Core-SVP 109 bits (Section 5).
  - Falcon-based signing takes 0.15 to 0.3 ms (Section 5).
  - The estimator script is at
    `https://gitlab.com/ElenaKirshanova/onemoresis_estimates`.
  - The PDF served by the mirror is dated 10 October 2026. Its Definition 4.1
    now requires the one-more-ISIS targets to be distinct. Remark 4.2 gives
    the reason: preimages of $t$ and of $0$ yield preimages of $t$, $t + 0$
    and $t - 0$. Theorems 4.3 and A.1 are revised to match. ePrint 2024/614
    Section 2.5 notes the same issue.
- **LNP22** (Lyubashevsky, Nguyen, Plancon; ePrint 2022/006, PKC 2022)
  - Assumptions: MSIS and MLWE. Two moves.
  - The signer is stateful, and the number of signatures per key is bounded
    by $N = 2^{18}$ (Section 6).
  - Public key 1.3 MB, signature 150 KB, communication 16 MB (Fig. 4).
  - The user's offline work grows linearly in $N$.
- **dPK22** (del Pino, Katsumata; ePrint 2022/834, CRYPTO 2022)
  - Assumptions: MSIS and MLWE, plus NTRU for the straight-line extractor.
    Proven in the QROM.
  - Signature 102.6 KB. The first flow is 34 MB, or 851 KB with the
    classical-ROM optimisation of Section 4.4 (Section 4.5).
  - A partially blind extension is given (Section 3.6, Appendix C).
- **BLNS23** (Beullens, Lyubashevsky, Nguyen, Seiler; ePrint 2023/077,
  CCS 2023)
  - Two moves.
  - Signature 22 KB, of which the proof is 21.5 KB (Section 3). Public key
    1 KB and secret key 2 KB (Table 3).
  - The transcript is estimated at "as small as 60 KB" (abstract). Biasioli
    et al. (ePrint 2026/1289) treat this proof as a case study. BRaccoon
    (ePrint 2026/1084) reports their result as about 110 KB and gives
    $Q_s = 2^{20}$ (Table 1 and the text below it).
  - Proving the user's first-message relation over a hash is estimated at
    under 20 s, and verifying it at under 10 s, with generic hash-based
    proofs (Section 1.1).
  - The paper also gives a 48-byte keyed-verification blind signature, which
    is not publicly verifiable and so does not suit a contract.
  - Biasioli et al. (ePrint 2026/1289) Table 4 times the commitment proof of
    this protocol, using their candidate hash function of Section 4.3: 1.22 s
    to prove and 0.62 s to verify with zero knowledge, for message dimension
    10 on one core of an i7-11850H.
- **LaZer** (Lyubashevsky, Seiler, Steuer; ePrint 2024/1846, CCS 2024)
  - The library contains `python/blindsig`, a Falcon-512-ring preimage with
    LNP proofs, in the style of Bootle et al.
  - Repository `https://github.com/lazer-crypto/lazer`, HEAD
    `b958e247a2fdb9593b3c25c9603c6c5305c19420` (2026-10-09). The licence file
    is MIT text with "Copyright (c) 2022-2026 IBM".
  - The paper gives no blind-signature figures; its Table 1 covers anonymous
    credentials. LaBRADOR requires AVX-512.
  - BRaccoon Table 1 lists the Bootle et al. scheme with this
    implementation: ISIS-f, signature 27 KB, communication 22 KB.
- **Jeudy and Sanders, "Improved lattice blind signatures from recycled
  entropy"** (ePrint 2024/1289; CRYPTO 2025 per the bibliography of ePrint
  2026/1690)
  - Three moves, because the signer first sends a tag. A two-move variant is
    in Section 6.
  - Table 5.2, $Q = 2^{32}$: signature 41.12 KB, transcript 59.63 KB, public
    key 53.94 KB. Without the security loss: 36.37 KB and 53.19 KB.
  - Table 5.3, i7-12800H: first proof 499 ms, its verification 123 ms,
    presignature 74 ms, second proof 391 ms, final verification 91 ms; whole
    issuance 1096 ms.
  - Code: `https://github.com/latticeblindsignature/lattice-blind-signature`,
    HEAD `3370fce7a789df231bce2333f250f85c8777ac38`, GPL-3.0. It is built on
    `https://github.com/Chair-for-Security-Engineering/lattice-anonymous-credentials`
    (GPL-3.0).
- **Jeudy and Sanders, "Tag-friendly lattice sampler"** (ePrint 2026/083)
  - Table 4.4: transcript 36.15 KB, blind signature 26.19 KB. Round-optimal
    when $b_2 = 0$. $\lambda_{blind} = 128$, $\lambda_{omuf} = 122$.
  - Their sampler's standard-model signature is 3.52 KB (same table).

### 3.3 Schemes whose output is a standard lattice signature

These matter most for the EVM, because the verifier checks a plain signature
and no proof.

- **Blazy, Mallordy, Wen** (ePrint 2026/1690, "Concurrently secure compact
  blind signatures from standard lattice assumptions")
  - Verification checks $A\sigma = H(m, \rho) \bmod q$ and
    $\|\sigma\| \le \beta$ with $A = (h, 1)$ (Fig. 3). The signature carries
    $s_2$ and $\rho$: $n \log_2 q + 256$ bits (Section on parameters, p. 32).
  - Table 2: ring $x^n - x^{n/2} + 1$ with $n = 1296$ and prime
    $q \approx 2^{29}$, using a Mitaka or Antrag sampler. Signature 4.70 KB
    at 116 bits; 4.54 KB and 5.57 KB for the other two sets ($n = 1296$ and
    $1536$). Transcript about 120 KB.
  - Expected number of attempts: 1.1 for honest users, at most 2.5 for
    malicious users when $k = 2^{10}$ (Table 2).
  - The authors chose this ring because power-of-two rings gave only 90 bits
    at $n = 1024$ and jumped to 219 bits at $n = 2048$ (text above Table 2).
  - BRaccoon Table 1 gives the verification key as 4.85 KB. Its footnote 6
    says that security also rests on two assumptions about intermediate
    protocols ($BS_{UNF}$, $BS_{BLIND}$).
  - Script: `https://github.com/lolam0066/LatticeBlindSignature`, HEAD
    `913d6ca36fa03ea3b839852fba270bdf80547041`; no licence file found.
- **BRaccoon** (Hanzlik, Manulis, Mula, Pulval-Dady, Silde, Slamanig; ePrint
  2026/1084, version 2026-09-28)
  - Four moves. The output is a standard rounded-Raccoon signature.
  - Table 1:

    | $Q_s$ | Signature | Communication |
    |---|---|---|
    | $2^{32}$ | 31.78 KB | about 862 KB |
    | $2^{20}$ | 28.00 KB | about 794 KB |
    | $2^{64}$ | 43.10 KB | about 1066 KB |

    The verification key is 5.39 KB.
  - Parameters for all sets (Section 5.4): $n = 256$,
    $\log_2 q_{sig} = 66$, $k = 12$, $\ell \in \{14, 16, 22\}$.
  - Uses ZK-LaBRADOR with SHA3.
  - Parameter scripts: `https://github.com/Heltorfx/BRaccoon-Parameters`,
    HEAD `8bee4a86cb9a948f3eea9a84b409cfe2aa7fac1e`; licence not checked.
- **Boneh and Kim, "A universal blinder"** (ePrint 2026/574): one-round blind
  signatures from FHE for any signature scheme. The output format is identical
  to the base scheme, so a blind ML-DSA, Falcon or SLH-DSA signature would
  verify with an unmodified verifier. BRaccoon notes that it is not concretely
  instantiated, and this survey found no instantiation.

### 3.4 Unmodified ML-DSA or Dilithium as the issuer

- **Feneuil, Provin, Rivain** (ePrint 2026/2961, version 2026-11-23)
  - The issuer runs ML-DSA-44, and the blind signature is a SmallWood+
    proof of knowledge.
  - Table 10: 87.9 KB, signing 2.0 s, verification 1.7 s for ML-DSA-44;
    161.9 KB for ML-DSA-65 and 240.6 KB for ML-DSA-87.
  - Table 1 times the non-optimised prototype at 2046 ms to prove and
    1745 ms to verify (Intel Core Ultra 7 255H). The paper notes the
    prototype is partly Python.
- **Baum and Beckmann, edaBitE** (ePrint 2026/2473)
  - Unmodified ML-DSA issuer, VOLE-in-the-head proof, issuer hiding.
  - 2026/2961 Table 1 lists it at 1011.9 KB, prover 1761.0 ms, verifier
    897.9 ms. The abstract of 2026/2473 states about 1 MB, under 1 s to
    produce and about 0.5 s to verify.
  - Code is referenced as `https://github.com/cloudflareresearch/vole-mole`
    pull request 49. Repository HEAD
    `87af6871f49d29f9613ee893485c50566ca7d620`, BSD-3-Clause
    ("Copyright (c) 2026, Cloudflare, Inc.").
- **Policharla, Westerbaan, Faz-Hernandez, Wood** (ePrint 2023/414): see
  Section 9.
- **Proofs of ML-DSA and Falcon signatures.**
  - Sharp, Woo, Peikert and Grubbs (ePrint 2026/3195) give proofs of
    possession: GordieHowe proofs of 213.6 KiB and 198.5 KiB for ML-DSA-44
    and Falcon-512, in 26 ms and 17 ms (abstract). Mirage gives 240-byte
    proofs, but they are sound only against classical adversaries.
  - Their Section 5 shows that publishing ML-DSA's commitment $w_1$, to make
    proofs cheaper, leaks information about the signing key. A blind design
    must keep $w_1$ inside the proof; in a blind setting $w_1$ would also
    link sessions. 2026/2961 and 2026/2473 both treat $w_1$ as a witness.
  - Sharp and Grubbs (ePrint 2026/2615): proving knowledge of an ML-DSA-44
    signature on a private message takes 60.1 ms, with a 549 KiB proof and
    at least 116 bits against quantum adversaries (abstract).

### 3.5 Threshold and multi-signer lattice schemes

- **Faller, Niot, Reichle** (ePrint 2025/1566, S&P 2026)
  - The first lattice threshold blind signature. Three moves.
  - Based on one-more-ISIS; a less efficient variant uses rOM-ISIS.
  - Up to $T = 16$ signers; $Q_S = 2^{50}$, with the exponent restored from
    context.
  - Table 1 (per party / signature):

    | Set | Per party | Signature | Without online extraction |
    |---|---|---|---|
    | Compact | 30.7 KB | about 66 KB | 188 KB |
    | Easy-to-deploy | 24.6 KB | 115 KB | 306 KB |

  - Table 3: 2-of-3 signing takes 1.502 s distributed and 0.123 s local;
    4-of-16 takes 1.933 s and 0.166 s. Finalisation takes 2.263 s and
    verification 1.270 s.
  - Table 4: the compact set has only 87-bit core-SVP security against
    forgery; the easy set has 124.
  - No robustness or identifiable abort.
  - Code: `https://github.com/GuilhemN/Blind-Threshold-Signatures-Lattices`,
    HEAD `5e8dd829a61169f662e94ab8f65302ff2553d080`, MIT ("Copyright (c)
    2023 Plover Signature Team"), Python on LaZer.
- **Blind multi-signatures** ($n$-of-$n$), found but not read in depth:
  BMRaccoon (ePrint 2026/2870); BMuSig-L (ePrint 2026/2894); and Karantaidou
  et al. (ePrint 2024/1406), blind multisignatures for tokens with
  decentralised issuance.
- **Generic route:** any Fischlin-type scheme becomes threshold if the
  issuer's signature on the commitment is a threshold signature with the
  standard verification equation, because the committee signs only the
  commitment. Section 8 applies this to hash-based signatures.
- **Committees for the generic route**, added 2026-12-23 from notes of
  `anthropics/crypto-notes` at commit `a9d52cd` (Section 0). Each would sign
  the buyer's commitment, and the ticket would prove knowledge of that
  signature; neither the notes nor this survey estimates that proof.
  - Threshold ML-DSA under the unmodified FIPS 204 verifier (note 000001:
    specifications, proofs, Rust and benchmarks for many designs). At
    ML-DSA-65, assuming its lattice problems, the busiest party sends 4.1 to
    5.9 kB per signature at 3 of 4 with one corrupt (Ogive, 3.2 to 5 rounds
    after the message), and 9.8 to 13.7 kB at 5 of 7 with two corrupt
    (Pingo, five rounds) (`ideas/across/small-groups.md`, Table 1).
  - Partial responses are masked and honest attempts fail, so evidence
    against a wrong member has to be built into the design (note 000001,
    README), where a BLS partial is checked on its own. In Nilas, a design
    with short-lived keys, the coordinator identifies the sender of a
    malformed reply, a false opening or a long response.
  - Potluck, threshold FAEST' (note 000006). FAEST' hashes the message into
    the third challenge, so its verifier differs from FAEST v3's. Before the
    message, an honest-majority MPC among at least $2t - 1$ parties makes a
    presignature: 13 MB and 200 one-way rounds per party at 2 of 3
    (EM-128f). Signing then takes two round trips and 1.8 kB. A presignature
    serves one message, so each purchase would need one.
  - Threshold MQOM (note 000008): the same protocol under MQOM's unmodified
    verifier. A presignature costs 137 one-way rounds and 10.5 MB per party
    at 2 of 3 (fast set), for a signature of 3,316 bytes.
  - All three need an honest majority, where threshold BLS with a quorum of
    $t = n - \lfloor (n-1)/3 \rfloor$ resists $t - 1$ colluders.

### 3.6 Non-interactive blind signatures (NIBS)

- **Baldimtsi, Cheng, Goyal, Yadav** (ePrint 2024/614, ASIACRYPT 2024)
  - Assumption: rOM-ISIS.
  - Table 1: the signer sends 0.96 KB, the receiver sends nothing given a
    PKI, and the signature is 68 KB.
  - Privacy follows a weaker notion (Hanzlik's).
- **Baldimtsi, Goyal, Yadav** (ePrint 2025/1771, PKC 2026): batched NIBS,
  308 KB signatures with under 1 KB of communication (abstract).
- **Ganguly et al.** (ePrint 2025/1848) attack the ProvSec 2024 lattice NIBS
  of Zhang et al. Nonce blindness and receiver blindness both fail with
  probability 1, and the unforgeability proof is flawed (abstract).
- **Baldimtsi, Hanzlik, Yadav** (ePrint 2026/400) give threshold-issued
  NIBS, but they are pairing-based (Pointcheval-Sanders) and not PQ.

### 3.7 Lattice isomorphism (LIP)

- **Hinman, Kuchta et al.** (ePrint 2026/722) propose LIP-based blind
  signatures.
- **Bencina and Siemer** (ePrint 2026/3286) break them: one-more
  unforgeability falls to a single session, and blindness falls to linear
  algebra over $\mathbb{Q}$. Both attacks are confirmed experimentally
  (abstract).

### 3.8 Other lattice papers found, not read in depth

- ePrint 2026/226: an identity-based blind signature from module lattices.
- ePrint 2026/187 and 2026/291: the hardness of ISIS and SIS with hints, the
  family the one-more assumptions belong to.
- ePrint 2020/260: a (partially) blind signature without restart.

## 4. Isogenies and group actions

- **CSI-Otter** (Katsumata, Lai, LeGrow, Qin; ePrint 2023/1239, CRYPTO 2023)
  - Three moves, GAIP.
  - Table 2: public key 128 B, signature 8 KB, signer bandwidth 16 KB. The
    rGAIP variant has a 512 B key and a 4 KB signature. The partially blind
    variant has a 24 KB signature.
  - About 30 s to sign and 10 s to verify, estimated at 40 ms per group
    action.
  - Its security covers only polylogarithmically many concurrent sessions,
    and it is broken concurrently:
    - Do, Hanzlik and Paracucchi, M&M'S (ePrint 2023/1588, EUROCRYPT 2024):
      forgery after 128 concurrent sessions, or 8 with the optimised attack.
    - Katsumata, Lai and Reichle, pROS (ePrint 2023/1603): a polynomial-time
      break. 4-concurrent CSI-Otter falls in about $2^{34}$ hash evaluations.
- **Tanuki** (Hanzlik, Lai, Mula, Paracucchi et al.; ePrint 2025/1100,
  ASIACRYPT 2025)
  - Three moves, one-more GAIP (OM-GAIP).
  - Framework 3 is secure against polynomially many concurrent sessions.
    Table 1, set (70,70): CSIDH key 4.4 KB and signature 4.50 KB; LESS key
    936 KB and signature 64.7 KB.
  - Table 2: CSIDH-512 signing 11.3 to 13.3 s and verification 3.5 to
    4.1 s; LESS signing 81 to 95 ms and verification 28 to 33 ms.
  - Remark 3: the MEDS and ALTEQ parameters are now insecure.
- **LEAF** (Lai, Persichetti; ePrint 2025/1585)
  - LESS with canonical forms; concurrent (OM-GAIP).
  - Signature 4.42 KB and key 936 KB (Table 1).
  - Signing takes 268 Mcycles, about 99 ms (abstract). C implementation.
- **Wombat** (Hanzlik, Lai, Paracucchi, Persichetti et al.; ePrint 2026/928)
  - Standard GAIP rather than a one-more variant; concurrent.
  - Table 1: CSIDH signature 8.89 KB with a 4.38 KB key; LESS signature
    8.84 KB with a 1.86 MB key.
- **Others:**
  - Duong et al. (ePrint 2025/397): generic group-action blind signatures.
  - Duong et al. (ePrint 2026/692): isogeny partially blind signatures,
    sequential security only.
  - Duong, Susilo, Zhang (ePrint 2026/508): an algebraic group-action-model
    analysis.
  - Barreto and Zanon (ePrint 2023/067): a CSIDH instantiation of "blind
    signatures from zero-knowledge arguments".
- **EVM fitness:** none. Verification costs seconds of CPU for CSIDH, and
  LESS keys run from 936 KB to 1.86 MB.

## 5. Code-based

- **LESS-based schemes:** LEAF, Tanuki-LESS and Wombat-LESS (Section 4).
- **MEDS-based** (Kuchta, LeGrow, Persichetti; ePrint 2025/274): the
  underlying MEDS parameters are insecure, per Tanuki Remark 3.
- **Blazy et al., CFS/RankSign-based** (HAL hal-01610410; ISIT 2017 per
  search results): not read. AKSY22 Section 1 describes it as several MB
  and not round-optimal.
- **Wave blinded through Bouillaguet et al.** (ePrint 2025/895): 39 to
  138 KB (Table 4).

## 6. Multivariate, MPC-in-the-head and VOLE-in-the-head

- **Petzoldt, Szepieniec, Mohamed** (ePrint 2017/131, FC 2017): Rainbow-based.
  ePrint 2025/895 gives its signature as about 28.5 KB with a 106.8 KB key.
  Beullens (ePrint 2024/720) breaks it in polynomial time: the MQ commitment
  is not binding.
- **Bouillaguet, Feneuil, Maire, Rivain, Sauvage, Vergnaud** (ePrint 2025/895,
  S&P 2026)
  - Blinds any hash-and-sign signature using an MPC-in-the-head proof.
    One-more unforgeability reduces to EUF-CMA plus the ROM.
  - Table 4:

    | Variant | pk | Signature |
    |---|---|---|
    | Blind-UOV-Is | 66.6 KB | 3,772 to 9,484 B |
    | UOV-Ip | 43.6 KB | 4,256 to 11,244 B |
    | MAYO2 | 5,488 B | 4,608 to 12,524 B |

  - Table 5: the user's issuance proof $\pi_1$ is 0.4 to 3.7 MB with Anemoi
    and 4 to 34 MB with Keccak (Shockwave estimates).
- **PoMFRIT** (Baum, Beckmann, Beullens, Mukherjee, Rechberger; ePrint
  2026/109)
  - MAYO with VOLE-in-the-head. Issuance needs 0.45 KB (abstract).
  - Table 3:

    | Variant | Assumption | Signature | Verification |
    |---|---|---|---|
    | One-More-MAYO-128s | one-more | 6.73 KB | 91 ms |
    | One-More-MAYO-128f | one-more | 10.39 KB | 40 ms |
    | RainHash | plain MAYO | 16.51 KB | 125 ms |
    | SHAKE256-deg16 | plain MAYO | 24.32 KB | 143 ms |

  - The MAYO public key is 1.420 KB.
  - Artifacts: `https://github.com/shibammukherjee/pq_blind_signatures`,
    HEAD `b984d1f141e318a351af9a660a3e6cee26307b65`, Zenodo DOI
    10.5281/zenodo.17979641. No licence file found.
- **EVM fitness:** the token is a VOLEitH or MPCitH proof. A contract would
  have to run the proof verifier, which means thousands of hash or block
  cipher calls. No EIP covers it, and none of these papers estimates gas.

## 7. Hash-based blind signatures

- **Fischlin** (CRYPTO 2006; preliminary version from the authors' site)
  - Two moves with a CRS, from trapdoor permutations and CRHF.
  - Strong one-more unforgeability, which counts message-signature pairs,
    needs unique proofs. Otherwise one signing session can yield several
    proofs on the same message. Tickets are unaffected if the contract
    records a spent serial (nullifier) per message.
- **Herranz and Louiso** (ePrint 2025/2097, CC BY-NC)
  - A Fischlin variant in the programmable ROM whose security rests only on
    collision-resistant hashing.
  - Section 4.2 estimates about 250 KB with Halevi-Micali commitments,
    SPHINCS+ and Ligero++.
  - Proof of concept: a Merkle signature with $h = 10$ (1024 signatures) and
    ZKBoo with 219 repetitions. Table 2: signer 0.65 s, prover 7.12 s,
    verifier 3.25 s, signature about 519 MB, public key 32 B.
  - Code: `https://github.com/hlouiso/blind_MSS`, HEAD
    `f15be2c04dec6f06594fe47515800e39baa446ea`; no licence file found.
- **Ciampi, Della Monica, Visconti** (ePrint 2026/145)
  - Two moves, UC-secure, from one-way functions and a non-programmable RO.
  - Appendix estimate: SPHINCS+-sha2-128f verification takes 13,117 SHA-256
    calls (signing 112,937). The relation holds about 13,500 SHA-256 calls,
    giving about 250 KB with Ligero++.
- **Why the hash must be inside the proof:** Katz, Schroder and Yerukhimovich
  (KSY11, TCC 2011) show there are no black-box blind signatures from one-way
  functions, one-way permutations or random oracles. This holds even for 1-bit
  messages and honest-but-curious security. Every hash-based blind signature
  therefore proves statements about the hash circuit.
- **Fit with Ethereum's hash-based tooling:** a STARK is a hash-based proof,
  so a Fischlin ticket with a hash-based issuer signature and a STARK proof
  rests on hash functions alone. EIP-8288 already defines leanSPHINCS and
  leanSTARK as protocol objects (see Section 11). Herranz-Louiso and Ciampi et
  al. give the security argument; no paper measures this instantiation.
- **This repository's scheme `0x05`** (`docs/spec/10-hash-ticket.md`) takes
  another way round the black-box impossibility above. It gives up unbounded
  signing: a key is one FORS instance that answers at most $q$ purchases, and
  the buyer fetches its $k$ leaves by oblivious transfer or private retrieval.
  Its blindness rests on public-key assumptions (ML-KEM, LWE), not on hashing
  alone, so that result does not apply, and no proof about the hash circuit is
  needed. The ticket is a plain FORS signature, checked by hashing. Its costs
  are measured in `results/phase-7/`.

## 8. Threshold hash-based signatures

For each scheme below, this section gives what the committee computes at
key generation and per signature, the rounds and communication, and whether
blind issuance can be added. "Blind" means the signer learns neither
the message nor the leaf.

### 8.1 PRAWNS (Boneh, Buenz, D., Litchev, Nazirkhanova; ePrint 2026/2142)

The authors are listed on the mirror as given here.

- **Scope.** Thresholdises Winternitz, XMSS, HORS, FORS and PORS+FP. The
  assembled signature has the plain format, and neither $n$ nor $t$ is
  visible (abstract). It does not apply directly to SLH-DSA (abstract,
  Section 3.4).
- **Key generation: trusted dealer.**
  - The dealer computes the whole WOTS table and publishes a combiner key
    `cpk` of $\ell \times (d - 1)$ masked chain values (KeyGen, Remark 2).
    For SLH-DSA parameters $d = 16$ and $\ell \le 67$.
  - For XMSS, `cpk` grows linearly with the number of one-time keys, and for
    FORS it holds all leaves (Section 3.4).
  - There is no efficient DKG. A DKG would have to evaluate the one-way
    function $f$ inside MPC (Section 6, "Distributed key generation").
- **Signing: one round, no communication among signers** (Section 3.1).
  - The combiner computes $P(m) = (j_1, \dots, j_\ell)$.
  - Each signer returns, with context $m$, an evaluation share of a
    context-aware threshold PRF at each $(i, j_i)$.
  - The combiner sets
    $\sigma[i] = cpk[i, j_i] \oplus F(msk, (i, j_i))$.
  - Security of a one-time key without coordination needs
    $t > (n + f)/2$ (Section 1). For a $w$-time key it needs
    $t > (wn + f)/(w + 1)$; for example $t > 0.78n$ when $w = 2$ and
    $f = n/3$ (Section 1).
  - The eTCR variant adds one round (threshold VRF) or two (commit-reveal)
    (Section 3).
- **Threshold PRF share sizes.**
  - Lattice construction (LWR/LWE with Shamir sharing; static security):
    $O_\lambda(n \log n)$ per share (Section 4).
  - Hash-based construction: $O_\lambda(\binom{n-1}{t-1})$ per share
    (Section 5).
  - The parts read here give no byte counts per signature. Each signer
    sends $\ell$ PRF shares.
- **Can it be blind as it stands? No.**
  - Signers must know $P(m)$ to choose the PRF inputs, and the context is
    $m$ itself, so they learn the message.
  - The XMSS leaf (one-time key) index is chosen at signing and appears in
    the final signature, so issuance and redemption link.
  - A direct blind variant would need four things at once: oblivious
    threshold evaluation at hidden positions (a threshold OPRF); a hidden
    context; a zero-knowledge proof that the hidden positions form a valid
    WOTS encoding with its checksum; and some way to hide the leaf index.
    The last conflicts with every honest signer refusing a second message on
    the same key. This survey found no paper that does this.
- **Combined with Fischlin: yes, in principle.**
  - The committee signs a commitment, which reveals nothing.
  - The leaf index and the WOTS/XMSS signature stay in the witness of the
    redemption proof.
  - The trusted dealer, the $t > (n+f)/2$ rule, and a key that can sign
    only as many tickets as it has one-time keys all remain.
  - This composition is this survey's reading; neither paper states it.

### 8.2 Threshold XMSS and SPHINCS+ via FHE (Cheon, Choi, Joo, Kim; ePrint 2026/2360)

Version 2026-11-11.

- **Model:** threshold CKKS with a DKG of the FHE key; semi-honest, static
  adversary. Malicious security is only sketched (Appendix Q).
- **Key generation.**
  - The signing key is generated jointly as a homomorphic XOR of encrypted
    contributions, and the public key is then computed homomorphically.
  - Cost of the homomorphic set-up:

    | Scheme | Keccak permutations | Time |
    |---|---|---|
    | XMSS, $h = 10$ | 1,166,335 (Table 16) | 845.9 s on 8 GPUs (Table 4) |
    | SPHINCS+ | 17,439 (Table 18) | 26.8 s for SLH-DSA-SHAKE-256f (Table 4) |

- **Signing.**
  - The message is a plaintext input (Section 1). The digest and the leaf
    index are encrypted, because they depend on the secret randomiser key,
    and are resolved by homomorphic lookups (Section 4.2).
  - One round of threshold decryption. Communication is 0.524 MB for XMSS
    (one ciphertext) and 6.812 MB for SPHINCS+ (13 ciphertexts) (Section 6).
  - SPHINCS+ signing is 350,199 Keccak permutations (Table 19).
  - Table 4: `XMSS-SHAKE256_10_256` signing 0.69 s on 1 GPU; SLH-DSA-SHAKE-256f
    signing 238.5 s on 8 GPUs.
  - The output verifies under unmodified RFC 8391 and FIPS 205.
- **Related work it lists:**
  - Kelsey et al.: trusted-dealer threshold XMSS with a common reference
    value. The value grows super-linearly, and they estimate it at more than
    $2^{73}$ bytes for SPHINCS+ (exponent restored).
  - Adomnicai: threshold LeanSig with Poseidon2 on MP-SPDZ.
  - Khaburzaniya et al.: aggregating one-time signatures into a STARK
    (Section 1, Table 5). The first two were not read here.
- **Can it be blind?**
  - As it stands, no: the message enters in the clear.
  - FHE does allow a blind variant in the manner of Boneh and Kim (ePrint
    2026/574). The user supplies the message encrypted, the circuit already
    handles encrypted digests and indices, and the final decryption must
    reach only the user, for example by having the user add an encrypted
    one-time mask before the joint decryption.
  - That needs a proof that the user's ciphertexts are well formed, plus
    circuit privacy. The cost is minutes per SPHINCS+ signature at the
    figures above.
  - For XMSS the leaf index is stateful and visible in the signature, so
    sessions link unless the signature is hidden inside a Fischlin proof.
  - As a Fischlin issuer it works as in Section 8.1, without a trusted
    dealer.

### 8.3 Black-box impossibility (Kondi, Kumar; ePrint 2026/2194)

- **Results.**
  - Fully distributed threshold signing of "extractable" hash-based schemes
    must use the hash circuit non-black-box beyond some number of signers.
    For W-OTS+ the extraction size is about 67, so no black-box protocol
    exists for $n > 67$. For XMSS the bound can be as low as $n > 87$
    (Section 1; Theorems 4.1 to 4.3 cover W-OTS+, XMSS and SPHINCS).
  - A black-box DKG in the ROM is impossible (Theorem 5.1). For an
    extractable scheme with minimum extraction size $m$ and
    $n = m + k$ parties, $m$-out-of-$n$ corruptions allow a forgery.
  - Black-box two-party W-OTS+ signing suffers an unacceptable concrete
    security loss (Section 6, Theorem 6.1).
  - PRAWNS and Kelsey et al. are treated as trusted-dealer schemes, outside
    its scope (Section 1).
- **Consequence for blind tickets.** Adding blindness does not escape the
  bound. Like KSY11 for blind signatures, it says that the hash function has
  to appear as a circuit, in MPC, FHE or a proof. Fischlin with a
  trusted-dealer PRAWNS issuer avoids the bound by having no DKG, and the FHE
  route avoids it by being non-black-box.

### 8.4 Related

- **Khaburzaniya, Chalkias, Lewi, Malvai** (ePrint 2021/1048; AsiaCCS 2022
  per the bibliography of ePrint 2023/414): a $t$-of-$n$ threshold signature
  as a STARK over one-time signatures. The aggregate is 100 to 200 KB even
  for thousands of signatures (abstract). Not blind.
- **Kumar** (ePrint 2026/3224): one-time signatures in a wide class need
  length $\Omega(\lambda^2/\log\lambda)$. A one-time $n$-party threshold
  scheme with all-but-one corruptions needs length
  $n(\lambda - O(\log\lambda))$ (abstract).

## 9. Anonymous tokens and OPRFs

- **Post-quantum Privacy Pass** (Policharla, Westerbaan, Faz-Hernandez, Wood;
  ePrint 2023/414)
  - A Fischlin-style token. The issuer signs a commitment with zkDilithium,
    a STARK-friendly Dilithium2 variant using Poseidon (Section 3). The user
    proves knowledge with a Winterfell STARK over $\mathbb{F}_{q^6}$, where
    $q = 2^{23} - 2^{13} + 1$ (Section 2).
  - Table 1: token 85.6 KB (size-optimised), 112.3 KB (balanced) or
    173.3 KB (time-optimised); transcript 2.4 KB.
  - Table 2: prover 4822, 660 or 304 ms; verifier 19.8, 22.0 or 31.4 ms;
    prover RAM 235, 40 or 19 MB.
  - Proof security is a conjectured 115 bits.
  - Code: `https://github.com/guruvamsi-policharla/pq-anon-creds`, HEAD
    `a9dfe21bf967fbc4319ae18b74e6e9cdb0a7482a`, MIT ("Copyright 2023
    Cloudflare").
  - This is the closest published design to the leanSTARK route in
    Section 11. A ticket contract would have to verify a STARK over a
    different field and hash.
- **Atlantis** (Baldimtsi, Yadav; ePrint 2026/1248)
  - A lattice anonymous token with a private metadata bit, publicly
    verifiable, built on AKSY22 and LNP22 proofs.
  - 70 KB of communication and 129 KB tokens (abstract).
  - The abstract discloses attacks on one-more unforgeability and on the
    privacy of the metadata bit for its lattice instantiations (Appendix D).
- **PQ OPRFs** give privately verifiable tokens. Redemption needs the
  issuer's key, so a contract cannot verify them; at most an issuer-operated
  mempool node could. Read at abstract level:
  - Albrecht, Davidson, Deo, Smart (ePrint 2019/1271): a round-optimal
    lattice VOPRF. Roughly 1 MB of RLWE material per party before proofs
    (Section 6 estimate).
  - Albrecht and Gur (ePrint 2024/1459).
  - LeOPaRd (ePrint 2024/1615): about 138 KB in total (abstract).
  - T-LeOPaRd (ePrint 2026/3292), a lattice threshold OPRF. In the
    semi-honest setting the client request takes about 20 ms and 24 KB, and
    server evaluation about 0.07 ms and 0.5 KB (abstract).
  - Leap (ePrint 2025/333): 23 kB online per evaluation (abstract).
  - AESOP (ePrint 2026/3223): 14 ms and 775 KB per evaluation on a LAN
    (abstract).
  - Gold (ePrint 2024/1955).
  - Beasley (ePrint 2026/2010).
  - The isogeny OPRF of Basso (ePrint 2023/225) follows an earlier isogeny
    OPRF that was attacked (ePrint 2021/706).

  T-LeOPaRd is noted because a threshold OPRF is the missing piece for a
  direct blind PRAWNS (Section 8.1).
- **Sylvanite** (note 000005 of `anthropics/crypto-notes` at commit
  `a9d52cd`, added 2026-12-23: a paper, a Rust library and Lean proofs)
  - A two-message OPRF with the interface of RFC 9497. The PRF is the
    power-residue symbol $\chi(k + x)$ for a 662-bit prime, evaluated under
    a Module-LWE encryption of $k$, with proofs from hashing alone on both
    sides.
  - Privacy against a server whose key the client has validated is
    statistical, with SHAKE256 as a random oracle to classical or quantum
    queries (claims C8 and C12 of its `SOUNDNESS.md`). Against clients it
    rests on Module-LWE and on the power-residue PRF, which has seen little
    cryptanalysis.
  - V192: 62.5 kB per evaluation and a 415 kB key, 30.1 ms for the client
    and 4.01 ms for the server on one Zen 4 core. B192: 31 inputs in 186 kB,
    with a 713 kB key (README, "Parameters and performance"; sizes are
    means).
  - The server sends no proof. The client hides 39 check slots in its
    request, so a wrong answer passes with probability $2^{-39}$ per
    attempt, and only the client is convinced. There is no threshold mode.
  - `docs/spec/10-hash-ticket.md`, section 7, says what it would change for
    R4.

## 10. Impossibility results, lower bounds and concurrent attacks

- **Katz, Schroder, Yerukhimovich** (KSY11, TCC 2011): the black-box
  impossibility stated in Section 7. The paper also cites Fischlin and
  Schroder (EUROCRYPT 2010): no black-box three-move blind signatures with
  signature-derivation checks from non-interactive problems. That result was
  read only through this citation.
- **ROS** (Benhamouda, Lepoint, Loss, Orru, Raykova; ePrint 2020/945): a
  polynomial-time attack when $\ell > \log p$ sessions run concurrently.
- **Dimensional eROSion** (Joux, Loss, Santato; ePrint 2025/306): works
  from $\ell \gtrsim 0.725 \log_2 p$. Blind Schnorr on 256-bit curves falls
  in seconds with 192 sessions (abstract).
- **pROS and M&M'S** (ePrint 2023/1603, 2023/1588): parallel ROS breaks
  Schnorr-type schemes with repetition. Victims include CSI-Otter, BLAZE+
  and BlindOR (Sections 3.1 and 4).
- **LEASH** (Wang, Xiang; ePrint 2026/2898): LaBRADOR's parameter selection
  can fail completeness. The paper gives an explicit binary R1CS with 448
  variables, and also finds inaccuracies in the extraction bounds. Schemes
  whose sizes rest on LaBRADOR estimates should be re-checked: BLNS23,
  BRaccoon and the transcript estimate of BMW26.
- **Threshold hash-based bounds:** Kondi-Kumar and Kumar (Sections 8.3 and
  8.4).
- **One-more assumptions under repair:** AKSY22's revised Definition 4.1
  (distinct targets) and the attacks on lattice NIBS (Section 3.6).
- **For this project:** prefer two-move schemes, which are immune to the
  ROS family by construction, and schemes whose one-more unforgeability
  reduces to EUF-CMA of a standard signature (Fischlin type, Bouillaguet et
  al.) rather than to a one-more assumption.

## 11. EVM fitness

### 11.1 Status of the relevant EIPs

All read from `ethereum/EIPs` at commit
`141441ed76dd195ed3cdf05a6897ddd6410df05f`, 2026-12-16.

| EIP | Title | Status | What it offers here |
|---|---|---|---|
| EIP-2537 | BLS12-381 precompiles | Final | Pairing check $32600k + 37700$ gas; `BLS12_MAP_FP_TO_G1` 5,500 gas. The current BLS ticket path. |
| EIP-7885 | NTT precompiles | Draft | `NTT_FW` and `NTT_INV` at 600 gas each in the specification. The per-scheme table gives 500 to 1,750 gas, for example Falcon-512 at 790 gas (nocgo) or 500 (cgo). `NTT_VECMULMOD` costs $k \log_2(n)/8$ and `NTT_VECADDMOD` $k \log_2(n)/32$, where $k$ is the smallest power of two above $\log_2 q$. Only $\mathbb{F}_q[X]/(X^n+1)$ with $n$ a power of two and prime $q \equiv 1 \bmod 2n$. Pure-Solidity estimate: 3.6 M gas for the NTTs of one Falcon-512 verification. The EIP expects about 1,500 gas for Falcon with the precompile. |
| EIP-8052 | Falcon precompile | Draft | Falcon-512 only ($n = 512$). Hash-to-point 1,000 gas (SHAKE256 or Keccak-PRNG) plus `FALCON_CORE` 2,000 gas, 3,000 gas in total. |
| EIP-8051 | ML-DSA precompile | Draft | ML-DSA-65 at 17,000 gas and ML-DSA-87 at 27,000 gas, FIPS 204 encodings, empty context. ML-DSA-44 is excluded on purpose. Requires EIP-7932 (Draft). |
| EIP-8288 | In-mempool signature and proof aggregation | Draft | A frame mode (requires EIP-8141, Draft) that declares `(scheme, data_hash, verification_key_hash)` dependencies. A block-level recursive STARK proves them. `LEANSPHINCS_VERIFICATION_GAS` = 3,000 and `LEANSTARK_VERIFICATION_GAS` = 30,000. `LEANSTARK_SCHEME` "is reserved: a frame that uses it is invalid until `get_deps_hash` is defined for it". At most 16 leanSPHINCS and 1 leanSTARK dependencies per transaction. Contracts read dependencies with `FRAMEPARAM` and `FRAMEDATACOPY`. |
| EIP-7623 | Increase calldata cost | Final | 4 gas per token, where a non-zero byte is 4 tokens (16 gas per non-zero byte). Floor of 10 gas per token (40 gas per non-zero byte) for data-heavy transactions. |
| EIP-7976 | Increase calldata floor cost | Last Call | Floor of 64 gas per calldata byte. |
| EIP-8141 | Frame transactions | Draft | `MAX_VERIFY_GAS` = 100,000 for the validation prefix in the public mempool. |

ERC-7562's `MAX_VERIFICATION_GAS` = 500,000 is taken from `docs/sources.md`;
this survey did not re-read the ERC.

### 11.2 Calldata is the first obstacle

At 16 gas per non-zero byte (EIP-7623), posting $S$ KB of ticket costs about
$16{,}000 \cdot S$ gas before verification (derived, taking 1 KB as 1000
bytes of high-entropy data). The floor of EIP-7623 or EIP-7976 can raise
this to 40 or 64 gas per byte when execution gas is small.

| Ticket | Size | Calldata at 16 gas/byte (derived) |
|---|---|---|
| BMW26 | 4.70 KB | about 75,000 gas |
| PoMFRIT one-more | 6.73 KB | about 108,000 |
| BLNS23 | 22 KB | about 352,000 |
| BRaccoon | 31.78 KB | about 508,000 |
| Jeudy-Sanders 2024/1289 | 41.12 KB | about 658,000 |
| Policharla et al. (small) | 85.6 KB | about 1.37 M |
| FPR | 87.9 KB | about 1.41 M |

For comparison, the measured BLS frames check costs 122,006 gas in total.
`docs/sources.md` notes that this already exceeds EIP-8141's
`MAX_VERIFY_GAS` of 100,000 and fits only the testnet's validation budget.
Only BMW26 and PoMFRIT come near that figure before verification.

### 11.3 Candidates

**(a) BMW26, plain NTRU-GPV (ePrint 2026/1690).**

- Verification is one hash-to-ring, one ring product $s_2 h$ and one norm
  check.
- EIP-8052 cannot verify it: the ring, the modulus ($q \approx 2^{29}$, not
  12289) and the sampler all differ.
- EIP-7885 cannot verify it as written, because the ring is not
  $X^n + 1$ with $n$ a power of two.
- A power-of-two variant with $n = 2048$, which the paper puts at 219 bits,
  would fit EIP-7885 if a prime $q \equiv 1 \bmod 4096$ of about 29 bits is
  used; the paper gives no such prime. By the paper's formula
  $n \log_2 q + 256$ bits, the signature would be about 7.5 KB (derived).
  The verifier would need two NTTs, one vector product and the norm check:
  roughly the "about 1,500 gas" EIP-7885 gives for Falcon, plus hashing and
  calldata (estimate, not measured).
- Without a precompile, EIP-7885's pure-Solidity figure for Falcon-512
  (3.6 M gas of NTTs) shows the order of magnitude: millions of gas.
- Issuance is about 120 KB per ticket, carried off chain. The weak points
  are the age of the scheme and its two non-standard assumptions.

**(b) BRaccoon, plain Raccoon (ePrint 2026/1084).**

- Verification computes $\lfloor A z' - 2^{\nu_t} c t \rceil_{\nu_w} + h$
  and checks a hash and a norm (Fig. 3). With $k = 12$ and
  $\ell \in \{14, 16, 22\}$ over $n = 256$ that is $12 \times 15$ to
  $12 \times 23$ ring products (Section 5.4), with a 66-bit $q_{sig}$.
- This survey did not check whether $q_{sig}$ is a prime with
  $q \equiv 1 \bmod 512$, which EIP-7885 requires.
- If it is, the NTT and vector calls come to tens of thousands of gas at the
  EIP-7885 rates (estimate). The public matrix $A$, 180 to 276 polynomials,
  then has to be expanded from a seed with Keccak or read from code, and
  that is likely to dominate.
- The signature alone is about 508,000 gas of calldata.
- Not competitive on L1.

**(c) Plain ML-DSA or Falcon through a blinder (ePrint 2026/574).**

- The output is a standard signature. EIP-8051 would verify ML-DSA-65 for
  17,000 gas and EIP-8052 Falcon-512 for 3,000 gas.
- This would be the ideal on-chain format, but there is no concrete
  instantiation. The only measured threshold FHE signing of a hash-based
  standard takes 238.5 s per SPHINCS+ signature on 8 GPUs (ePrint 2026/2360,
  Table 4).
- Feneuil-Provin-Rivain and Baum-Beckmann use ML-DSA only at issuance. Their
  tickets are proofs, so EIP-8051 does not help, and ML-DSA-44 is outside
  EIP-8051 anyway.

**(d) Fischlin tickets verified in the EVM (any family).**

- The contract must run a proof verifier (LNP, LaBRADOR, VOLEitH, MPCitH,
  Ligero++ or STARK) on 22 KB to 1 MB of calldata.
- No EIP prices these verifiers. EIP-8288's motivation says STARKs of 128 to
  512 KB "will take many millions of gas to verify".
- Not viable on L1.

**(e) Fischlin tickets through EIP-8288 (leanSTARK dependency).**

- The issuer signs the buyer's commitment with a hash-based signature. The
  natural choice is leanSPHINCS, which the aggregation circuit already
  verifies.
- At redemption the buyer attaches a leanSTARK proving knowledge of an
  opening of the commitment and of a valid signature on it. The proof's
  public input hash binds the issuer key, the ticket serial (nullifier) and
  the transaction it pays for.
- The contract checks that a dependency
  `(LEANSTARK_SCHEME, pub_input_hash, vk_hash)` exists with the ticket
  circuit's `vk_hash`, recomputes `pub_input_hash`, and records the serial.
- Cost: 30,000 gas for the dependency, plus frame overhead and the serial's
  storage write.
- Security rests on hash functions only (Section 7). Threshold issuance
  could come from PRAWNS or threshold FHE (Section 8).
- Blockers:
  - `LEANSTARK_SCHEME` is reserved and unusable in the current text.
  - The EIP is a Draft.
  - No paper gives the circuit, its proof size or its proving time.
  - At most one leanSTARK is allowed per transaction.
- A plain leanSPHINCS dependency (3,000 gas) cannot itself be a blind
  ticket: the issuer would see what it signs.

**(f) Mempool node in TypeScript.**

- A node can verify any of the publicly verifiable schemes off chain. The
  verification time is what limits it as a denial-of-service cost:

  | Scheme | Verification | Source |
  |---|---|---|
  | Policharla et al. | 19.8 to 31.4 ms | 2023/414 Table 2 |
  | PoMFRIT | 40 to 91 ms | 2026/109 Table 3 |
  | Jeudy-Sanders | 91 ms | 2024/1289 Table 5.3 |
  | FNR | 1.270 s | 2025/1566 Table 3 |
  | FPR | 1.7 s | 2026/2961 Table 10 |
  | Tanuki-CSIDH | 3.5 to 4.1 s | 2025/1100 Table 2 |

- 2026/1690 gives no verification time.
- OPRF tokens (Section 9) suit only a node run by the issuer.

### 11.4 Bottom line for the EVM

1. Contract verification near the current BLS cost is not possible with any
   published PQ blind signature and the precompiles as drafted.
2. The cheapest path in principle is a BMW26-type plain lattice signature
   on a power-of-two ring, with EIP-7885. That needs a new parameter set and
   rests on a young scheme with non-standard assumptions.
3. The path that fits Ethereum's own PQ roadmap is (e): Fischlin with a
   hash-based issuer and a leanSTARK proof under EIP-8288. It is blocked by
   the reserved leanSTARK scheme, and no paper measures it.

## 12. What could not be read, and what is uncertain

**Not read in full:**

- Blazy et al., the code-based blind signature (ISIT 2017): only through
  AKSY22 Section 1.
- Fischlin-Schroder (EUROCRYPT 2010): only through KSY11.
- Bootle et al., BLNS23b: only through BRaccoon Table 1.
- Kelsey et al. and Adomnicai: only through ePrint 2026/2360.
- The final venue versions of most papers.
- The PQ OPRF papers: abstracts only.
- Partly read: BMRaccoon, BMuSig-L, ePrint 2024/1406, 2025/397, 2026/508,
  2026/692, 2026/226 and 2023/067.

**Uncertain:**

- Exponents restored after text extraction: $Q_S = 2^{50}$ in 2025/1566,
  the $2^{73}$-byte figure in 2026/2360, and the $Q_s$ values in BRaccoon
  Table 1.
- The column-to-set mapping of 2026/1690 Table 2 beyond the 116-bit
  $n = 1296$ set.
- Whether BRaccoon's 66-bit modulus is an NTT-friendly prime.
- The KLR26 lattice figures, which come from BRaccoon's computation.
- The PRAWNS author list, as shown on the mirror and in the PDF.
- Venues taken from citing papers' bibliographies rather than the paper:
  2024/1289, 2023/1603, 2021/1048 and 2025/1886.

## 13. References

ePrint numbers refer to https://eprint.iacr.org, read through
https://opencryptology.org. The licence is CC BY unless noted.

- 2008/322 Rueckert, Lattice-based blind signatures (ASIACRYPT 2010).
- 2017/131 Petzoldt, Szepieniec, Mohamed, A practical multivariate blind
  signature scheme (FC 2017).
- 2019/1167 Alkeilani Alkadri, El Bansarkhani, Buchmann, BLAZE (FC 2020).
- 2019/1271 Albrecht, Davidson, Deo, Smart, round-optimal VOPRFs from
  ideal lattices.
- 2020/260 Bouaziz-Ermann et al., lattice-based (partially) blind signature
  without restart.
- 2020/769 Hauck, Kiltz, Loss, Nguyen, Lattice-based blind signatures,
  revisited (CRYPTO 2020).
- 2020/945 Benhamouda, Lepoint, Loss, Orru, Raykova, On the (in)security
  of ROS.
- 2021/706 Basso, Kutas, Merz, Petit, Sanso, cryptanalysis of an isogeny
  OPRF.
- 2021/1048 Khaburzaniya, Chalkias, Lewi, Malvai, aggregating and
  thresholdizing hash-based signatures using STARKs (AsiaCCS 2022).
- 2021/1385 Alkeilani Alkadri, Harasser, Janson, BlindOR.
- 2021/1565 Agrawal, Kirshanova, Stehle, Yadav, Practical, round-optimal
  lattice-based blind signatures (CCS 2022).
- 2022/006 Lyubashevsky, Nguyen, Plancon, lattice blind signatures via
  Gaussian one-time signatures (PKC 2022).
- 2022/834 del Pino, Katsumata, a new framework for round-optimal lattice
  (partially) blind signatures (CRYPTO 2022).
- 2023/067 Barreto, Zanon, blind signatures from zero-knowledge arguments.
- 2023/077 Beullens, Lyubashevsky, Nguyen, Seiler, Lattice-based blind
  signatures: short, efficient, and round-optimal (CCS 2023).
- 2023/225 Basso, a post-quantum round-optimal OPRF from isogenies.
- 2023/414 Policharla, Westerbaan, Faz-Hernandez, Wood, Post-quantum
  Privacy Pass via post-quantum anonymous credentials.
- 2023/1239 Katsumata, Lai, LeGrow, Qin, CSI-Otter (CRYPTO 2023).
- 2023/1588 Do, Hanzlik, Paracucchi, M&M'S (EUROCRYPT 2024).
- 2023/1603 Katsumata, Lai, Reichle, Breaking parallel ROS (PKC 2024).
- 2024/131 Argo, Guneysu, Jeudy, Land, Roux-Langlois, Sanders, signatures
  with efficient protocols (background).
- 2024/614 Baldimtsi, Cheng, Goyal, Yadav, NIBS: post-quantum and stronger
  security (ASIACRYPT 2024).
- 2024/720 Beullens, Multivariate blind signatures revisited.
- 2024/1289 Jeudy, Sanders, Improved lattice blind signatures from recycled
  entropy (CRYPTO 2025).
- 2024/1406 Karantaidou et al., blind multisignatures for anonymous tokens
  with decentralized issuance.
- 2024/1459 Albrecht, Gur, VOPRFs from lattices.
- 2024/1615 Esgin, Steinfeld, Tairi, Xu, LeOPaRd.
- 2024/1846 Lyubashevsky, Seiler, Steuer, The LaZer library (CCS 2024).
- 2024/1955 Yang, Benhamouda, Halevi, Krawczyk, Rabin, Gold OPRF.
- 2025/274 Kuchta, LeGrow, Persichetti, blind signatures from matrix code
  equivalence.
- 2025/306 Joux, Loss, Santato, Dimensional eROSion.
- 2025/333 Heimberger et al., Leap.
- 2025/397 Duong, Khuc, Qiao, Susilo, Zhang, blind signatures from
  cryptographic group actions.
- 2025/895 Bouillaguet, Feneuil, Maire, Rivain, Sauvage, Vergnaud,
  Blinding post-quantum hash-and-sign signatures (S&P 2026).
- 2025/1100 Hanzlik, Lai, Mula, Paracucchi et al., Tanuki
  (ASIACRYPT 2025).
- 2025/1566 Faller, Niot, Reichle, Lattice-based threshold blind
  signatures (S&P 2026).
- 2025/1585 Lai, Persichetti, LEAF.
- 2025/1771 Baldimtsi, Goyal, Yadav, batched and non-interactive blind
  signatures from lattices (PKC 2026).
- 2025/1848 Ganguly, Karmakar, Kundu, Pal, Sarkar, revisiting lattice NIBS.
- 2025/1886 Klooss, Lai, Reichle, Blind signatures from arguments of
  inequality (CRYPTO 2026).
- 2025/2097 Herranz, Louiso, Hash-based blind signatures: first steps
  (CC BY-NC).
- 2026/083 Jeudy, Sanders, Tag-friendly lattice sampler and applications.
- 2026/109 Baum, Beckmann, Beullens, Mukherjee, Rechberger, PoMFRIT.
- 2026/145 Ciampi, Della Monica, Visconti, round-optimal GUC-secure blind
  signatures from minimal assumptions.
- 2026/187 Albrecht, Lai, Postlethwaite, hardness of hinted ISIS (CC0).
- 2026/226 Mazumder, Nandi, Singh, round-optimal identity-based blind
  signature from module lattices.
- 2026/291 Nguyen, Siemer, tight reductions for SIS-with-hints.
- 2026/400 Baldimtsi, Hanzlik, Yadav, NIBS with threshold issuance
  (pairing-based).
- 2026/508 Duong, Susilo, Zhang, Schnorr blind signatures in the algebraic
  group action model.
- 2026/574 Boneh, Kim, A universal blinder: one-round blind signatures
  from FHE.
- 2026/692 Duong, Ge, Khuc, Susilo, efficient partially blind signatures
  from isogenies.
- 2026/722 Hinman, Kuchta et al., (Mis)using the lattice isomorphism
  problem.
- 2026/928 Hanzlik, Lai, Paracucchi, Persichetti et al., Wombat.
- 2026/1084 Hanzlik, Manulis, Mula, Pulval-Dady, Silde, Slamanig, BRaccoon.
- 2026/1248 Baldimtsi, Yadav, Atlantis.
- 2026/1289 Biasioli, Bolboceanu, Lyubashevsky, Merino-Gallardo, Osadnik,
  Seiler, Steuer, a toolkit for succinct lattice-based ZK proofs.
- 2026/1690 Blazy, Mallordy, Wen, Concurrently secure compact blind
  signatures from standard lattice assumptions.
- 2026/2010 Li, Wang, Zhang, Beasley.
- 2026/2142 Boneh, Buenz, D., Litchev, Nazirkhanova, PRAWNS.
- 2026/2194 Kondi, Kumar, A black-box impossibility result for threshold
  signing standard hash-based signatures.
- 2026/2360 Cheon, Choi, Joo, Kim, One-round threshold XMSS and SPHINCS+
  from FHE.
- 2026/2402 Lai, Yu, Revisiting lattice-based blind signatures again.
- 2026/2473 Baum, Beckmann, edaBitE and issuer-hiding blind signatures from
  ML-DSA and VOLE-in-the-head.
- 2026/2615 Sharp, Grubbs, GordieHowe.
- 2026/2870 Varshini et al., BMRaccoon.
- 2026/2894 Chakrabarti et al., BMuSig-L.
- 2026/2898 Wang, Xiang, LEASH.
- 2026/2961 Feneuil, Provin, Rivain, Post-quantum anonymous credentials and
  blind signatures from ML-DSA.
- 2026/3195 Sharp, Woo, Peikert, Grubbs, Enriching standardized lattice
  signatures, generically.
- 2026/3223 Cui et al., AESOP.
- 2026/3224 Kumar, Limits on the efficiency of hash-based signatures.
- 2026/3286 Bencina, Siemer, Splitting is forging.
- 2026/3292 Esgin, Katz, Steinfeld, Tairi, Wang, T-LeOPaRd.
- Fischlin, Round-optimal composable blind signatures in the common
  reference string model, CRYPTO 2006. Preliminary version at
  https://www.cryptoplexity.informatik.tu-darmstadt.de/media/crypt/publications_1/fischlinblind-sigs2006.pdf
- Katz, Schroder, Yerukhimovich, Impossibility of blind signatures from
  one-way permutations, TCC 2011. Copy at
  https://www.ll.mit.edu/sites/default/files/publication/doc/2018-04/blind-sigs-impos.pdf
- Boldyreva, threshold signatures, multisignatures and blind signatures
  based on the GDH-group signature scheme, PKC 2003 (the current scheme;
  not re-read).
- EIP-2537, EIP-7623, EIP-7885, EIP-7932, EIP-7976, EIP-8051, EIP-8052,
  EIP-8141 and EIP-8288, from https://github.com/ethereum/EIPs at commit
  `141441ed76dd195ed3cdf05a6897ddd6410df05f`, read 2026-12-16; also at
  https://eips.ethereum.org/EIPS/eip-<number>.

Code repositories (HEAD as seen on 2026-12-15 or 2026-12-16):

- https://github.com/lazer-crypto/lazer
  `b958e247a2fdb9593b3c25c9603c6c5305c19420`, MIT text (IBM).
- https://github.com/latticeblindsignature/lattice-blind-signature
  `3370fce7a789df231bce2333f250f85c8777ac38`, GPL-3.0.
- https://github.com/GuilhemN/Blind-Threshold-Signatures-Lattices
  `5e8dd829a61169f662e94ab8f65302ff2553d080`, MIT.
- https://github.com/hlouiso/blind_MSS
  `f15be2c04dec6f06594fe47515800e39baa446ea`, no licence file found.
- https://github.com/guruvamsi-policharla/pq-anon-creds
  `a9dfe21bf967fbc4319ae18b74e6e9cdb0a7482a`, MIT (Cloudflare).
- https://github.com/cloudflareresearch/vole-mole
  `87af6871f49d29f9613ee893485c50566ca7d620`, BSD-3-Clause.
- https://github.com/shibammukherjee/pq_blind_signatures
  `b984d1f141e318a351af9a660a3e6cee26307b65`, no licence file found.
- https://github.com/lolam0066/LatticeBlindSignature
  `913d6ca36fa03ea3b839852fba270bdf80547041`, no licence file found.
- https://github.com/Heltorfx/BRaccoon-Parameters
  `8bee4a86cb9a948f3eea9a84b409cfe2aa7fac1e`, licence not checked.
- https://gitlab.com/ElenaKirshanova/onemoresis_estimates, commit not
  checked.
