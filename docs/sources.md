# Sources

This document lists where each piece of this design has been built or
specified before, in public. Each entry gives the repository, the commit read
on 2026-12-15, the paths, and the licence. Phases 1 to 5 port from these
sources, rewriting each piece to this repository's format
(`docs/spec/01-ticket.md`); no piece is vendored as it is.

## Public repositories

| Repository | Commit read | What is used | Licence |
| --- | --- | --- | --- |
| [kohaku-rs](https://github.com/4w44h9jckz-boop/kohaku-rs) | `master` at `e2c14ac` | `crates/frame-ticket`: threshold blind BLS on Commonware (`src/blind.rs`), the issuer committee and its shared count (`src/issuers.rs`), the frames ticket and its EIP-2537 encodings (`src/ticket.rs`), the bound ticket (`src/bound.rs`) and the paymaster bytecode (`contracts/`); `crates/ticket-read`, a private read paid with a ticket; `crates/frame-secrets`, derivation from a seed; `crates/userop-kit`, ERC-4337 operations | none declared at this commit: no licence file, and no licence field in its Cargo manifests. Nothing is copied from it; what is needed is written afresh from `docs/spec/` |
| [exp-frames](https://github.com/4w44h9jckz-boop/exp-frames) | `main` at `4da238c` | experiment 36, blind tickets on the Hegota testnet (`experiments/36-blind-tickets/`, with `TicketPaymaster.yul` and its record); experiment 37, a private read paid with a ticket (`experiments/37-ticket-paid-read/`); experiment 48, the bound ticket (`BoundTicketPaymaster.yul`); experiment 21, ERC-4337 v0.8 beside frames | Apache-2.0 |
| [skandha](https://github.com/4w44h9jckz-boop/skandha) | `develop` at `0ebb0c1` | `packages/framepool/src/claimticket.ts`, a node's ticket check before simulation, with EIP-2537 decoding rules; the frame pool that plays the admission vectors; the ERC-4337 mempool that Phase 3 extends | MIT |
| [exp-mempool-l2s](https://github.com/4w44h9jckz-boop/exp-mempool-l2s) | `main` at `c961f20` | `docs/spec/10-claim-gated-admission.md`, version 6, clauses CG-1 to CG-12; `conformance/vectors/claim-gated/`; the Python reference of the ticket check under `ref/python/` | Apache-2.0 |
| [exp-e2e-frames](https://github.com/4w44h9jckz-boop/exp-e2e-frames) | `main` at `cb88193` | experiment 04, ticket-paid spends through two nodes with two issuer sets; experiment 08, a committee's key reshared each epoch (`experiments/08-c3-epoch-reshare/`); experiment 12, the bound ticket against copies; experiment 16, a read server's tickets settled with attesters (`experiments/16-x11-paid-reads-settled/`) | Apache-2.0 |
| [ethrex](https://github.com/lambdaclass/ethrex) | `eip-8141-proof-frames` at `a696cc0` (2026-11-26) | the execution client Phase 4 runs, with this repository's patches (`frames/README.md`); its Hegota genesis fixture, from which the run's genesis is made at run time | MIT OR Apache-2.0 |

What these runs found, and this specification carries forward:
- The frames check costs 122,006 gas. It fits the testnet's validation
  budget, not EIP-8141's `MAX_VERIFY_GAS`. Source: exp-frames experiment 36,
  and the kohaku-rs `frame-ticket` README.
- Issuers that count alone over-issue. With 4 issuers, a quorum of 3 and 3
  tickets bought, a buyer collects 4. Source: kohaku-rs `src/issuers.rs`, and
  its test `issuers_who_count_alone_issue_more_tickets_than_were_bought`.
- A non-canonical paymaster sponsors one pending frame transaction at a
  time in EIP-8141's public mempool. Source: exp-frames experiment 36, and
  the kohaku-rs `frame-ticket` README. Phase 4 saw it again
  (`results/phase-4/skandha.json`).
- A node can check a ticket before simulation, and needs no list to
  recognise a ticket paymaster. Source: exp-mempool-l2s's claim-gated
  proposal, and skandha's frame pool.
- A read server can answer a private read having seen only a ticket.
  Three reads of testnet accounts each spent one ticket, and each answer
  matched the node's; checking the ticket took about 1.1 milliseconds, more
  than the PIR answer on a small table. Source: exp-frames experiment 37's
  README, read 2026-12-15.
- A reshare keeps the key, and a committee that kept its shares still
  signs. Source: exp-e2e-frames experiment 08. Phase 5 measures both here
  (`docs/spec/03-issuance.md`, section 3.3).

## Libraries the code depends on (from Phase 1)

Pinned exactly in `Cargo.toml` and `ts/ticket/package.json`, with their
lockfiles committed.

| Library | Version | Used for | Licence |
| --- | --- | --- | --- |
| [commonware-cryptography](https://crates.io/crates/commonware-cryptography), with commonware-codec, commonware-math, commonware-parallel and commonware-utils | 2026.11.0 | BLS12-381 groups, hashing to G1, the key generation, threshold recovery | MIT OR Apache-2.0 |
| [blst](https://crates.io/crates/blst) | 0.3.16 | uncompressed point decoding and subgroup checks under EIP-2537's rules, and `expand_message_xmd` | Apache-2.0 |
| [k256](https://crates.io/crates/k256) | 0.13.4 | $\kappa$'s secp256k1 signatures, with RFC 6979 nonces | Apache-2.0 OR MIT |
| [ml-kem](https://crates.io/crates/ml-kem) | 0.3.8 | ML-KEM-768 under Phase 7's oblivious transfer (`crates/ticket-hash/src/ot.rs`) | Apache-2.0 OR MIT |
| [@noble/curves](https://www.npmjs.com/package/@noble/curves) | 2.5.0 | the TypeScript side's BLS12-381, hashing to G1 and secp256k1 | MIT |
| [@noble/hashes](https://www.npmjs.com/package/@noble/hashes) | 2.5.0 | keccak256 and SHA-256 in TypeScript | MIT |
| [eth-infinitism/account-abstraction](https://github.com/eth-infinitism/account-abstraction) | tag v0.9.0, commit `b36a1ed52ae00da6f8a4c8d50181e2877e4fa410` | read, not copied: `UserOperationLib.sol`, `Eip7702Support.sol` and `SimpleAccount.sol`, for the exact `userOpHash` (`docs/spec/06-route-4337.md`, section 2) | MIT for those files; EntryPoint GPL-3.0 |

## Standards and specifications (read 2026-12-15)

| Source | Used for |
| --- | --- |
| [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141), frame transactions | the frames route |
| [EIP-8250](https://eips.ethereum.org/EIPS/eip-8250), keyed nonces | the frames slot |
| [EIP-8037](https://eips.ethereum.org/EIPS/eip-8037), state gas | what a fresh sender's account costs the `pay` frame, and the large deploys of Phase 4 |
| [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337), and the reference EntryPoint v0.9.0 in [eth-infinitism/account-abstraction](https://github.com/eth-infinitism/account-abstraction) at tag `v0.9.0`, commit `b36a1ed` | the ERC-4337 route |
| [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562), status Review: STO-031, EREP-040, EREP-050, LIM-060, `MAX_VERIFICATION_GAS` = 500,000, `MIN_UNSTAKE_DELAY` = 86,400 | staking and gas limits on the ERC-4337 route |
| [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537), Final: pairing $32600 k + 37700$ gas, `BLS12_MAP_FP_TO_G1` 5,500, `BLS12_G1ADD` 375 | the default scheme's cost on chain |
| [EIP-7600](https://eips.ethereum.org/EIPS/eip-7600), Pectra: includes EIP-2537 and EIP-7702 | which chains can run the ERC-4337 route today |
| [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702), [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564) | the stealth first spend |
| [EIP-8184](https://eips.ethereum.org/EIPS/eip-8184), LUCID | the split between a fixed format and an open scheme |
| [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380), hashing to elliptic curves | $H(m)$ |
| [RFC 9474](https://www.rfc-editor.org/rfc/rfc9474), RSA blind signatures | the reserved entry `0x03` |

## Online materials checked on 2026-12-15

| Source | What it changes here |
| --- | --- |
| [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141), Draft, last commit 2026-12-11, and its [commit history](https://github.com/ethereum/EIPs/commits/master/EIPS/eip-8141.md) | proof frames and `HASCLAIM` replace signature entries; nonce keys reserved and empty; `TXPARAM` exposes `SENDER`, `NONCE` and `MAX_FEE`; `TIMESTAMP`, `BALANCE` and `SSTORE` banned in validation; `MAX_VERIFY_GAS` still 100,000 including proof frames; `MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER` still 1; no staking or reputation |
| [EIP-8081](https://eips.ethereum.org/EIPS/eip-8081), Hegota meta | EIP-8141 Scheduled for Inclusion; EIP-8250 and EIP-8272 Considered |
| [EntryPoint v0.9.0](https://github.com/eth-infinitism/account-abstraction/releases/tag/v0.9.0), marked latest | `paymasterSignature` outside `userOpHash`; ABI-compatible with v0.8; `IPaymaster`, `BasePaymaster` and `UserOperationLib` MIT, EntryPoint GPL-3.0 |
| [Frame Transactions and the Three Gates to Privacy](https://ethresear.ch/t/frame-transactions-and-the-three-gates-to-privacy/24666), Nero_eth, 2026-04-16 | the canonical-contract exception, with a larger validation budget, proposed for privacy pools; the frames route asks for the same for a ticket paymaster |
| [eth-stealth-gas-tickets](https://github.com/kassandraoftroy/eth-stealth-gas-tickets), MIT, 0.3.0 of 2025-01-06 | prior art: blind RSA gas tickets, one issuer |
| [ZK API Usage Credits: LLMs and Beyond](https://ethresear.ch/t/zk-api-usage-credits-llms-and-beyond/24104), Crapis and Buterin, 2026-02-11 | prior art: prepaid unlinkable credits with refund tickets |
| [Coordination Network, stealth addresses](https://github.com/ethereum/coordination-network/blob/main/specs/05-stealth-addresses.md) | a Semaphore-checked ERC-4337 paymaster for stealth accounts with EIP-7702 |
| [Draft ERC: Wallet Privacy Paymaster Capability](https://ethereum-magicians.org/t/draft-erc-wallet-privacy-paymaster-capability/28255), 2026-04-15 | the wallet-facing interface a ticket wallet can serve |
| [GhostPool](https://ethresear.ch/t/ghostpool-hiding-identity-critical-metadata-in-encrypted-mempool-admission/24327), 2026-03-09 | complementary: hides sender and nonce at encrypted-mempool admission, leaves fees visible |

## Papers and posts

- Boldyreva, "Threshold Signatures, Multisignatures and Blind Signatures Based
  on the Gap-Diffie-Hellman-Group Signature Scheme", PKC 2003.
- Benhamouda, Lepoint, Loss, Orru and Raykova, "On the (in)security of ROS",
  EUROCRYPT 2021.
- Lysyanskaya, "Security Analysis of RSA-BSSA", PKC 2023.
- Henzinger, Hong, Corrigan-Gibbs, Meiklejohn and Vaikuntanathan, "One
  Server for the Price of Two: Simple and Fast Single-Server Private
  Information Retrieval", USENIX Security 2023. SimplePIR, the read's PIR
  scheme (`docs/spec/09-reads.md`, section 3).
- Goldberg, Reyzin, Sagga and Baldimtsi, "Efficient Noninteractive
  Certification of RSA Moduli and Beyond", ASIACRYPT 2019.
- Vitalik Buterin, "An incomplete guide to stealth addresses", vitalik.eth.limo,
  2023-01-20.
- Toni Wahrstaetter, "Gas Ticketing: A Backstage Pass to Ethereum Blocks",
  HackMD.

## Added for Phase 7 (read 2026-12-16)

Phase 7 explores a ticket checked by hashing alone
(`docs/spec/10-hash-ticket.md`). The survey behind it, with every source it
read, is `docs/notes/pq-blind-signatures.md`.

| Repository | Commit read | What is used | Licence |
| --- | --- | --- | --- |
| [lean-sphincs](https://github.com/4w44h9jckz-boop/lean-sphincs) | `164608f` | the hashing of `0x05`: the tweakable hash, the compressed address and FORS's secrets and nodes (`evm/sphincs.py`); its README's sizes and gas, quoted beside `0x05`'s in `results/phase-7/gas.json`. The README says the code is under audit | MIT OR Apache-2.0 |
| [ypir](https://github.com/menonsamir/ypir), with [spiral-rs](https://github.com/menonsamir/spiral-rs) at `6929441` as its lock file pins it | `a73e550` | R3, YPIR+SP: its benchmark built by `ext/setup.sh` and run at each set's table size (`results/phase-7/ypir.json`) | MIT |
| [ot-pq-oprf](https://github.com/tremblaythibaultl/ot-pq-oprf), on [libOTe](https://github.com/osu-crypto/libOTe) at `e05696d` | `80e2e39` | R4's oblivious PRF, Pool: its benchmark built by `ext/setup.sh` and run once (`results/phase-7/pool.json`); `ext/r4/r4.cpp` is derived from its `main.cpp`, with its notice, and runs it inside each purchase (`results/phase-7/r4.json`) | MIT |
| [LegendreOPRF](https://github.com/2HashFramework/LegendreOPRF) | `6dd4c86` | read only: the alternative to Pool for R4 that aims at malicious security, not measured | MIT |

| Source | Used for |
| --- | --- |
| [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), SLH-DSA, 2024 | FORS (its section 8), the compressed address, and the first security category |
| [EIP-8288](https://eips.ethereum.org/EIPS/eip-8288), Draft, `ethereum/EIPs` at `141441e` | `LEANSPHINCS_VERIFICATION_GAS` = 3,000 for its own fixed parameters, which a `0x05` key does not share |
| [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623), and [EIP-2028](https://eips.ethereum.org/EIPS/eip-2028) | the calldata gas of a `0x05` ticket |

Papers:
- Bernstein, Huelsing, Koelbl, Niederhagen, Rijneveld and Schwabe, "The
  SPHINCS+ Signature Framework", ACM CCS 2019. FORS.
- Naor and Pinkas, "Computationally Secure Oblivious Transfer", Journal of
  Cryptology 18(1), 2005. The masks of R1 to R3.
- Masny and Rindal, "Endemic Oblivious Transfer", ACM CCS 2019, ePrint
  2019/706. The oblivious transfer of R1 to R3.
- Menon and Wu, "YPIR: High-Throughput Single-Server PIR with Silent
  Preprocessing", USENIX Security 2024, ePrint 2024/270, read 2026-12-16
  from its ePrint mirror at opencryptology.org. R3's figures, its Table 7.
- Davidson, Deo and Tremblay Thibault, the Pool oblivious PRF, ACM CCS 2025,
  ePrint 2025/1816. R4's figures.
- Peikert, Vaikuntanathan and Waters, "A Framework for Efficient and
  Composable Oblivious Transfer", CRYPTO 2008. A statistically
  receiver-private transfer.
- Chor, Goldreich, Kushilevitz and Sudan, "Private Information Retrieval",
  Journal of the ACM 45(6), 1998. Why a single-server PIR cannot hide a
  query statistically for less than the whole table.
- Boneh, Buenz, D., Litchev and Nazirkhanova, PRAWNS, ePrint 2026/2142. A
  threshold FORS.
- Esgin, Katz, Steinfeld, Tairi and Wang, T-LeOPaRd, ePrint 2026/3292. A
  lattice threshold oblivious PRF, read at abstract level.
- Kondi and Kumar, ePrint 2026/2194. Limits on distributed key generation
  and signing for hash-based schemes.

## Added on 2026-12-23

| Source | Read | Used for |
| --- | --- | --- |
| [commonware-cryptography](https://crates.io/crates/commonware-cryptography) 2026.10.0 and 2026.11.0, `src/bls12381/dkg/feldman_desmedt.rs` | from crates.io; built from `commonwarexyz/monorepo` at `92a2f68` and `2a4fd93` | the section "Share Reveals", new in 2026.11.0: the revealed-shares row of `docs/spec/08-threats.md` |
| [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes), note 000005 (Sylvanite, a two-message post-quantum oblivious PRF) | `main` at `a9d52cd`, MIT or CC0 | `docs/spec/10-hash-ticket.md`, section 7: an oblivious PRF whose requests hide the input with no hardness assumption, claims C8 and C12 of its `SOUNDNESS.md`. Built and measured in Phase 8 (below) |
| [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes), notes 000001 (threshold ML-DSA), 000006 (FAEST and Potluck), 000008 (threshold MQOM and SDitH) | `main` at `a9d52cd`, MIT or CC0 | `docs/notes/pq-blind-signatures.md`, section 3.5: committees for the generic route; `docs/spec/03-issuance.md`, section 3.3: the erasure rule of note 000001 (`ideas/across/old-shares.md`) |
| [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes), notes 000010 (a framework for threshold protocols with linear openings), 000012 (post-quantum cryptography through Zcash), 000062 (LWR from LWE), 000094 (the sponge against quantum queries) | `main` at `a9d52cd`, MIT or CC0 | `docs/spec/08-threats.md`, section 3: what the committee's security rests on; `docs/spec/02-schemes.md`: the direction for `0x04`; `docs/spec/10-hash-ticket.md`: what R4's PRF rests on (section 5) and keccak256 as a quantum random oracle (section 4) |

## Added for Phase 8, 2026-12-23

| Source | Read | Used for |
| --- | --- | --- |
| [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes), note 000005 (Sylvanite): its Rust crates `sylvanite` and `sylvanite-core`, and its `README.md` | `main` at `a9d52cd52f439085d5bcb306a8c318cd258878e9`, MIT or CC0; fetched by `ext/setup.sh r4s` | R4 with Sylvanite (`ext/r4s/`, `crates/ticket-hash/src/sylv.rs`); its suites' sizes, check slots ($2^{-39}$, and $2^{-42}$ for B192), statistical privacy under a validated key, client-side assumptions and key retirement, quoted in `docs/spec/10-hash-ticket.md`, sections 5 and 7 |
| [commonware-cryptography](https://crates.io/crates/commonware-cryptography) 2026.11.0, `src/bls12381/dkg/feldman_desmedt.rs` (`observe`, the selection, the reveal threshold) and `src/bls12381/dkg/golden/mod.rs` | from crates.io, the version `Cargo.toml` pins | the reveal count and its harness (`crates/ticket-issuer/src/reveals.rs`, `harness.rs`); the non-interactive key generation mentioned in `docs/spec/03-issuance.md`, section 3.4, marked ALPHA there |
