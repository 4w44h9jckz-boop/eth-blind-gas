//! Frame transactions (EIP-8141), written from the draft's text as read on
//! 2026-12-15 (last changed 2026-12-11), and the transaction a wallet sends to
//! spend a ticket on the frames route (`docs/spec/05-route-frames.md`).
//!
//! Where the one client that runs proof frames differs from the draft, the
//! difference is a field of [`Profile`], so the same code builds for both.

pub mod rlp;

use rlp::Item;
use ticket_core::{binding, keccak256};

/// EIP-8141's `FRAME_TX_TYPE`.
pub const FRAME_TX_TYPE: u8 = 0x06;
pub const MODE_DEFAULT: u8 = 0;
pub const MODE_VERIFY: u8 = 1;
pub const MODE_SENDER: u8 = 2;
pub const APPROVE_PAYMENT: u8 = 0x1;
pub const APPROVE_EXECUTION: u8 = 0x2;
pub const ATOMIC_BATCH_FLAG: u8 = 0x4;
/// EIP-8141's `EXPIRY_VERIFIER`.
pub const EXPIRY_VERIFIER: [u8; 20] = hex20("81413f0cf12e9b6a49b1d0439e081c577d57ffff");
/// A secp256k1 proof: `v (1) || r (32) || s (32)`.
pub const SECP256K1_PROOF: usize = 65;

/// What differs between the draft and a client that runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    /// The mode number of a proof frame.
    pub proof_mode: u8,
    /// `SECP256K1_VERIFIER`.
    pub secp256k1_verifier: [u8; 20],
    /// How the transaction's identifying hash is computed.
    pub tx_hash: TxHashRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxHashRule {
    /// The draft's `compute_tx_hash`: the signature hash and the proofs' digests.
    Draft,
    /// keccak256 of the type byte and the payload.
    KeccakOfRaw,
}

/// EIP-8141 as the draft of 2026-12-11 has it: `PROOF` is 3, and
/// `SECP256K1_VERIFIER` is the provisional devnet assignment 0x81a1.
pub const DRAFT_2026_12_11: Profile = Profile {
    name: "eip-8141-2026-12-11",
    proof_mode: 3,
    secp256k1_verifier: hex20("00000000000000000000000000000000000081a1"),
    tx_hash: TxHashRule::Draft,
};

/// lambdaclass/ethrex, branch eip-8141-proof-frames at a696cc0d (2026-11-26):
/// `PROOF` is 4 (3 is EIP-7906's `ASSERT`), `SECP256K1_VERIFIER` is 0x12, and
/// a transaction is named by keccak256 of its bytes.
pub const ETHREX_A696CC0D: Profile = Profile {
    name: "ethrex-a696cc0d",
    proof_mode: 4,
    secp256k1_verifier: hex20("0000000000000000000000000000000000000012"),
    tx_hash: TxHashRule::KeccakOfRaw,
};

pub const PROFILES: [Profile; 2] = [DRAFT_2026_12_11, ETHREX_A696CC0D];

const fn hex20(s: &str) -> [u8; 20] {
    let b = s.as_bytes();
    let mut out = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("not a lower-case hex digit"),
    }
}

/// An address left-padded to 32 bytes.
pub fn word(address: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(address);
    out
}

/// `[mode, flags, target, [execution, state], value, data]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub mode: u8,
    pub flags: u8,
    /// `None` resolves to the sender.
    pub target: Option<[u8; 20]>,
    pub execution: u64,
    pub state: u64,
    pub value: [u8; 32],
    pub data: Vec<u8>,
}

impl Frame {
    pub fn new(
        mode: u8,
        flags: u8,
        target: Option<[u8; 20]>,
        execution: u64,
        data: Vec<u8>,
    ) -> Frame {
        Frame {
            mode,
            flags,
            target,
            execution,
            state: 0,
            value: [0u8; 32],
            data,
        }
    }

    /// A proof frame: `key || msg || proof`, flags, value and state limit zero.
    pub fn proof(
        profile: &Profile,
        verifier: [u8; 20],
        key: [u8; 32],
        msg: [u8; 32],
        proof: Vec<u8>,
        execution: u64,
    ) -> Frame {
        Frame::new(
            profile.proof_mode,
            0,
            Some(verifier),
            execution,
            [&key[..], &msg[..], &proof].concat(),
        )
    }

    fn item(&self, elide_proof: bool) -> Item {
        let data = if elide_proof {
            // The claim, and the proof's length in its place.
            let proof_len = self.data.len().saturating_sub(64) as u64;
            Item::List(vec![
                Item::Bytes(self.data[..64.min(self.data.len())].to_vec()),
                Item::u64(proof_len),
            ])
        } else {
            Item::Bytes(self.data.clone())
        };
        Item::List(vec![
            Item::u64(u64::from(self.mode)),
            Item::u64(u64::from(self.flags)),
            Item::Bytes(self.target.map(|t| t.to_vec()).unwrap_or_default()),
            Item::List(vec![Item::u64(self.execution), Item::u64(self.state)]),
            Item::uint(&self.value),
            data,
        ])
    }
}

/// `[chain_id, nonce_keys, nonce, sender, frames, [max_fee, max_priority_fee_per_gas],
/// blob_versioned_hashes]`, with no nonce keys and no blobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub sender: [u8; 20],
    pub frames: Vec<Frame>,
    /// One budget, in wei, for all of the transaction's gas.
    pub max_fee: u128,
    pub max_priority_fee_per_gas: u128,
}

impl FrameTx {
    fn payload(&self, profile: &Profile, elide: bool) -> Item {
        Item::List(vec![
            Item::u64(self.chain_id),
            Item::List(vec![]),
            Item::u64(self.nonce),
            Item::Bytes(self.sender.to_vec()),
            Item::List(
                self.frames
                    .iter()
                    .map(|f| f.item(elide && f.mode == profile.proof_mode))
                    .collect(),
            ),
            Item::List(vec![
                Item::uint(&self.max_fee.to_be_bytes()),
                Item::uint(&self.max_priority_fee_per_gas.to_be_bytes()),
            ]),
            Item::List(vec![]),
        ])
    }

    /// The type byte and the payload: what `eth_sendRawTransaction` takes.
    pub fn raw(&self, profile: &Profile) -> Vec<u8> {
        [vec![FRAME_TX_TYPE], self.payload(profile, false).encode()].concat()
    }

    /// `compute_sig_hash`: every proof elided and replaced by its length.
    pub fn sig_hash(&self, profile: &Profile) -> [u8; 32] {
        keccak256(&[vec![FRAME_TX_TYPE], self.payload(profile, true).encode()].concat())
    }

    /// The identifying hash, under the profile's rule.
    pub fn tx_hash(&self, profile: &Profile) -> [u8; 32] {
        match profile.tx_hash {
            TxHashRule::KeccakOfRaw => keccak256(&self.raw(profile)),
            TxHashRule::Draft => {
                let digests: Vec<u8> = self
                    .frames
                    .iter()
                    .filter(|f| f.mode == profile.proof_mode)
                    .flat_map(|f| keccak256(&f.data[64.min(f.data.len())..]))
                    .collect();
                let witness = keccak256(&digests);
                let outer = Item::List(vec![
                    Item::Bytes(self.sig_hash(profile).to_vec()),
                    Item::Bytes(witness.to_vec()),
                ]);
                keccak256(&[vec![FRAME_TX_TYPE], outer.encode()].concat())
            }
        }
    }
}

/// A secp256k1 signature over a hash, as EIP-8141's verifier reads it:
/// `v (0 or 1) || r || s`, low $s$.
pub fn secp256k1_proof(secret: &[u8; 32], hash: &[u8; 32]) -> Result<Vec<u8>, FramesError> {
    let rsv = binding::sign_hash(secret, hash).map_err(|_| FramesError::BadKey)?;
    Ok([&[rsv[64] - 27][..], &rsv[..64]].concat())
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FramesError {
    #[error("a secret key is not a valid secp256k1 scalar")]
    BadKey,
    #[error("the pay bytes are not 181 bytes")]
    PayLength,
}

/// Gas limits of the frames a ticket transaction carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub proof: u64,
    pub expiry: u64,
    pub verify: u64,
    pub pay: u64,
    /// The `pay` frame's state-gas pool. Its payment `APPROVE` increments the
    /// sender's nonce, and for a fresh sender that creates the account, whose
    /// state gas EIP-8141 charges to this pool (EIP-8037's 120 bytes).
    pub pay_state: u64,
    pub post_op: u64,
}

/// What a wallet needs to spend a ticket from a fresh sender.
#[derive(Clone, Debug)]
pub struct TicketTx {
    pub chain_id: u64,
    /// The sender's secret key: an account with no code, approved by EIP-8141's
    /// default code on its own secp256k1 claim.
    pub sender_secret: [u8; 32],
    pub nonce: u64,
    pub payer: [u8; 20],
    /// The ticket's `pay` bytes, 181 of them.
    pub pay: Vec<u8>,
    /// $\kappa$'s secret key.
    pub kappa_secret: [u8; 32],
    /// The expiry verifier frame's deadline, at most the key's `end` $+ G$.
    pub deadline: u64,
    /// The execution body: SENDER frames.
    pub calls: Vec<Frame>,
    pub max_fee: u128,
    pub max_priority_fee_per_gas: u128,
    pub limits: Limits,
}

/// The frames, in order: the sender's proof, $\kappa$'s proof, the expiry
/// verifier frame, the sender's `only_verify`, the payer's `pay`, the calls,
/// and the payer's post-op, which names the `pay` frame.
pub const PAY_INDEX: u8 = 4;

impl TicketTx {
    /// The transaction, with both proofs signed over its signature hash.
    pub fn build(&self, profile: &Profile) -> Result<FrameTx, FramesError> {
        if self.pay.len() != 181 {
            return Err(FramesError::PayLength);
        }
        let sender =
            binding::kappa_address(&self.sender_secret).map_err(|_| FramesError::BadKey)?;
        let kappa = binding::kappa_address(&self.kappa_secret).map_err(|_| FramesError::BadKey)?;
        let v = profile.secp256k1_verifier;
        let blank = vec![0u8; SECP256K1_PROOF];
        let mut frames = vec![
            Frame::proof(
                profile,
                v,
                word(&sender),
                [0u8; 32],
                blank.clone(),
                self.limits.proof,
            ),
            Frame::proof(
                profile,
                v,
                word(&kappa),
                [0u8; 32],
                blank,
                self.limits.proof,
            ),
            Frame::new(
                MODE_VERIFY,
                0,
                Some(EXPIRY_VERIFIER),
                self.limits.expiry,
                self.deadline.to_be_bytes().to_vec(),
            ),
            Frame::new(
                MODE_VERIFY,
                APPROVE_EXECUTION,
                None,
                self.limits.verify,
                vec![],
            ),
            Frame {
                state: self.limits.pay_state,
                ..Frame::new(
                    MODE_VERIFY,
                    APPROVE_PAYMENT,
                    Some(self.payer),
                    self.limits.pay,
                    self.pay.clone(),
                )
            },
        ];
        frames.extend(self.calls.iter().cloned());
        frames.push(Frame::new(
            MODE_DEFAULT,
            0,
            Some(self.payer),
            self.limits.post_op,
            vec![PAY_INDEX],
        ));
        let mut tx = FrameTx {
            chain_id: self.chain_id,
            nonce: self.nonce,
            sender,
            frames,
            max_fee: self.max_fee,
            max_priority_fee_per_gas: self.max_priority_fee_per_gas,
        };
        sign(&mut tx, profile, &self.sender_secret, &self.kappa_secret)?;
        Ok(tx)
    }
}

/// Signs the first two proof frames, the sender's and $\kappa$'s, over the
/// transaction's signature hash. Called again after any covered field
/// changes, it re-signs.
pub fn sign(
    tx: &mut FrameTx,
    profile: &Profile,
    sender_secret: &[u8; 32],
    kappa_secret: &[u8; 32],
) -> Result<(), FramesError> {
    let h = tx.sig_hash(profile);
    for (i, secret) in [sender_secret, kappa_secret].into_iter().enumerate() {
        let proof = secp256k1_proof(secret, &h)?;
        tx.frames[i].data.truncate(64);
        tx.frames[i].data.extend_from_slice(&proof);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(profile: &Profile) -> FrameTx {
        TicketTx {
            chain_id: 1337,
            sender_secret: [0x11; 32],
            nonce: 0,
            payer: [0xaa; 20],
            pay: vec![0x02; 181],
            kappa_secret: [0x22; 32],
            deadline: 1_800_000_000,
            calls: vec![Frame::new(
                MODE_SENDER,
                0,
                Some([0xbb; 20]),
                50_000,
                vec![1, 2, 3],
            )],
            max_fee: 10_000_000_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            limits: Limits {
                proof: 3_000,
                expiry: 10_000,
                verify: 10_000,
                pay: 200_000,
                pay_state: 200_000,
                post_op: 30_000,
            },
        }
        .build(profile)
        .unwrap()
    }

    #[test]
    fn the_signature_hash_ignores_the_proofs_but_not_their_length() {
        for p in PROFILES {
            let tx = sample(&p);
            let mut other = tx.clone();
            other.frames[0].data[70] ^= 1;
            assert_eq!(tx.sig_hash(&p), other.sig_hash(&p));
            assert_ne!(tx.raw(&p), other.raw(&p));
            other.frames[0].data.push(0);
            assert_ne!(tx.sig_hash(&p), other.sig_hash(&p));
        }
    }

    #[test]
    fn the_signature_hash_covers_every_other_field() {
        for p in PROFILES {
            let tx = sample(&p);
            let h = tx.sig_hash(&p);
            let mut t = tx.clone();
            t.max_priority_fee_per_gas += 1;
            assert_ne!(t.sig_hash(&p), h);
            let mut t = tx.clone();
            t.frames[5].data[0] ^= 1;
            assert_ne!(t.sig_hash(&p), h);
            let mut t = tx.clone();
            t.frames[4].target = Some([0xcc; 20]);
            assert_ne!(t.sig_hash(&p), h);
            let mut t = tx.clone();
            t.frames[1].data[44] ^= 1; // kappa, in the claim
            assert_ne!(t.sig_hash(&p), h);
        }
    }

    #[test]
    fn both_proofs_recover_to_their_keys() {
        for p in PROFILES {
            let tx = sample(&p);
            let h = tx.sig_hash(&p);
            for f in &tx.frames[..2] {
                let proof = &f.data[64..];
                let rsv = [&proof[1..], &[proof[0] + 27][..]].concat();
                let who = binding::recover(&h, &rsv).unwrap();
                assert_eq!(word(&who), <[u8; 32]>::try_from(&f.data[..32]).unwrap());
            }
        }
    }

    #[test]
    fn the_profiles_differ_where_they_say() {
        let a = sample(&DRAFT_2026_12_11);
        let b = sample(&ETHREX_A696CC0D);
        assert_eq!(a.frames[0].mode, 3);
        assert_eq!(b.frames[0].mode, 4);
        assert_ne!(a.sig_hash(&DRAFT_2026_12_11), b.sig_hash(&ETHREX_A696CC0D));
        assert_eq!(
            b.tx_hash(&ETHREX_A696CC0D),
            keccak256(&b.raw(&ETHREX_A696CC0D))
        );
        assert_ne!(
            a.tx_hash(&DRAFT_2026_12_11),
            keccak256(&a.raw(&DRAFT_2026_12_11))
        );
    }

    #[test]
    fn the_post_op_names_the_pay_frame() {
        let tx = sample(&DRAFT_2026_12_11);
        let last = tx.frames.last().unwrap();
        assert_eq!(
            (last.mode, last.flags, last.data.clone()),
            (MODE_DEFAULT, 0, vec![PAY_INDEX])
        );
        assert_eq!(tx.frames[PAY_INDEX as usize].flags, APPROVE_PAYMENT);
    }
}
