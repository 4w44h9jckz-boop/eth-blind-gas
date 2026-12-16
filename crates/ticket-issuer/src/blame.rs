//! Signed partial answers, and blame for a wrong one.
//!
//! Each member signs its partial answer with its identity key, over the key's
//! identifier, the purchase, the request, its index and the answer. Whoever
//! combines the answers checks each one against the member's public share,
//! $e(S_i, g_2) = e(B, \mathrm{pk}_i)$, before using it. An answer that is
//! signed by its member and fails that check is evidence anyone can check
//! with the committee's public output: it names the member that answered
//! wrongly (`docs/spec/03-issuance.md`, section 3).

use crate::dkg::Committee;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{Signer, Verifier, ed25519};
use ticket_core::{
    G1, PartialSignature, Sharing, bls,
    encoding::{decode_g1, encode_g1},
};

/// The namespace a member's signature on its partial answer is bound to.
pub const NAMESPACE: &[u8] = b"ETH_BLIND_GAS_PARTIAL_V1";

/// One member's answer to one purchase, signed with its identity key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPartial {
    pub chi: [u8; 32],
    pub id: u64,
    pub index: u32,
    /// The partial answer $S_i$, EIP-2537 encoded.
    pub value: [u8; 128],
    /// The member's Ed25519 signature, encoded.
    pub signature: Vec<u8>,
}

/// The bytes a member signs.
pub fn message(
    chi: &[u8; 32],
    id: u64,
    request: &[u8; 128],
    index: u32,
    value: &[u8; 128],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + 8 + 128 + 4 + 128);
    m.extend_from_slice(chi);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(request);
    m.extend_from_slice(&index.to_be_bytes());
    m.extend_from_slice(value);
    m
}

impl SignedPartial {
    /// Signs `value` as member `index`'s answer to purchase `id`.
    pub fn sign(
        member: &ed25519::PrivateKey,
        index: u32,
        chi: [u8; 32],
        id: u64,
        request: &G1,
        value: &G1,
    ) -> Self {
        let value = encode_g1(value);
        let msg = message(&chi, id, &encode_g1(request), index, &value);
        let signature = member.sign(NAMESPACE, &msg).encode().to_vec();
        Self {
            chi,
            id,
            index,
            value,
            signature,
        }
    }

    /// An honest member's answer: $S_i = x_i \cdot B$.
    pub fn answer(committee: &Committee, index: u32, chi: [u8; 32], id: u64, request: &G1) -> Self {
        let i = index as usize;
        let p = bls::answer(&committee.shares[i], request);
        Self::sign(&committee.members[i], index, chi, id, request, &p.value)
    }
}

/// What is wrong with a signed partial answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// Not signed by the member it names, or for another purchase: it is not
    /// that member's, and blames no one.
    #[error("not signed by the member it names")]
    Unsigned,
    /// Signed by its member, and not $x_i \cdot B$: the member answered wrongly.
    #[error("signed by its member, and wrong")]
    WrongAnswer,
}

/// The committee's public facts a check needs: its sharing and its members'
/// identities, in index order. All of it is in the round's public output.
pub struct PublicCommittee {
    pub sharing: Sharing<ticket_core::MinSig>,
    pub members: Vec<ed25519::PublicKey>,
}

impl From<&Committee> for PublicCommittee {
    fn from(c: &Committee) -> Self {
        Self {
            sharing: c.sharing().clone(),
            members: c.output.players().iter().cloned().collect(),
        }
    }
}

impl PublicCommittee {
    /// Checks member `p.index`'s answer to purchase `id` of key `chi`.
    pub fn check(
        &self,
        chi: &[u8; 32],
        id: u64,
        request: &G1,
        p: &SignedPartial,
    ) -> Result<G1, Fault> {
        let member = self.members.get(p.index as usize).ok_or(Fault::Unsigned)?;
        if p.chi != *chi || p.id != id {
            return Err(Fault::Unsigned);
        }
        let sig = ed25519::Signature::decode(p.signature.clone()).map_err(|_| Fault::Unsigned)?;
        let msg = message(chi, id, &encode_g1(request), p.index, &p.value);
        if !member.verify(NAMESPACE, &msg, &sig) {
            return Err(Fault::Unsigned);
        }
        let value = decode_g1(&p.value).map_err(|_| Fault::WrongAnswer)?;
        let partial = PartialSignature {
            index: commonware_utils::Participant::new(p.index),
            value,
        };
        bls::check_partial(&self.sharing, request, &partial).map_err(|_| Fault::WrongAnswer)?;
        Ok(value)
    }

    /// Whether `evidence` shows that its member answered purchase `id` wrongly.
    pub fn shows_fault(
        &self,
        chi: &[u8; 32],
        id: u64,
        request: &G1,
        evidence: &SignedPartial,
    ) -> bool {
        self.check(chi, id, request, evidence) == Err(Fault::WrongAnswer)
    }
}

/// A member blamed for a wrong answer, with the evidence.
#[derive(Clone, Debug)]
pub struct Blame {
    pub index: u32,
    pub evidence: SignedPartial,
}

/// Why no answer could be combined.
#[derive(Debug, thiserror::Error)]
pub enum CombineError {
    #[error("{good} correct answers, {need} needed")]
    TooFew {
        good: usize,
        need: u32,
        blamed: Vec<Blame>,
    },
    #[error("the combined answer fails the key's check")]
    Combined,
}

/// Checks every answer given, blames each member whose signed answer is wrong,
/// and combines the first quorum of correct ones. The combined answer is checked
/// against the key as the issuer contract checks it.
pub fn combine_checked(
    committee: &PublicCommittee,
    chi: &[u8; 32],
    id: u64,
    request: &G1,
    partials: &[SignedPartial],
) -> Result<(G1, Vec<Blame>), CombineError> {
    let need = committee.sharing.required();
    let mut good = Vec::new();
    let mut blamed = Vec::new();
    for p in partials {
        match committee.check(chi, id, request, p) {
            Ok(value) => good.push(PartialSignature {
                index: commonware_utils::Participant::new(p.index),
                value,
            }),
            Err(Fault::WrongAnswer) => blamed.push(Blame {
                index: p.index,
                evidence: p.clone(),
            }),
            Err(Fault::Unsigned) => {}
        }
    }
    if good.len() < need as usize {
        return Err(CombineError::TooFew {
            good: good.len(),
            need,
            blamed,
        });
    }
    good.truncate(need as usize);
    let s = bls::combine(&committee.sharing, &good).map_err(|_| CombineError::Combined)?;
    bls::check_answer(committee.sharing.public(), request, &s)
        .map_err(|_| CombineError::Combined)?;
    Ok((s, blamed))
}
