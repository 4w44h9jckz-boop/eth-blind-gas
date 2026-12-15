//! Scheme `0x01`: threshold blind BLS on BLS12-381, signatures in G1 and keys
//! in G2 (`docs/spec/02-schemes.md`, section 4.1).
//!
//! $H(m)$ is Commonware's `hash_with_namespace` under its `MinSig` message
//! tag and the namespace [`NAMESPACE`]: RFC 9380's hash to G1, suite
//! `BLS12381G1_XMD:SHA-256_SSWU_RO_`, with the domain tag [`DST`], over
//! [`framed`]`(m)`. So issuers can verify with Commonware unchanged.

use crate::encoding::{G1_BYTES, PointError, decode_g1, decode_g2, encode_g1};
use crate::keccak256;
use commonware_cryptography::bls12381::primitives::{
    group::{G1, G2, Scalar, Share},
    ops::{self, threshold},
    sharing::Sharing,
    variant::{MinSig, PartialSignature, Variant},
};
use commonware_math::algebra::{Additive, Field};
use commonware_parallel::Sequential;

/// The namespace under which $m$ is hashed.
pub const NAMESPACE: &[u8] = b"ETH_BLIND_GAS_TICKET_V1";
/// The hash-to-curve domain tag: Commonware's `MinSig` message tag.
pub const DST: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";
/// The tag under which batch coefficients are derived from a transcript.
pub const BATCH_TAG: &[u8] = b"ETH_BLIND_GAS_BATCH_V1";

/// Why a check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BlsError {
    #[error("point refused: {0}")]
    Point(#[from] PointError),
    #[error("zero blinding factor")]
    ZeroBlinding,
    #[error("pairing check failed")]
    Pairing,
    #[error("too few or invalid partial answers")]
    Recovery,
}

impl BlsError {
    /// The name used for this error in `vectors/`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Point(p) => p.code(),
            Self::ZeroBlinding => "zero_blinding",
            Self::Pairing => "pairing",
            Self::Recovery => "recovery",
        }
    }
}

/// The bytes the hash to G1 is applied to: Commonware's `union_unique`, a
/// varint of the namespace's length, the namespace, then $m$. For
/// [`NAMESPACE`] the varint is the single byte `0x17`.
pub fn framed(m: &[u8]) -> Vec<u8> {
    commonware_utils::union_unique(NAMESPACE, m)
}

/// $H(m)$.
pub fn hash(m: &[u8]) -> G1 {
    ops::hash_with_namespace::<MinSig>(MinSig::MESSAGE, NAMESPACE, m)
}

/// The request $B = r \cdot H(m)$. Refuses $r = 0$.
pub fn blind(m: &[u8], r: &Scalar) -> Result<G1, BlsError> {
    if *r == Scalar::zero() {
        return Err(BlsError::ZeroBlinding);
    }
    Ok(hash(m) * r)
}

/// One issuer's answer, $S_i = x_i \cdot B$.
pub fn answer(share: &Share, request: &G1) -> PartialSignature<MinSig> {
    let value = share.private.expose(|x| *request * x);
    PartialSignature {
        index: share.index,
        value,
    }
}

/// Checks one issuer's answer against its public share:
/// $e(S_i, g_2) = e(B, \mathrm{pk}_i)$.
pub fn check_partial(
    sharing: &Sharing<MinSig>,
    request: &G1,
    partial: &PartialSignature<MinSig>,
) -> Result<(), BlsError> {
    let public = sharing
        .partial_public(partial.index)
        .map_err(|_| BlsError::Recovery)?;
    MinSig::verify(&public, request, &partial.value).map_err(|_| BlsError::Pairing)
}

/// Combines $t$ answers by Lagrange interpolation at zero.
pub fn combine<'a>(
    sharing: &Sharing<MinSig>,
    partials: impl IntoIterator<Item = &'a PartialSignature<MinSig>>,
) -> Result<G1, BlsError> {
    threshold::recover::<MinSig, _>(sharing, partials, &Sequential).map_err(|_| BlsError::Recovery)
}

/// The issuer contract's check: $e(S, g_2) = e(B, \mathrm{pk})$.
pub fn check_answer(pk: &G2, request: &G1, response: &G1) -> Result<(), BlsError> {
    MinSig::verify(pk, request, response).map_err(|_| BlsError::Pairing)
}

/// Unblinds: $\sigma = r^{-1} \cdot S$. Refuses $r = 0$.
pub fn unblind(response: &G1, r: &Scalar) -> Result<G1, BlsError> {
    if *r == Scalar::zero() {
        return Err(BlsError::ZeroBlinding);
    }
    Ok(*response * &r.inv())
}

/// `verify`: $e(\sigma, g_2) = e(H(m), \mathrm{pk})$.
pub fn verify(pk: &G2, m: &[u8], sigma: &G1) -> Result<(), BlsError> {
    MinSig::verify(pk, &hash(m), sigma).map_err(|_| BlsError::Pairing)
}

/// A 128-bit coefficient as a scalar.
pub fn coefficient(c: u128) -> Scalar {
    Scalar::from_limbs([c as u64, (c >> 64) as u64, 0, 0])
}

/// Coefficients derived from a transcript, as a contract would derive them:
/// `seed = keccak256(BATCH_TAG || pk || items...)`, and coefficient `i` is
/// the first 16 bytes of `keccak256(seed || uint32(i))` as a big-endian
/// integer, with zero replaced by one.
pub fn transcript_coefficients(pk: &[u8], items: &[Vec<u8>]) -> Vec<u128> {
    let mut transcript =
        Vec::with_capacity(BATCH_TAG.len() + pk.len() + items.iter().map(Vec::len).sum::<usize>());
    transcript.extend_from_slice(BATCH_TAG);
    transcript.extend_from_slice(pk);
    for item in items {
        transcript.extend_from_slice(item);
    }
    let seed = keccak256(&transcript);
    (0..items.len() as u32)
        .map(|i| {
            let mut input = seed.to_vec();
            input.extend_from_slice(&i.to_be_bytes());
            let h = keccak256(&input);
            let c = u128::from_be_bytes(h[..16].try_into().unwrap());
            if c == 0 { 1 } else { c }
        })
        .collect()
}

/// Checks $e(\sum_i c_i s_i, g_2) = e(\sum_i c_i h_i, \mathrm{pk})$ over a
/// range, and finds the failing items by bisection.
fn bisect(pk: &G2, hs: &[G1], ss: &[G1], cs: &[u128], offset: usize, bad: &mut Vec<usize>) {
    if hs.is_empty() {
        return;
    }
    if hs.len() == 1 {
        if MinSig::verify(pk, &hs[0], &ss[0]).is_err() {
            bad.push(offset);
        }
        return;
    }
    let mut h = G1::zero();
    let mut s = G1::zero();
    for i in 0..hs.len() {
        let c = coefficient(cs[i]);
        h += &(hs[i] * &c);
        s += &(ss[i] * &c);
    }
    if s != G1::zero() && MinSig::verify(pk, &h, &s).is_ok() {
        return;
    }
    let mid = hs.len() / 2;
    bisect(pk, &hs[..mid], &ss[..mid], &cs[..mid], offset, bad);
    bisect(pk, &hs[mid..], &ss[mid..], &cs[mid..], offset + mid, bad);
}

/// Checks pairs $(h_i, s_i)$ with $e(s_i, g_2) = e(h_i, \mathrm{pk})$ in one
/// weighted pairing check, and returns the indices that fail, found by
/// bisection. `coefficients` must be as long as the batch.
pub fn batch_check(pk: &G2, pairs: &[(G1, G1)], coefficients: &[u128]) -> Vec<usize> {
    assert_eq!(pairs.len(), coefficients.len(), "one coefficient per item");
    let hs: Vec<G1> = pairs.iter().map(|p| p.0).collect();
    let ss: Vec<G1> = pairs.iter().map(|p| p.1).collect();
    let mut bad = Vec::new();
    bisect(pk, &hs, &ss, coefficients, 0, &mut bad);
    bad
}

/// Verifies many tickets under one key: returns the indices that fail.
pub fn batch_verify(pk: &G2, tickets: &[(Vec<u8>, G1)], coefficients: &[u128]) -> Vec<usize> {
    let pairs: Vec<(G1, G1)> = tickets.iter().map(|(m, s)| (hash(m), *s)).collect();
    batch_check(pk, &pairs, coefficients)
}

/// The scheme over bytes, as the issuer contract and payers see it.
pub struct BlindBls;

impl crate::scheme::Scheme for BlindBls {
    const ID: u8 = 0x01;
    const CONCURRENCY: crate::scheme::Concurrency = crate::scheme::Concurrency::Unbounded;
    /// Provisional: the figure exp-frames experiment 36 measured inside a
    /// frames `VERIFY` frame (`docs/sources.md`). Phase 2 measures this
    /// repository's verifier and sets the bound.
    const VERIFY_GAS: u64 = 122_006;
    const SIG_BYTES: usize = G1_BYTES;

    fn check_key(pk: &[u8]) -> Result<(), crate::scheme::SchemeError> {
        decode_g2(pk)?;
        Ok(())
    }

    fn check_request(
        pk: &[u8],
        request: &[u8],
        _open: u64,
    ) -> Result<(), crate::scheme::SchemeError> {
        decode_g2(pk)?;
        decode_g1(request)?;
        Ok(())
    }

    fn check_answer(
        pk: &[u8],
        request: &[u8],
        response: &[u8],
    ) -> Result<(), crate::scheme::SchemeError> {
        let pk = decode_g2(pk)?;
        let request = decode_g1(request)?;
        let response = decode_g1(response)?;
        check_answer(&pk, &request, &response)?;
        Ok(())
    }

    fn verify(pk: &[u8], m: &[u8], sigma: &[u8]) -> Result<(), crate::scheme::SchemeError> {
        let pk = decode_g2(pk)?;
        let sigma = decode_g1(sigma)?;
        verify(&pk, m, &sigma)?;
        Ok(())
    }
}

/// Encodes a ticket.
pub fn encode_sigma(sigma: &G1) -> [u8; G1_BYTES] {
    encode_g1(sigma)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::bls12381::{
        dkg::feldman_desmedt::deal_anonymous, primitives::sharing::Mode,
    };
    use commonware_math::algebra::Random;
    use commonware_utils::{N3f1, NZU32};
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    #[test]
    fn framing_is_commonware_union_unique() {
        let f = framed(b"m");
        assert_eq!(f[0], 0x17);
        assert_eq!(&f[1..24], NAMESPACE);
        assert_eq!(&f[24..], b"m");
    }

    #[test]
    fn hash_matches_blst_directly() {
        // An independent path to H(m): blst's own hash to G1 over the framed
        // bytes and the tag, compared with Commonware's.
        let m = b"an independent check";
        let f = framed(m);
        let mut p = blst::blst_p1::default();
        let mut c = [0u8; 48];
        // SAFETY: all buffers are valid for the lengths passed.
        unsafe {
            blst::blst_hash_to_g1(
                &mut p,
                f.as_ptr(),
                f.len(),
                DST.as_ptr(),
                DST.len(),
                std::ptr::null(),
                0,
            );
            blst::blst_p1_compress(c.as_mut_ptr(), &p);
        }
        use commonware_codec::Encode;
        assert_eq!(hash(m).encode().as_ref(), &c[..]);
    }

    #[test]
    fn issue_one_ticket_and_batch() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let (sharing, shares) =
            deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(4));
        let pk = *sharing.public();
        let mut tickets = Vec::new();
        for k in 0..5u8 {
            let m = vec![k; 106];
            let r = Scalar::random(&mut rng);
            let b = blind(&m, &r).unwrap();
            let partials: Vec<_> = shares[1..4].iter().map(|s| answer(s, &b)).collect();
            for p in &partials {
                check_partial(&sharing, &b, p).unwrap();
            }
            let s = combine(&sharing, &partials).unwrap();
            check_answer(&pk, &b, &s).unwrap();
            let sigma = unblind(&s, &r).unwrap();
            verify(&pk, &m, &sigma).unwrap();
            tickets.push((m, sigma));
        }
        let cs = transcript_coefficients(
            b"pk",
            &tickets.iter().map(|t| t.0.clone()).collect::<Vec<_>>(),
        );
        assert!(batch_verify(&pk, &tickets, &cs).is_empty());
        tickets[1].1 = tickets[2].1;
        tickets[4].0[0] ^= 1;
        assert_eq!(batch_verify(&pk, &tickets, &cs), vec![1, 4]);
    }
}
