//! EIP-2537 encodings of BLS12-381 points, with their refusal rules.
//!
//! A G1 point is 128 bytes, `x || y`. A G2 point is 256 bytes,
//! `x.c0 || x.c1 || y.c0 || y.c1`. Each coordinate is a 64-byte big-endian
//! field element whose first 16 bytes are zero (`docs/spec/01-ticket.md`,
//! section 6). The point at infinity is all zeros.
//!
//! Decoding refuses, in this order: a wrong length, nonzero padding, a
//! coordinate not below the field modulus, the point at infinity, a point off
//! the curve, and a point outside the prime-order subgroup. Every point a
//! ticket carries or a key names must pass all six. Encoding the identity
//! gives all zeros, which decoding then refuses.

use blst::{
    BLST_ERROR, blst_p1_affine, blst_p1_affine_compress, blst_p1_affine_in_g1,
    blst_p1_affine_serialize, blst_p1_deserialize, blst_p1_uncompress, blst_p2_affine,
    blst_p2_affine_compress, blst_p2_affine_in_g2, blst_p2_affine_serialize, blst_p2_deserialize,
    blst_p2_uncompress,
};
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::bls12381::primitives::group::{G1, G2};
use commonware_math::algebra::Additive;

/// Bytes in an EIP-2537 G1 point.
pub const G1_BYTES: usize = 128;
/// Bytes in an EIP-2537 G2 point.
pub const G2_BYTES: usize = 256;

/// The BLS12-381 base field modulus $p$, big-endian.
pub const P_BE: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

/// Why a point was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PointError {
    #[error("wrong length")]
    Length,
    #[error("nonzero padding")]
    Padding,
    #[error("coordinate not below the field modulus")]
    NotInField,
    #[error("point at infinity")]
    Infinity,
    #[error("point not on the curve")]
    NotOnCurve,
    #[error("point not in the prime-order subgroup")]
    NotInSubgroup,
}

impl PointError {
    /// The name used for this error in `vectors/`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Length => "length",
            Self::Padding => "padding",
            Self::NotInField => "not_in_field",
            Self::Infinity => "infinity",
            Self::NotOnCurve => "not_on_curve",
            Self::NotInSubgroup => "not_in_subgroup",
        }
    }
}

/// Splits `bytes` into 64-byte coordinates and checks padding and range.
/// Returns the 48-byte field elements in order.
fn coordinates(bytes: &[u8], n: usize) -> Result<Vec<[u8; 48]>, PointError> {
    if bytes.len() != 64 * n {
        return Err(PointError::Length);
    }
    let mut out = Vec::with_capacity(n);
    let (chunks, _) = bytes.as_chunks::<64>();
    for chunk in chunks {
        if chunk[..16].iter().any(|b| *b != 0) {
            return Err(PointError::Padding);
        }
        let mut fe = [0u8; 48];
        fe.copy_from_slice(&chunk[16..]);
        // Big-endian byte arrays of equal length compare as integers.
        if fe >= P_BE {
            return Err(PointError::NotInField);
        }
        out.push(fe);
    }
    if bytes.iter().all(|b| *b == 0) {
        return Err(PointError::Infinity);
    }
    Ok(out)
}

fn pad(fe: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[16..].copy_from_slice(fe);
    out
}

/// Decodes an EIP-2537 G1 point under every refusal rule.
pub fn decode_g1(bytes: &[u8]) -> Result<G1, PointError> {
    let c = coordinates(bytes, 2)?;
    let mut raw = [0u8; 96];
    raw[..48].copy_from_slice(&c[0]);
    raw[48..].copy_from_slice(&c[1]);
    let mut affine = blst_p1_affine::default();
    // SAFETY: `raw` is 96 valid bytes and `affine` is a valid output location.
    let err = unsafe { blst_p1_deserialize(&mut affine, raw.as_ptr()) };
    match err {
        BLST_ERROR::BLST_SUCCESS => {}
        BLST_ERROR::BLST_POINT_NOT_ON_CURVE => return Err(PointError::NotOnCurve),
        _ => return Err(PointError::NotOnCurve),
    }
    // SAFETY: `affine` was initialised by a successful deserialisation.
    if !unsafe { blst_p1_affine_in_g1(&affine) } {
        return Err(PointError::NotInSubgroup);
    }
    let mut compressed = [0u8; 48];
    // SAFETY: the output buffer holds 48 bytes, as compression writes.
    unsafe { blst_p1_affine_compress(compressed.as_mut_ptr(), &affine) };
    G1::decode(compressed.to_vec()).map_err(|_| PointError::NotInSubgroup)
}

/// Encodes a G1 point as EIP-2537's 128 bytes. The identity is all zeros.
pub fn encode_g1(point: &G1) -> [u8; G1_BYTES] {
    if *point == G1::zero() {
        return [0u8; G1_BYTES];
    }
    let compressed = point.encode();
    let mut affine = blst_p1_affine::default();
    // SAFETY: `compressed` is a valid 48-byte encoding produced by the library.
    let err = unsafe { blst_p1_uncompress(&mut affine, compressed.as_ref().as_ptr()) };
    assert!(
        err == BLST_ERROR::BLST_SUCCESS,
        "a library point decompresses"
    );
    let mut raw = [0u8; 96];
    // SAFETY: the output buffer holds 96 bytes, as serialisation writes.
    unsafe { blst_p1_affine_serialize(raw.as_mut_ptr(), &affine) };
    let mut out = [0u8; G1_BYTES];
    out[..64].copy_from_slice(&pad(&raw[..48]));
    out[64..].copy_from_slice(&pad(&raw[48..]));
    out
}

/// Decodes an EIP-2537 G2 point under every refusal rule.
pub fn decode_g2(bytes: &[u8]) -> Result<G2, PointError> {
    let c = coordinates(bytes, 4)?;
    // EIP-2537 orders each Fp2 element as c0 || c1. The library's
    // uncompressed form orders it as c1 || c0.
    let mut raw = [0u8; 192];
    raw[..48].copy_from_slice(&c[1]);
    raw[48..96].copy_from_slice(&c[0]);
    raw[96..144].copy_from_slice(&c[3]);
    raw[144..].copy_from_slice(&c[2]);
    let mut affine = blst_p2_affine::default();
    // SAFETY: `raw` is 192 valid bytes and `affine` is a valid output location.
    let err = unsafe { blst_p2_deserialize(&mut affine, raw.as_ptr()) };
    if err != BLST_ERROR::BLST_SUCCESS {
        return Err(PointError::NotOnCurve);
    }
    // SAFETY: `affine` was initialised by a successful deserialisation.
    if !unsafe { blst_p2_affine_in_g2(&affine) } {
        return Err(PointError::NotInSubgroup);
    }
    let mut compressed = [0u8; 96];
    // SAFETY: the output buffer holds 96 bytes, as compression writes.
    unsafe { blst_p2_affine_compress(compressed.as_mut_ptr(), &affine) };
    G2::decode(compressed.to_vec()).map_err(|_| PointError::NotInSubgroup)
}

/// Encodes a G2 point as EIP-2537's 256 bytes. The identity is all zeros.
pub fn encode_g2(point: &G2) -> [u8; G2_BYTES] {
    if *point == G2::zero() {
        return [0u8; G2_BYTES];
    }
    let compressed = point.encode();
    let mut affine = blst_p2_affine::default();
    // SAFETY: `compressed` is a valid 96-byte encoding produced by the library.
    let err = unsafe { blst_p2_uncompress(&mut affine, compressed.as_ref().as_ptr()) };
    assert!(
        err == BLST_ERROR::BLST_SUCCESS,
        "a library point decompresses"
    );
    let mut raw = [0u8; 192];
    // SAFETY: the output buffer holds 192 bytes, as serialisation writes.
    unsafe { blst_p2_affine_serialize(raw.as_mut_ptr(), &affine) };
    let mut out = [0u8; G2_BYTES];
    out[..64].copy_from_slice(&pad(&raw[48..96]));
    out[64..128].copy_from_slice(&pad(&raw[..48]));
    out[128..192].copy_from_slice(&pad(&raw[144..]));
    out[192..].copy_from_slice(&pad(&raw[96..144]));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_math::algebra::CryptoGroup;

    // The G2 generator's coordinates, from the BLS12-381 definition used by
    // RFC 9380, section 8.8.1, and EIP-2537.
    const G2_X_C0: &str = "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8";
    const G2_X_C1: &str = "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e";
    const G1_X: &str = "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";

    #[test]
    fn generators_encode_as_eip_2537_says() {
        let g1 = encode_g1(&G1::generator());
        assert_eq!(hex::encode(&g1[16..64]), G1_X);
        let g2 = encode_g2(&G2::generator());
        assert_eq!(hex::encode(&g2[16..64]), G2_X_C0);
        assert_eq!(hex::encode(&g2[80..128]), G2_X_C1);
        assert_eq!(decode_g1(&g1).unwrap(), G1::generator());
        assert_eq!(decode_g2(&g2).unwrap(), G2::generator());
    }

    #[test]
    fn refusals() {
        let g1 = encode_g1(&G1::generator());
        assert_eq!(decode_g1(&g1[..127]), Err(PointError::Length));
        let mut b = g1;
        b[0] = 1;
        assert_eq!(decode_g1(&b), Err(PointError::Padding));
        let mut b = g1;
        b[16..64].copy_from_slice(&P_BE);
        assert_eq!(decode_g1(&b), Err(PointError::NotInField));
        assert_eq!(decode_g1(&[0u8; 128]), Err(PointError::Infinity));
        let mut b = g1;
        b[127] ^= 1;
        assert_eq!(decode_g1(&b), Err(PointError::NotOnCurve));
        assert_eq!(encode_g1(&G1::zero()), [0u8; 128]);
    }
}
