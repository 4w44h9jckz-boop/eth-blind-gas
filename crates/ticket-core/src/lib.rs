//! The ticket core of eth-blind-gas: the format of `docs/spec/`, version 1.
//!
//! - [`message`]: the key identifier $\chi$, the message $m$ in both modes,
//!   and the `pay` bytes a transaction carries;
//! - [`encoding`]: EIP-2537 encodings of points, with their refusal rules;
//! - [`scheme`]: the scheme interface;
//! - [`bls`]: scheme `0x01`, threshold blind BLS, the default;
//! - [`binding`]: the one-time key $\kappa$ and its signature;
//! - [`userop`]: EntryPoint v0.9.0's `userOpHash` and `paymasterSignature`.

pub mod binding;
pub mod bls;
pub mod encoding;
pub mod message;
pub mod scheme;
pub mod userop;

pub use commonware_cryptography::bls12381::primitives::{
    group::{G1, G2, Scalar, Share},
    sharing::Sharing,
    variant::{MinSig, PartialSignature},
};

/// Keccak-256, as the EVM computes it.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    Keccak256::digest(data).into()
}

/// RFC 9380's `expand_message_xmd` with SHA-256.
pub fn expand_message_xmd(msg: &[u8], dst: &[u8], len: usize) -> Vec<u8> {
    assert!(
        len <= 255 * 32 && dst.len() <= 255,
        "within RFC 9380's limits"
    );
    let mut out = vec![0u8; len];
    // SAFETY: `out` holds `len` bytes; the input pointers are valid for the
    // lengths passed.
    unsafe {
        blst::blst_expand_message_xmd(
            out.as_mut_ptr(),
            len,
            msg.as_ptr(),
            msg.len(),
            dst.as_ptr(),
            dst.len(),
        );
    }
    out
}
