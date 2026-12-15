//! The one-time key $\kappa$: its address, and its signature over the hash a
//! route binds to (`docs/spec/01-ticket.md`, section 3).
//!
//! On the ERC-4337 route $\kappa$ signs `userOpHash` itself, with no message
//! prefix, as EntryPoint v0.9's reference `SimpleAccount` checks its owner's
//! signature: `ECDSA.recover(userOpHash, signature)`. The signature is 65
//! bytes, `r || s || v`, with $v$ in {27, 28} and $s$ in the lower half of
//! the group order, the rules `ECDSA.recover` enforces. Signing is
//! deterministic (RFC 6979), so two implementations agree byte for byte.

use crate::keccak256;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};

/// Why a binding signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BindingError {
    #[error("wrong length")]
    Length,
    #[error("v is not 27 or 28")]
    BadV,
    #[error("r or s out of range")]
    BadScalar,
    #[error("s in the upper half of the order")]
    HighS,
    #[error("no key recovers")]
    Recover,
    #[error("signed by another key")]
    WrongSigner,
    #[error("invalid secret key")]
    BadKey,
}

impl BindingError {
    /// The name used for this error in `vectors/`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Length => "length",
            Self::BadV => "bad_v",
            Self::BadScalar => "bad_scalar",
            Self::HighS => "high_s",
            Self::Recover => "recover",
            Self::WrongSigner => "wrong_signer",
            Self::BadKey => "bad_key",
        }
    }
}

/// The Ethereum address of a public key.
pub fn address(key: &VerifyingKey) -> [u8; 20] {
    let point = key.to_encoded_point(false);
    let h = keccak256(&point.as_bytes()[1..]);
    h[12..].try_into().unwrap()
}

/// A secret key from 32 big-endian bytes.
pub fn signing_key(secret: &[u8; 32]) -> Result<SigningKey, BindingError> {
    SigningKey::from_slice(secret).map_err(|_| BindingError::BadKey)
}

/// The address of the key with this secret.
pub fn kappa_address(secret: &[u8; 32]) -> Result<[u8; 20], BindingError> {
    Ok(address(signing_key(secret)?.verifying_key()))
}

/// Signs a 32-byte hash: `r || s || v`, low $s$, $v$ in {27, 28}.
pub fn sign_hash(secret: &[u8; 32], hash: &[u8; 32]) -> Result<[u8; 65], BindingError> {
    let key = signing_key(secret)?;
    let (mut sig, mut recid) = key
        .sign_prehash_recoverable(hash)
        .map_err(|_| BindingError::BadKey)?;
    if let Some(normalized) = sig.normalize_s() {
        sig = normalized;
        recid = RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced());
    }
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig.to_bytes());
    out[64] = 27 + recid.to_byte();
    Ok(out)
}

/// Recovers the signer's address under `ECDSA.recover`'s rules.
pub fn recover(hash: &[u8; 32], signature: &[u8]) -> Result<[u8; 20], BindingError> {
    if signature.len() != 65 {
        return Err(BindingError::Length);
    }
    let v = signature[64];
    if v != 27 && v != 28 {
        return Err(BindingError::BadV);
    }
    let sig = Signature::from_slice(&signature[..64]).map_err(|_| BindingError::BadScalar)?;
    if sig.normalize_s().is_some() {
        return Err(BindingError::HighS);
    }
    let recid = RecoveryId::from_byte(v - 27).ok_or(BindingError::BadV)?;
    let key =
        VerifyingKey::recover_from_prehash(hash, &sig, recid).map_err(|_| BindingError::Recover)?;
    Ok(address(&key))
}

/// Checks that `kappa` signed `hash`.
pub fn check(kappa: &[u8; 20], hash: &[u8; 32], signature: &[u8]) -> Result<(), BindingError> {
    if &recover(hash, signature)? != kappa {
        return Err(BindingError::WrongSigner);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::PrimeField;

    #[test]
    fn known_address() {
        // The secret key 1 has the address of the generator point.
        let mut sk = [0u8; 32];
        sk[31] = 1;
        assert_eq!(
            hex::encode(kappa_address(&sk).unwrap()),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
    }

    #[test]
    fn sign_and_recover() {
        let sk = [7u8; 32];
        let h = keccak256(b"op");
        let sig = sign_hash(&sk, &h).unwrap();
        let kappa = kappa_address(&sk).unwrap();
        check(&kappa, &h, &sig).unwrap();
        let mut high = sig;
        // n - s, with v flipped, is the same signature with high s.
        let s = k256::Scalar::from_repr(k256::FieldBytes::clone_from_slice(&sig[32..64])).unwrap();
        high[32..64].copy_from_slice(&(-s).to_bytes());
        high[64] = if sig[64] == 27 { 28 } else { 27 };
        assert_eq!(recover(&h, &high), Err(BindingError::HighS));
        let mut bad = sig;
        bad[64] = 29;
        assert_eq!(recover(&h, &bad), Err(BindingError::BadV));
    }
}
