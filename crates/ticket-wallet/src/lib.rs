//! The wallet side of a blind gas ticket.
//!
//! Every secret of a ticket is derived from the wallet's 32-byte seed, so a
//! wallet restored from its seed can rebuild each request it made, find it
//! among the purchases recorded on chain, and unblind the answer logged there
//! (`docs/spec/01-ticket.md`, section 3). The path of a ticket is
//!
//! `path = seed || chi || payer || mode || uint64(index)`, 93 bytes,
//!
//! and each secret has a domain tag of its own:
//! - $\kappa$'s secret key: RFC 9380's `hash_to_field` into the secp256k1
//!   group order, 48 bytes from `expand_message_xmd` with SHA-256 under
//!   [`DST_KAPPA`], reduced modulo the order;
//! - $r$: Commonware's `Scalar::map` under [`DST_BLIND`], which is the same
//!   construction into the BLS12-381 scalar field;
//! - $\rho$: 32 bytes of `expand_message_xmd` under [`DST_SALT`].
//!
//! A zero $\kappa$ secret or a zero $r$ is refused. Each happens with
//! probability below $2^{-250}$.

use commonware_math::algebra::Additive;
use num_bigint::BigUint;
use ticket_core::{
    G1, G2, Scalar,
    binding::{self, BindingError},
    bls::{self, BlsError},
    expand_message_xmd,
    message::{MODE_KEY, MODE_SLOT, Message, Pay, Slot},
};

/// The domain tag of $\kappa$'s secret key.
pub const DST_KAPPA: &[u8] = b"ETH_BLIND_GAS_WALLET_V1_KAPPA";
/// The domain tag of the blinding factor $r$.
pub const DST_BLIND: &[u8] = b"ETH_BLIND_GAS_WALLET_V1_BLIND";
/// The domain tag of the salt $\rho$.
pub const DST_SALT: &[u8] = b"ETH_BLIND_GAS_WALLET_V1_SALT";

/// The secp256k1 group order, big-endian.
pub const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// Where a ticket sits in the wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    pub chi: [u8; 32],
    pub payer: [u8; 20],
    pub mode: u8,
    pub index: u64,
}

impl Path {
    /// `seed || chi || payer || mode || uint64(index)`.
    pub fn bytes(&self, seed: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(93);
        out.extend_from_slice(seed);
        out.extend_from_slice(&self.chi);
        out.extend_from_slice(&self.payer);
        out.push(self.mode);
        out.extend_from_slice(&self.index.to_be_bytes());
        out
    }
}

/// Why the wallet refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WalletError {
    #[error("derived a zero secret")]
    ZeroSecret,
    #[error("unknown mode, or a slot that does not match the mode")]
    Mode,
    #[error("{0}")]
    Bls(#[from] BlsError),
    #[error("{0}")]
    Binding(#[from] BindingError),
}

/// A ticket's secrets.
#[derive(Clone, Debug)]
pub struct Secrets {
    pub kappa_secret: [u8; 32],
    pub kappa: [u8; 20],
    pub r: Scalar,
    pub rho: [u8; 32],
}

/// $\kappa$'s secret key for a path.
pub fn derive_kappa_secret(seed: &[u8; 32], path: &Path) -> Result<[u8; 32], WalletError> {
    let uniform = expand_message_xmd(&path.bytes(seed), DST_KAPPA, 48);
    let k = BigUint::from_bytes_be(&uniform) % BigUint::from_bytes_be(&SECP256K1_N);
    if k == BigUint::ZERO {
        return Err(WalletError::ZeroSecret);
    }
    let bytes = k.to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

/// All of a ticket's secrets for a path.
pub fn derive(seed: &[u8; 32], path: &Path) -> Result<Secrets, WalletError> {
    if path.mode != MODE_KEY && path.mode != MODE_SLOT {
        return Err(WalletError::Mode);
    }
    let bytes = path.bytes(seed);
    let kappa_secret = derive_kappa_secret(seed, path)?;
    let kappa = binding::kappa_address(&kappa_secret)?;
    let r = Scalar::map(DST_BLIND, &bytes);
    if r == Scalar::zero() {
        return Err(WalletError::ZeroSecret);
    }
    let rho: [u8; 32] = expand_message_xmd(&bytes, DST_SALT, 32).try_into().unwrap();
    Ok(Secrets {
        kappa_secret,
        kappa,
        r,
        rho,
    })
}

/// A request, ready to buy.
#[derive(Clone, Debug)]
pub struct Request {
    pub path: Path,
    pub secrets: Secrets,
    pub message: Message,
    pub request: G1,
}

/// Builds the request for a path. A slot-mode path needs its slot.
pub fn request(seed: &[u8; 32], path: Path, slot: Option<Slot>) -> Result<Request, WalletError> {
    match (path.mode, slot.is_some()) {
        (MODE_KEY, false) | (MODE_SLOT, true) => {}
        _ => return Err(WalletError::Mode),
    }
    let secrets = derive(seed, &path)?;
    let message = Message {
        chi: path.chi,
        payer: path.payer,
        kappa: secrets.kappa,
        rho: secrets.rho,
        slot,
    };
    let request = bls::blind(&message.encode(), &secrets.r)?;
    Ok(Request {
        path,
        secrets,
        message,
        request,
    })
}

/// A ticket the wallet holds.
#[derive(Clone, Debug)]
pub struct Ticket {
    pub request: Request,
    pub sigma: G1,
}

impl Ticket {
    /// The `pay` bytes a transaction carries.
    pub fn pay(&self) -> Pay {
        Pay {
            mode: self.request.message.mode(),
            kappa: self.request.secrets.kappa,
            rho: self.request.secrets.rho,
            sigma: bls::encode_sigma(&self.sigma).to_vec(),
        }
    }

    /// $\kappa$'s binding signature over a hash, such as `userOpHash`.
    pub fn bind(&self, hash: &[u8; 32]) -> Result<[u8; 65], WalletError> {
        Ok(binding::sign_hash(
            &self.request.secrets.kappa_secret,
            hash,
        )?)
    }
}

/// Checks the issuers' answer, unblinds it, and keeps the ticket only if it
/// verifies under the key.
pub fn finish(pk: &G2, request: Request, response: &G1) -> Result<Ticket, WalletError> {
    bls::check_answer(pk, &request.request, response)?;
    let sigma = bls::unblind(response, &request.secrets.r)?;
    bls::verify(pk, &request.message.encode(), &sigma)?;
    Ok(Ticket { request, sigma })
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::bls12381::{
        dkg::feldman_desmedt::deal_anonymous,
        primitives::{sharing::Mode, variant::MinSig},
    };
    use commonware_utils::{N3f1, NZU32};
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    #[test]
    fn derivation_is_deterministic_and_separated() {
        let seed = [1u8; 32];
        let p = Path {
            chi: [2; 32],
            payer: [3; 20],
            mode: MODE_KEY,
            index: 0,
        };
        let a = derive(&seed, &p).unwrap();
        let b = derive(&seed, &p).unwrap();
        assert_eq!(a.kappa, b.kappa);
        assert_eq!(a.r, b.r);
        let c = derive(&seed, &Path { index: 1, ..p }).unwrap();
        assert_ne!(a.kappa, c.kappa);
        let d = derive(
            &seed,
            &Path {
                mode: MODE_SLOT,
                ..p
            },
        )
        .unwrap();
        assert_ne!(a.rho, d.rho);
    }

    #[test]
    fn buy_and_finish() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let (sharing, shares) =
            deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(4));
        let pk = *sharing.public();
        let seed = [9u8; 32];
        let req = request(
            &seed,
            Path {
                chi: [2; 32],
                payer: [3; 20],
                mode: MODE_KEY,
                index: 5,
            },
            None,
        )
        .unwrap();
        let partials: Vec<_> = shares[..3]
            .iter()
            .map(|s| bls::answer(s, &req.request))
            .collect();
        let s = bls::combine(&sharing, &partials).unwrap();
        let ticket = finish(&pk, req, &s).unwrap();
        let pay = ticket.pay();
        let m = pay.message([2; 32], [3; 20], None).unwrap();
        bls::verify(&pk, &m.encode(), &ticket.sigma).unwrap();
        // An answer to another request is refused.
        let other = request(
            &seed,
            Path {
                chi: [2; 32],
                payer: [3; 20],
                mode: MODE_KEY,
                index: 6,
            },
            None,
        )
        .unwrap();
        assert!(finish(&pk, other, &s).is_err());
    }
}
