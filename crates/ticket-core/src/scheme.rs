//! The scheme interface (`docs/spec/02-schemes.md`, section 1).

use crate::bls::BlsError;
use crate::encoding::PointError;

/// How many requests may be open at once under one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Concurrency {
    Bounded(u32),
    Unbounded,
}

/// Why a scheme refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SchemeError {
    #[error("point refused: {0}")]
    Point(#[from] PointError),
    #[error("check failed: {0}")]
    Bls(#[from] BlsError),
    #[error("too many open requests")]
    Concurrency,
}

impl SchemeError {
    /// The name used for this error in `vectors/`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Point(p) => p.code(),
            Self::Bls(b) => b.code(),
            Self::Concurrency => "concurrency",
        }
    }
}

/// A listed scheme: four checks and three constants. Everything else in the
/// format is the same for every scheme.
pub trait Scheme {
    /// The scheme's entry in the list.
    const ID: u8;
    /// How many requests may be open at once under one key.
    const CONCURRENCY: Concurrency;
    /// An upper bound on `verify`'s gas on chain.
    const VERIFY_GAS: u64;
    /// The length of $\sigma$ as a transaction carries it.
    const SIG_BYTES: usize;

    /// The key is well formed: on its curve, in its subgroup, not the identity.
    fn check_key(pk: &[u8]) -> Result<(), SchemeError>;
    /// The request is well formed, and another may be opened when `open`
    /// requests are already open under the key.
    fn check_request(pk: &[u8], request: &[u8], open: u64) -> Result<(), SchemeError>;
    /// The answer is the key's correct response to the request.
    fn check_answer(pk: &[u8], request: &[u8], response: &[u8]) -> Result<(), SchemeError>;
    /// The ticket is the key's signature on $m$.
    fn verify(pk: &[u8], m: &[u8], sigma: &[u8]) -> Result<(), SchemeError>;
}
