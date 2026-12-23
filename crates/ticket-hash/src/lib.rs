//! Scheme `0x05`: a blind gas ticket that the payer checks by hashing alone
//! (`docs/spec/10-hash-ticket.md`).
//!
//! A key is one FORS instance: $k$ trees of $t = 2^a$ leaf secrets of $n = 18$
//! bytes, hashed as leanSPHINCS hashes (`4w44h9jckz-boop/lean-sphincs` at
//! `164608f`, `evm/sphincs.py`: keccak256 truncated to 18 bytes, with FIPS
//! 205's compressed address as the tweak). The ticket on a message $m$ is the
//! leaf that $m$'s digest selects in each tree, with its authentication path.
//! The buyer fetches those $k$ leaves by a private retrieval (`retrieve`), so
//! the issuer learns neither $m$ nor the leaves. A key answers at most $q$
//! purchases.
//!
//! Not audited: for the experiment only.

pub mod forge;
pub mod fors;
pub mod ot;
pub mod pool;
pub mod retrieve;
pub mod sylv;
pub mod vectors;
pub mod view;

/// The scheme's entry in `docs/spec/02-schemes.md`.
pub const SCHEME: u8 = 0x05;
/// Bytes of a hash value, as leanSPHINCS.
pub const N: usize = 18;

/// A key's shape: $k$ trees of height $a$, and the budget $q$ of purchases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub k: u32,
    pub a: u32,
    pub q: u32,
}

impl Params {
    pub const fn new(k: u32, a: u32, q: u32) -> Self {
        Self { k, a, q }
    }

    /// Leaves per tree, $t = 2^a$.
    pub const fn t(&self) -> usize {
        1 << self.a
    }

    /// The bytes of $\sigma$: a leaf and $a$ siblings in each tree.
    pub const fn sig_bytes(&self) -> usize {
        self.k as usize * (self.a as usize + 1) * N
    }

    /// The bytes of the table of leaf secrets, which is also the size of the
    /// published leaf hashes.
    pub const fn table_bytes(&self) -> usize {
        self.k as usize * self.t() * N
    }

    /// Keccak-f calls the check makes: a leaf hash and $a$ nodes per tree,
    /// the roots' compression, and the digest.
    pub fn verify_hashes(&self) -> usize {
        self.k as usize * (self.a as usize + 1) + 1 + self.digest_words()
    }

    /// keccak256 outputs the digest needs, for $k a$ bits.
    pub const fn digest_words(&self) -> usize {
        (self.k as usize * self.a as usize).div_ceil(256)
    }

    /// $-\log_2$ of the bound on one digest query landing on leaves the buyer
    /// holds, $(q / t)^k$: $k (a - \log_2 q)$ (`docs/spec/10-hash-ticket.md`,
    /// section 4).
    pub fn security_bits(&self) -> f64 {
        self.k as f64 * (self.a as f64 - (self.q as f64).log2())
    }

    /// The key's encoding: `k (1) || a (1) || q (4) || pp (18) || root (18)`,
    /// 42 bytes, so that $\chi$ commits to the shape and the budget.
    pub const PK_BYTES: usize = 2 + 4 + 2 * N;
}

/// The parameter sets measured in Phase 7: for each budget $q$, $k = 32$ and
/// $k = 16$ with the least $a$ such that $k (a - \log_2 q) \ge 128$.
pub const SETS: [Params; 6] = [
    Params::new(32, 12, 1 << 8),
    Params::new(16, 16, 1 << 8),
    Params::new(32, 14, 1 << 10),
    Params::new(16, 18, 1 << 10),
    Params::new(32, 16, 1 << 12),
    Params::new(16, 20, 1 << 12),
];

/// The parameter sets added in Phase 8 for Sylvanite's batch suite, which
/// takes 31 inputs a request: for each budget $q$, $k = 31$ with the least
/// $a$ such that $31 (a - \log_2 q) \ge 128$.
pub const SETS_K31: [Params; 3] = [
    Params::new(31, 13, 1 << 8),
    Params::new(31, 15, 1 << 10),
    Params::new(31, 17, 1 << 12),
];

/// A set by its name, among Phase 7's and Phase 8's.
pub fn named(s: &str) -> Option<Params> {
    SETS.iter()
        .chain(SETS_K31.iter())
        .find(|p| name(p) == s)
        .copied()
}

/// keccak256.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    ticket_core::keccak256(data)
}

/// A short name for a parameter set, as results files use it.
pub fn name(p: &Params) -> String {
    format!("q{}-k{}-a{}", p.q.trailing_zeros(), p.k, p.a)
}
