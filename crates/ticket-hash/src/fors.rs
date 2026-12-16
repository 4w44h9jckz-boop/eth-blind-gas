//! The FORS instance that is a `0x05` key, its digest, and its check.
//!
//! The hashing follows leanSPHINCS (`4w44h9jckz-boop/lean-sphincs` at
//! `164608f`, `evm/sphincs.py`, MIT or Apache-2.0), with the instance at
//! layer 0, tree 0, key pair 0, since there is no hypertree:
//! - `th(pp, adrs, x) = keccak256(pp || adrs || x)[..18]`;
//! - the secrets of tree $c$ are one SHAKE256 output,
//!   `shake256(pp || adrs(FORS_PRF, 0, c << a) || seed)`, cut in 18 bytes;
//! - node $i$ at height $z$ of tree $c$ is hashed at
//!   `adrs(FORS_TREE, z, (c << (a - z)) + i)`;
//! - the $k$ roots are compressed at `adrs(FORS_ROOTS)`.
//!
//! The digest is this scheme's own (`docs/spec/10-hash-ticket.md`,
//! section 2): `d_j = keccak256(TAG || keccak256(pk) || be32(j) || m)` for
//! $j = 0, 1, \dots$, read as one big-endian bit string; index $c$ is bits
//! $c a$ to $(c + 1) a$.

use crate::{N, Params, keccak256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Keccak256, Shake256};

/// FIPS 205's address types used here, as leanSPHINCS numbers them.
pub const FORS_TREE: u8 = 3;
pub const FORS_ROOTS: u8 = 4;
pub const FORS_PRF: u8 = 6;

/// The digest's domain tag.
pub const TAG: &[u8] = b"ETH_BLIND_GAS_FORS_V1";

/// A hash value.
pub type H = [u8; N];

/// The 22-byte compressed address, at layer 0, tree 0, key pair 0.
pub fn adrs(typ: u8, word2: u32, word3: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[9] = typ;
    a[14..18].copy_from_slice(&word2.to_be_bytes());
    a[18..22].copy_from_slice(&word3.to_be_bytes());
    a
}

/// The tweakable hash.
pub fn th(pp: &H, address: &[u8; 22], x: &[u8]) -> H {
    let mut h = Keccak256::new();
    Digest::update(&mut h, pp);
    Digest::update(&mut h, address);
    Digest::update(&mut h, x);
    let d = h.finalize();
    d[..N].try_into().unwrap()
}

fn node_address(p: &Params, c: u32, z: u32, i: u32) -> [u8; 22] {
    adrs(FORS_TREE, z, (c << (p.a - z)) + i)
}

/// The public key, as `pk` bytes carry it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub params: Params,
    pub pp: H,
    pub root: H,
}

impl PublicKey {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Params::PK_BYTES);
        out.push(self.params.k as u8);
        out.push(self.params.a as u8);
        out.extend_from_slice(&self.params.q.to_be_bytes());
        out.extend_from_slice(&self.pp);
        out.extend_from_slice(&self.root);
        out
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != Params::PK_BYTES {
            return None;
        }
        let params = Params::new(
            b[0] as u32,
            b[1] as u32,
            u32::from_be_bytes(b[2..6].try_into().ok()?),
        );
        if params.k == 0 || params.k > 64 || params.a == 0 || params.a > 24 || params.q == 0 {
            return None;
        }
        Some(Self {
            params,
            pp: b[6..6 + N].try_into().ok()?,
            root: b[6 + N..].try_into().ok()?,
        })
    }

    /// The $k$ leaf indices that $m$ selects.
    pub fn indices(&self, m: &[u8]) -> Vec<u32> {
        indices(&self.params, &keccak256(&self.encode()), m)
    }
}

/// The digest of $m$ under a key whose encoding hashes to `pk_hash`.
pub fn indices(p: &Params, pk_hash: &[u8; 32], m: &[u8]) -> Vec<u32> {
    let mut bits = Vec::with_capacity(32 * p.digest_words());
    for j in 0..p.digest_words() as u32 {
        let mut h = Keccak256::new();
        Digest::update(&mut h, TAG);
        Digest::update(&mut h, pk_hash);
        Digest::update(&mut h, j.to_be_bytes());
        Digest::update(&mut h, m);
        bits.extend_from_slice(&h.finalize());
    }
    (0..p.k as usize)
        .map(|c| {
            let mut v = 0u32;
            for b in 0..p.a as usize {
                let at = c * p.a as usize + b;
                v = (v << 1) | ((bits[at / 8] >> (7 - at % 8)) & 1) as u32;
            }
            v
        })
        .collect()
}

/// One tree: its secrets and every level of hashes, leaves first.
pub struct Tree {
    pub secrets: Vec<H>,
    pub levels: Vec<Vec<H>>,
}

impl Tree {
    pub fn root(&self) -> H {
        self.levels.last().unwrap()[0]
    }

    /// The siblings of leaf `i`, bottom up.
    pub fn path(&self, i: u32) -> Vec<H> {
        (0..self.levels.len() - 1)
            .map(|z| self.levels[z][((i >> z) ^ 1) as usize])
            .collect()
    }
}

/// The secrets of tree `c`.
pub fn secrets(p: &Params, pp: &H, seed: &[u8; 32], c: u32) -> Vec<H> {
    let mut x = Shake256::default();
    x.update(pp);
    x.update(&adrs(FORS_PRF, 0, c << p.a));
    x.update(seed);
    let mut r = x.finalize_xof();
    let mut out = vec![[0u8; N]; p.t()];
    for s in out.iter_mut() {
        r.read(s);
    }
    out
}

/// The leaf hash of secret `x` at leaf `i` of tree `c`.
pub fn leaf_hash(p: &Params, pp: &H, c: u32, i: u32, x: &H) -> H {
    th(pp, &node_address(p, c, 0, i), x)
}

/// A tree's levels from its leaf hashes: what a buyer does with the
/// published leaf hashes to build its own paths.
pub fn levels_from_leaves(p: &Params, pp: &H, c: u32, leaves: Vec<H>) -> Vec<Vec<H>> {
    let mut levels = vec![leaves];
    for z in 1..=p.a {
        let low = &levels[z as usize - 1];
        let mut up = Vec::with_capacity(low.len() / 2);
        let mut buf = [0u8; 2 * N];
        for i in 0..low.len() / 2 {
            buf[..N].copy_from_slice(&low[2 * i]);
            buf[N..].copy_from_slice(&low[2 * i + 1]);
            up.push(th(pp, &node_address(p, c, z, i as u32), &buf));
        }
        levels.push(up);
    }
    levels
}

/// Builds tree `c` from the seed.
pub fn tree(p: &Params, pp: &H, seed: &[u8; 32], c: u32) -> Tree {
    let secrets = secrets(p, pp, seed, c);
    let leaves = secrets
        .iter()
        .enumerate()
        .map(|(i, x)| leaf_hash(p, pp, c, i as u32, x))
        .collect();
    Tree {
        secrets,
        levels: levels_from_leaves(p, pp, c, leaves),
    }
}

/// Compresses the $k$ roots into the key's root.
pub fn compress(pp: &H, roots: &[H]) -> H {
    th(pp, &adrs(FORS_ROOTS, 0, 0), &roots.concat())
}

/// A key: the issuer's whole instance.
pub struct Instance {
    pub pk: PublicKey,
    pub seed: [u8; 32],
    pub trees: Vec<Tree>,
}

impl Instance {
    /// Builds every tree, one thread per tree at a time.
    pub fn new(params: Params, pp: H, seed: [u8; 32]) -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let mut trees: Vec<Option<Tree>> = (0..params.k).map(|_| None).collect();
        std::thread::scope(|s| {
            for (w, chunk) in trees
                .chunks_mut((params.k as usize).div_ceil(threads))
                .enumerate()
            {
                let start = w * (params.k as usize).div_ceil(threads);
                let pp = &pp;
                let seed = &seed;
                s.spawn(move || {
                    for (j, t) in chunk.iter_mut().enumerate() {
                        *t = Some(tree(&params, pp, seed, (start + j) as u32));
                    }
                });
            }
        });
        let trees: Vec<Tree> = trees.into_iter().map(Option::unwrap).collect();
        let roots: Vec<H> = trees.iter().map(Tree::root).collect();
        let root = compress(&pp, &roots);
        Self {
            pk: PublicKey { params, pp, root },
            seed,
            trees,
        }
    }

    /// The published leaf hashes, tree by tree.
    pub fn leaf_hashes(&self) -> Vec<Vec<H>> {
        self.trees.iter().map(|t| t.levels[0].clone()).collect()
    }

    /// The honest signer, for vectors and tests: it opens the leaves itself.
    pub fn sign(&self, m: &[u8]) -> Vec<u8> {
        let idx = self.pk.indices(m);
        let leaves: Vec<H> = idx
            .iter()
            .enumerate()
            .map(|(c, &i)| self.trees[c].secrets[i as usize])
            .collect();
        let paths: Vec<Vec<H>> = idx
            .iter()
            .enumerate()
            .map(|(c, &i)| self.trees[c].path(i))
            .collect();
        encode_sigma(&leaves, &paths)
    }
}

/// $\sigma$: for each tree, the leaf then its $a$ siblings bottom up.
pub fn encode_sigma(leaves: &[H], paths: &[Vec<H>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (x, path) in leaves.iter().zip(paths) {
        out.extend_from_slice(x);
        for s in path {
            out.extend_from_slice(s);
        }
    }
    out
}

/// The roots that $\sigma$ yields for $m$'s indices.
pub fn roots_from_sigma(pk: &PublicKey, idx: &[u32], sigma: &[u8]) -> Option<Vec<H>> {
    let p = &pk.params;
    if sigma.len() != p.sig_bytes() || idx.len() != p.k as usize {
        return None;
    }
    let per = (p.a as usize + 1) * N;
    let mut roots = Vec::with_capacity(p.k as usize);
    let mut buf = [0u8; 2 * N];
    for (c, &i) in idx.iter().enumerate() {
        let open = &sigma[c * per..(c + 1) * per];
        let x: H = open[..N].try_into().unwrap();
        let mut v = leaf_hash(p, &pk.pp, c as u32, i, &x);
        for z in 1..=p.a {
            let sib = &open[z as usize * N..(z as usize + 1) * N];
            if (i >> (z - 1)) & 1 == 0 {
                buf[..N].copy_from_slice(&v);
                buf[N..].copy_from_slice(sib);
            } else {
                buf[..N].copy_from_slice(sib);
                buf[N..].copy_from_slice(&v);
            }
            v = th(&pk.pp, &node_address(p, c as u32, z, i >> z), &buf);
        }
        roots.push(v);
    }
    Some(roots)
}

/// The check a payer makes: $\sigma$ yields the key's root for $m$.
pub fn verify(pk_bytes: &[u8], m: &[u8], sigma: &[u8]) -> bool {
    let Some(pk) = PublicKey::decode(pk_bytes) else {
        return false;
    };
    let idx = indices(&pk.params, &keccak256(pk_bytes), m);
    match roots_from_sigma(&pk, &idx, sigma) {
        Some(roots) => compress(&pk.pp, &roots) == pk.root,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> Instance {
        Instance::new(Params::new(4, 5, 2), [7u8; N], [9u8; 32])
    }

    #[test]
    fn signs_and_verifies() {
        let inst = small();
        let pk = inst.pk.encode();
        for j in 0..20u8 {
            let m = [j; 106];
            let s = inst.sign(&m);
            assert!(verify(&pk, &m, &s));
            assert!(!verify(&pk, &[j ^ 1; 106], &s));
        }
    }

    #[test]
    fn refuses_a_changed_leaf_or_path() {
        let inst = small();
        let pk = inst.pk.encode();
        let m = [3u8; 106];
        let s = inst.sign(&m);
        for at in [0, N, s.len() - 1] {
            let mut bad = s.clone();
            bad[at] ^= 1;
            assert!(!verify(&pk, &m, &bad));
        }
        assert!(!verify(&pk, &m, &s[1..]));
    }

    #[test]
    fn buyer_paths_match_issuer_paths() {
        let inst = small();
        let p = inst.pk.params;
        for (c, t) in inst.trees.iter().enumerate() {
            let rebuilt = levels_from_leaves(&p, &inst.pk.pp, c as u32, t.levels[0].clone());
            assert_eq!(rebuilt, t.levels);
        }
    }

    #[test]
    fn the_sets_meet_128_bits() {
        for p in crate::SETS {
            assert!(p.security_bits() >= 128.0, "{p:?}");
        }
    }
}
