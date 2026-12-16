//! Single-server private information retrieval in the style of SimplePIR:
//! Henzinger, Hong, Corrigan-Gibbs, Meiklejohn and Vaikuntanathan, "One
//! Server for the Price of Two: Simple and Fast Single-Server Private
//! Information Retrieval", USENIX Security 2023. Written here from the
//! paper's description, with its LWE parameters: dimension $n = 1024$,
//! modulus $q = 2^{32}$, and error of width $\sigma = 6.4$, here a rounded
//! continuous Gaussian. Not audited: for the experiment only.
//!
//! The database is a matrix $D$ of bytes, `rows` by `cols`, entries taken as
//! integers modulo $p = 256$ centred on zero. The client reads one column.
//! - The public matrix $A \in \mathbb{Z}_q^{\mathrm{cols} \times n}$ is
//!   expanded from a seed, and the server publishes the hint $H = D A$ once.
//! - The query for column $c$ is $\mathrm{qu} = A s + e + \Delta u_c$, with
//!   $s$ secret, $e$ the error, $\Delta = q / p$ and $u_c$ the unit vector.
//!   Under LWE it looks uniform, so the server learns nothing about $c$.
//! - The answer is $D \cdot \mathrm{qu}$; the client subtracts $H s$, leaving
//!   $\Delta D u_c + D e$, and rounds away $D e$.

use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

/// The LWE dimension.
pub const N: usize = 1024;
/// $\Delta = q / p$, with $q = 2^{32}$ and $p = 256$.
pub const DELTA: u32 = 1 << 24;
/// The error's width.
pub const SIGMA: f64 = 6.4;

/// A database of bytes, row-major.
#[derive(Clone, Debug)]
pub struct Db {
    pub rows: usize,
    pub cols: usize,
    pub data: Vec<u8>,
}

impl Db {
    pub fn get(&self, r: usize, c: usize) -> u8 {
        self.data[r * self.cols + c]
    }

    /// One column, top to bottom.
    pub fn column(&self, c: usize) -> Vec<u8> {
        (0..self.rows).map(|r| self.get(r, c)).collect()
    }
}

/// A byte as an integer modulo $p$ centred on zero, in $\mathbb{Z}_q$.
fn centred(v: u8) -> u32 {
    (v as i32 - 128) as u32
}

/// The public matrix $A$, `cols` by $n$, row-major, from a 32-byte seed.
pub fn matrix_a(seed: &[u8; 32], cols: usize) -> Vec<u32> {
    let mut rng = ChaCha20Rng::from_seed(*seed);
    (0..cols * N).map(|_| rng.next_u32()).collect()
}

/// The hint $H = D A$, `rows` by $n$, row-major.
pub fn hint(db: &Db, a: &[u32]) -> Vec<u32> {
    let mut h = vec![0u32; db.rows * N];
    for r in 0..db.rows {
        let row = &mut h[r * N..(r + 1) * N];
        for c in 0..db.cols {
            let d = centred(db.get(r, c));
            let ac = &a[c * N..(c + 1) * N];
            for k in 0..N {
                row[k] = row[k].wrapping_add(d.wrapping_mul(ac[k]));
            }
        }
    }
    h
}

/// A draw from the rounded Gaussian of width [`SIGMA`], as an element of
/// $\mathbb{Z}_q$.
fn error(rng: &mut ChaCha20Rng) -> u32 {
    let u1 = ((rng.next_u64() >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
    let u2 = (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64;
    let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    ((SIGMA * z).round() as i32) as u32
}

/// The client's secret for one query.
pub struct Secret {
    pub s: Vec<u32>,
}

/// A query for column `col`, and the secret that decodes its answer. `seed`
/// must be secret and used once.
pub fn query(a: &[u32], cols: usize, col: usize, seed: [u8; 32]) -> (Secret, Vec<u32>) {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let s: Vec<u32> = (0..N).map(|_| rng.next_u32()).collect();
    let q = (0..cols)
        .map(|j| {
            let aj = &a[j * N..(j + 1) * N];
            let mut x = dot(aj, &s);
            x = x.wrapping_add(error(&mut rng));
            if j == col {
                x = x.wrapping_add(DELTA);
            }
            x
        })
        .collect();
    (Secret { s }, q)
}

/// The server's answer, $D \cdot \mathrm{qu}$: one word per row.
pub fn answer(db: &Db, q: &[u32]) -> Vec<u32> {
    (0..db.rows)
        .map(|r| {
            q.iter()
                .enumerate()
                .take(db.cols)
                .fold(0u32, |x, (c, &qc)| {
                    x.wrapping_add(centred(db.get(r, c)).wrapping_mul(qc))
                })
        })
        .collect()
}

/// Decodes the answer into the column's bytes.
pub fn recover(hint: &[u32], secret: &Secret, ans: &[u32]) -> Vec<u8> {
    ans.iter()
        .enumerate()
        .map(|(r, &x)| {
            let hr = &hint[r * N..(r + 1) * N];
            let hs = dot(hr, &secret.s);
            let d = x.wrapping_sub(hs);
            let v = (d.wrapping_add(DELTA / 2) >> 24) as u8;
            v.wrapping_add(128)
        })
        .collect()
}

/// The inner product of two vectors of words, modulo $2^{32}$.
fn dot(a: &[u32], b: &[u32]) -> u32 {
    a.iter()
        .zip(b)
        .fold(0u32, |x, (&ai, &bi)| x.wrapping_add(ai.wrapping_mul(bi)))
}

/// Words as little-endian bytes, for the wire.
pub fn to_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

pub fn from_bytes(b: &[u8]) -> Option<Vec<u32>> {
    if !b.len().is_multiple_of(4) {
        return None;
    }
    Some(
        b.chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().expect("4 bytes")))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_each_column_back() {
        let (rows, cols) = (40, 9);
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let db = Db {
            rows,
            cols,
            data: (0..rows * cols).map(|_| rng.next_u32() as u8).collect(),
        };
        let a = matrix_a(&[3; 32], cols);
        let h = hint(&db, &a);
        for c in 0..cols {
            let (secret, q) = query(&a, cols, c, [c as u8 + 10; 32]);
            assert_eq!(recover(&h, &secret, &answer(&db, &q)), db.column(c));
        }
    }

    #[test]
    fn errors_have_the_width() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let xs: Vec<f64> = (0..100_000)
            .map(|_| error(&mut rng) as i32 as f64)
            .collect();
        let mean = xs.iter().sum::<f64>() / xs.len() as f64;
        let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / xs.len() as f64;
        assert!(mean.abs() < 0.1, "mean {mean}");
        // A rounded Gaussian's variance is about sigma^2 + 1/12.
        assert!((var.sqrt() - SIGMA).abs() < 0.1, "width {}", var.sqrt());
    }
}
