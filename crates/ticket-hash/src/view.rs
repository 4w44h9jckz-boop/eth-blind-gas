//! What the issuer sees, and whether it can tell two buyers apart.
//!
//! The family of tests is Phase 1's (`crates/ticket-vectors`): two-sided
//! tests of the proportion of ones in chosen bits, and two-sample
//! Kolmogorov-Smirnov tests on chosen values, judged together by Bonferroni
//! at $\alpha = 0.001$.

use crate::retrieve::{Layout, buyer_ots};
use crate::{N, Params, fors::Instance};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use serde_json::{Value, json};
use ticket_read::pir;

pub const ALPHA: f64 = 0.001;

pub fn erfc(x: f64) -> f64 {
    // Numerical Recipes' erfcc: fractional error below 1.2e-7.
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.5 * z);
    let r = t
        * (-z * z - 1.26551223
            + t * (1.00002368
                + t * (0.37409196
                    + t * (0.09678418
                        + t * (-0.18628806
                            + t * (0.27886807
                                + t * (-1.13520398
                                    + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277)))))))))
            .exp();
    if x >= 0.0 { r } else { 2.0 - r }
}

fn q_ks(lambda: f64) -> f64 {
    let mut sum = 0.0;
    let mut sign = 1.0;
    for j in 1..=100 {
        let term = sign * (-2.0 * (j as f64).powi(2) * lambda * lambda).exp();
        sum += term;
        if term.abs() < 1e-12 {
            break;
        }
        sign = -sign;
    }
    (2.0 * sum).clamp(0.0, 1.0)
}

/// Two-sample Kolmogorov-Smirnov p-value.
pub fn ks(mut a: Vec<u64>, mut b: Vec<u64>) -> f64 {
    a.sort_unstable();
    b.sort_unstable();
    let (n1, n2) = (a.len() as f64, b.len() as f64);
    let (mut i, mut j, mut d) = (0usize, 0usize, 0f64);
    while i < a.len() && j < b.len() {
        let v = a[i].min(b[j]);
        while i < a.len() && a[i] == v {
            i += 1;
        }
        while j < b.len() && b[j] == v {
            j += 1;
        }
        d = d.max((i as f64 / n1 - j as f64 / n2).abs());
    }
    let en = (n1 * n2 / (n1 + n2)).sqrt();
    q_ks((en + 0.12 + 0.11 / en) * d)
}

/// Two-sided p-value for a difference in the proportion of ones.
pub fn proportion(ones_a: u64, ones_b: u64, n: u64) -> f64 {
    let (pa, pb) = (ones_a as f64 / n as f64, ones_b as f64 / n as f64);
    let p = (ones_a + ones_b) as f64 / (2 * n) as f64;
    let se = (p * (1.0 - p) * 2.0 / n as f64).sqrt();
    if se == 0.0 {
        return if ones_a == ones_b { 1.0 } else { 0.0 };
    }
    erfc(((pa - pb) / se).abs() / std::f64::consts::SQRT_2)
}

/// One session's view: the OT messages and one PIR query per tree.
type Session = (Vec<u8>, Vec<Vec<u32>>);

/// One session's view under R2: the OT messages and the PIR queries. With
/// `leak`, the queries go without SimplePIR's mask $A s + e$: a negative
/// control, which the family must tell apart.
fn session(
    inst: &Instance,
    layout: Layout,
    a: &[u32],
    m: &[u8],
    leak: bool,
    rng: &mut ChaCha20Rng,
) -> Session {
    let p = inst.pk.params;
    let idx = inst.pk.indices(m);
    let mut sid = [0u8; 32];
    rng.fill_bytes(&mut sid);
    let (_, ot) = buyer_ots(&p, &sid, &idx, rng);
    let queries = (0..p.k)
        .map(|c| {
            let (col, _) = layout.place(c as usize * p.t() + idx[c as usize] as usize);
            let mut qs = [0u8; 32];
            rng.fill_bytes(&mut qs);
            if leak {
                let mut q = vec![0u32; layout.cols];
                q[col] = pir::DELTA;
                return q;
            }
            pir::query(a, layout.cols, col, qs).1
        })
        .collect();
    (ot, queries)
}

/// 12-bit coefficient `j` of the string at `at` in an OT message.
fn coeff(msg: &[u8], at: usize, j: usize) -> u64 {
    let b = &msg[at + 3 * (j / 2)..];
    (if j.is_multiple_of(2) {
        b[0] as u16 | ((b[1] as u16 & 0x0f) << 8)
    } else {
        (b[1] as u16 >> 4) | ((b[2] as u16) << 4)
    }) as u64
}

/// The issuer's view of R2 for two fixed messages whose indices differ in
/// every tree, `n` sessions each.
pub fn issuer_view(params: Params, n: usize, seed: u64, leak: bool) -> Value {
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&seed.to_be_bytes());
    let mut rng = ChaCha20Rng::from_seed(s);
    let inst = Instance::new(params, [0x11; N], [0x22; 32]);
    let p = inst.pk.params;
    // Two messages whose indices differ in every tree and in every bit of the
    // first tree's index.
    let m0 = vec![0u8; 106];
    let i0 = inst.pk.indices(&m0);
    let mut m1 = vec![0u8; 106];
    let mut tries = 0u64;
    loop {
        m1[..8].copy_from_slice(&tries.to_be_bytes());
        let i1 = inst.pk.indices(&m1);
        if i1.iter().zip(&i0).all(|(x, y)| x != y) && (i1[0] ^ i0[0]) == (1 << p.a) - 1 {
            break;
        }
        tries += 1;
    }
    let i1 = inst.pk.indices(&m1);
    let layout = Layout::best(p.k as usize * p.t(), p.k as usize, 1.0);
    let a = pir::matrix_a(&crate::keccak256(b"ETH_BLIND_GAS_FORS_PIR_A"), layout.cols);
    let views: [Vec<Session>; 2] = [
        (0..n)
            .map(|_| session(&inst, layout, &a, &m0, leak, &mut rng))
            .collect(),
        (0..n)
            .map(|_| session(&inst, layout, &a, &m1, leak, &mut rng))
            .collect(),
    ];
    let lengths: Vec<usize> = views
        .iter()
        .flat_map(|v| {
            v.iter()
                .map(|(o, q)| o.len() + 4 * q.iter().map(Vec::len).sum::<usize>())
        })
        .collect();
    let same_length = lengths.iter().all(|&l| l == lengths[0]);

    let mut ps: Vec<f64> = Vec::new();
    let mut named = serde_json::Map::new();
    let t_off = 32;
    let r1_off = 32 + crate::ot::T_BYTES;
    // Per transfer for tree 0, where the choices differ in every bit: the
    // low bit of the first eight coefficients of r_0 and of r_1, and a KS
    // test on the first coefficient of each.
    let mut min_ot_bits: f64 = 1.0;
    let mut min_ot_ks: f64 = 1.0;
    for b in 0..p.a as usize {
        let at = b * crate::ot::RECEIVER_BYTES;
        for off in [t_off, r1_off] {
            for j in 0..8 {
                let ones = |v: &Vec<Session>| {
                    v.iter()
                        .map(|(o, _)| coeff(o, at + off, j) & 1)
                        .sum::<u64>()
                };
                let pv = proportion(ones(&views[0]), ones(&views[1]), n as u64);
                min_ot_bits = min_ot_bits.min(pv);
                ps.push(pv);
            }
            let vals = |v: &Vec<Session>| {
                v.iter()
                    .map(|(o, _)| coeff(o, at + off, 0))
                    .collect::<Vec<u64>>()
            };
            let pv = ks(vals(&views[0]), vals(&views[1]));
            min_ot_ks = min_ot_ks.min(pv);
            ps.push(pv);
        }
    }
    named.insert("min_p_ot_low_bits_tree0".into(), json!(min_ot_bits));
    named.insert(
        "min_p_ot_ks_first_coefficient_tree0".into(),
        json!(min_ot_ks),
    );
    // Per PIR query: for the two columns the classes select in that tree,
    // bits 24 and 31 of the word, where the selection adds 2^24, and a KS
    // test on the word's top byte.
    let mut min_q: f64 = 1.0;
    for c in 0..p.k as usize {
        let cols = [
            layout.place(c * p.t() + i0[c] as usize).0,
            layout.place(c * p.t() + i1[c] as usize).0,
        ];
        for col in cols {
            for bitpos in [24u32, 31] {
                let ones = |v: &Vec<Session>| {
                    v.iter()
                        .map(|(_, q)| ((q[c][col] >> bitpos) & 1) as u64)
                        .sum::<u64>()
                };
                let pv = proportion(ones(&views[0]), ones(&views[1]), n as u64);
                min_q = min_q.min(pv);
                ps.push(pv);
            }
            let vals = |v: &Vec<Session>| {
                v.iter()
                    .map(|(_, q)| (q[c][col] >> 24) as u64)
                    .collect::<Vec<u64>>()
            };
            let pv = ks(vals(&views[0]), vals(&views[1]));
            min_q = min_q.min(pv);
            ps.push(pv);
        }
    }
    named.insert("min_p_pir_selected_columns".into(), json!(min_q));
    let min = ps.iter().cloned().fold(1.0, f64::min);
    let size = ps.len();
    json!({
        "claim": "the issuer's view of a session does not depend on the message or on the leaves chosen",
        "would_show_it_wrong": "the issuer's view of a session depends on the message or on the leaves chosen",
        "retrieval": "R2: the buyer's oblivious transfer messages and SimplePIR queries, which include everything R1's buyer sends",
        "negative_control": if leak { "yes: the queries are sent without SimplePIR's mask, and the family must tell them apart" } else { "no" },
        "params": {"k": p.k, "a": p.a, "q": p.q},
        "layout": {"rows": layout.rows, "cols": layout.cols, "per_col": layout.per_col},
        "sessions_per_message": n,
        "seed": seed,
        "messages": "two fixed messages whose indices differ in every tree and in every bit of tree 0's index",
        "same_length": same_length,
        "family_size": size,
        "statistics": Value::Object(named),
        "smallest_p": min,
        "bonferroni_p": (min * size as f64).min(1.0),
        "threshold": format!("the smallest p-value times the family size below {ALPHA} (Bonferroni), the family of Phase 1"),
        "told_apart": !same_length || min * (size as f64) < ALPHA,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_family_tells_apart_unmasked_queries() {
        let v = issuer_view(Params::new(2, 4, 2), 200, 3, true);
        assert_eq!(v["told_apart"], true);
    }

    #[test]
    fn the_family_does_not_tell_apart_r2() {
        let v = issuer_view(Params::new(2, 4, 2), 200, 3, false);
        assert_eq!(v["told_apart"], false);
        assert_eq!(v["same_length"], true);
    }
}
