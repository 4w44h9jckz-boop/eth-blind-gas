//! Whether a buyer with $q$ tickets makes a $(q+1)$-th more often than the
//! bound of `docs/spec/10-hash-ticket.md`, section 4, allows.
//!
//! At reduced parameters the buyer plays the strongest generic strategy: it
//! picks its $q$ purchase messages so that their indices are distinct in
//! every tree, which makes each set $S_c$ of leaves it holds as large as it
//! can be, $|S_c| = q$, buys them by R1, and then hashes fresh messages. A
//! fresh message gives a new ticket exactly when its index in every tree
//! falls in $S_c$, with probability $\prod_c |S_c| / t = (q/t)^k$ for an
//! ideal digest. Each landing is turned into $\sigma$ and checked.

use crate::fors::{H, Instance, encode_sigma, levels_from_leaves, verify};
use crate::retrieve::r1;
use crate::{N, Params};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use serde_json::{Value, json};
use std::collections::HashMap;

pub const ALPHA: f64 = 0.001;

/// One-sided upper tail of the standard normal.
fn upper_tail(z: f64) -> f64 {
    0.5 * crate::view::erfc(z / std::f64::consts::SQRT_2)
}

struct Trial {
    queries: u64,
    landings: u64,
    verified: u64,
    held: Vec<usize>,
}

fn trial(p: Params, queries: u64, seed: [u8; 32]) -> Trial {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut pp = [0u8; N];
    let mut key_seed = [0u8; 32];
    rng.fill_bytes(&mut pp);
    rng.fill_bytes(&mut key_seed);
    let inst = Instance::new(p, pp, key_seed);
    let leaves = inst.leaf_hashes();
    let levels: Vec<Vec<Vec<H>>> = (0..p.k)
        .map(|c| levels_from_leaves(&p, &inst.pk.pp, c, leaves[c as usize].clone()))
        .collect();
    let pk = inst.pk.encode();

    // The q purchases, with indices distinct in every tree.
    let mut held: Vec<HashMap<u32, H>> = vec![HashMap::new(); p.k as usize];
    let mut bought = 0;
    while bought < p.q {
        let mut m = vec![0u8; 106];
        rng.fill_bytes(&mut m);
        let idx = inst.pk.indices(&m);
        if (0..p.k as usize).any(|c| held[c].contains_key(&idx[c])) {
            continue;
        }
        let mut s = [0u8; 32];
        rng.fill_bytes(&mut s);
        let (got, _, _) = r1(&inst, &leaves, &m, s).expect("an honest purchase succeeds");
        for c in 0..p.k as usize {
            held[c].insert(idx[c], got[c]);
        }
        bought += 1;
    }

    let mut out = Trial {
        queries,
        landings: 0,
        verified: 0,
        held: held.iter().map(HashMap::len).collect(),
    };
    let mut m = vec![0u8; 106];
    for _ in 0..queries {
        rng.fill_bytes(&mut m);
        let idx = inst.pk.indices(&m);
        if (0..p.k as usize).all(|c| held[c].contains_key(&idx[c])) {
            out.landings += 1;
            let ls: Vec<H> = (0..p.k as usize).map(|c| held[c][&idx[c]]).collect();
            let paths: Vec<Vec<H>> = (0..p.k as usize)
                .map(|c| {
                    (0..p.a as usize)
                        .map(|z| levels[c][z][((idx[c] >> z) ^ 1) as usize])
                        .collect()
                })
                .collect();
            if verify(&pk, &m, &encode_sigma(&ls, &paths)) {
                out.verified += 1;
            }
        }
    }
    out
}

/// Runs `trials` buyers, each with a fresh key, `queries` fresh messages each.
pub fn experiment(p: Params, trials: u32, queries: u64, seed: u64) -> Value {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1) as u32;
    let results: Vec<Trial> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads)
            .map(|w| {
                s.spawn(move || {
                    (0..trials)
                        .filter(|i| i % threads == w)
                        .map(|i| {
                            let mut sd = [0u8; 32];
                            sd[..8].copy_from_slice(&seed.to_be_bytes());
                            sd[8..12].copy_from_slice(&i.to_be_bytes());
                            trial(p, queries, sd)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let total: u64 = results.iter().map(|t| t.queries).sum();
    let landings: u64 = results.iter().map(|t| t.landings).sum();
    let verified: u64 = results.iter().map(|t| t.verified).sum();
    let full = results
        .iter()
        .all(|t| t.held.iter().all(|&h| h == p.q as usize));
    let bound = (p.q as f64 / p.t() as f64).powi(p.k as i32);
    let expected = bound * total as f64;
    let sd = (total as f64 * bound * (1.0 - bound)).sqrt();
    let z = (landings as f64 - expected) / sd;
    let p_above = upper_tail(z);
    json!({
        "claim": "a buyer holding q tickets of a key makes another verifying ticket from one digest query with probability at most (q/t)^k",
        "would_show_it_wrong": "at reduced parameters a buyer with q purchases makes q+1 verifying tickets more often than the spec's bound allows",
        "params": {"k": p.k, "a": p.a, "q": p.q, "t": p.t()},
        "strategy": "the buyer picks its q purchase messages so that their indices are distinct in every tree, buys them by R1, then hashes fresh random messages",
        "trials": trials,
        "queries_per_trial": queries,
        "queries": total,
        "every_buyer_held_q_leaves_per_tree": full,
        "bound_per_query": bound,
        "expected_landings_at_the_bound": expected,
        "landings": landings,
        "landings_that_verify": verified,
        "rate": landings as f64 / total as f64,
        "z": z,
        "p_landings_at_least_this_many_at_the_bound": p_above,
        "seed": seed,
        "threshold": format!("one-sided normal approximation to the binomial: p below {ALPHA}, or a landing that does not verify"),
        "shown_wrong": p_above < ALPHA || verified != landings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landings_verify_and_stay_near_the_bound() {
        let v = experiment(Params::new(2, 4, 2), 8, 2000, 7);
        assert_eq!(v["landings"], v["landings_that_verify"]);
        assert!(v["landings"].as_u64().unwrap() > 0);
        assert_eq!(v["shown_wrong"], false);
    }
}
