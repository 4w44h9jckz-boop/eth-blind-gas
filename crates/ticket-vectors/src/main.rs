//! `ticket-vectors write DIR` writes the vector files into DIR.
//! `ticket-vectors check DIR` fails if any file in DIR differs from what
//! would be written.
//! `ticket-vectors uniformity N SEED` and `ticket-vectors over-issuance`
//! run Phase 1's measurements and print JSON (the plan's Phase 1, "Would
//! show it wrong": `PLAN.md` on the branch `plan`).

use serde_json::json;
use std::{env, fs, path::Path, process::exit};
use ticket_core::{G1, bls, encoding::encode_g1};
use ticket_issuer::{CountingIssuer, IssueError, Issuer, PurchaseBook, dkg};
use ticket_vectors::{all, random_scalar, render, rng};

/// The threshold, fixed before the measurement was first run: the requests
/// for two messages are "told apart" if the smallest p-value in the family,
/// times the family's size (Bonferroni), is below this.
const ALPHA: f64 = 0.001;

/// An issuer's rule: (issuer, request number, request) to its answer.
type Answer<'a> = dyn FnMut(
        usize,
        usize,
        &G1,
    ) -> Result<ticket_core::PartialSignature<ticket_core::MinSig>, IssueError>
    + 'a;

fn erfc(x: f64) -> f64 {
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

/// The Kolmogorov distribution's tail, $Q_{KS}(\lambda)$.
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
fn ks(mut a: Vec<u64>, mut b: Vec<u64>) -> f64 {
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
fn proportion(ones_a: u64, ones_b: u64, n: u64) -> f64 {
    let (pa, pb) = (ones_a as f64 / n as f64, ones_b as f64 / n as f64);
    let p = (ones_a + ones_b) as f64 / (2 * n) as f64;
    let se = (p * (1.0 - p) * 2.0 / n as f64).sqrt();
    if se == 0.0 {
        return if ones_a == ones_b { 1.0 } else { 0.0 };
    }
    erfc(((pa - pb) / se).abs() / std::f64::consts::SQRT_2)
}

/// Runs the family of tests on two samples of requests. Returns the
/// smallest p-value, the family's size, and the named statistics.
fn family(a: &[[u8; 128]], b: &[[u8; 128]]) -> (f64, usize, serde_json::Value) {
    let n = a.len() as u64;
    let bit = |p: &[u8; 128], k: usize| -> u64 {
        // Bit k of x, counted from the least significant; x is bytes 16..64.
        let byte = 63 - k / 8;
        ((p[byte] >> (k % 8)) & 1) as u64
    };
    let mut ps = Vec::new();
    for k in 0..381 {
        let oa: u64 = a.iter().map(|p| bit(p, k)).sum();
        let ob: u64 = b.iter().map(|p| bit(p, k)).sum();
        ps.push(proportion(oa, ob, n));
    }
    let y_odd = |p: &[u8; 128]| (p[127] & 1) as u64;
    let p_y = proportion(a.iter().map(y_odd).sum(), b.iter().map(y_odd).sum(), n);
    ps.push(p_y);
    let top = |p: &[u8; 128]| u64::from_be_bytes(p[16..24].try_into().unwrap());
    let low = |p: &[u8; 128]| u64::from_be_bytes(p[56..64].try_into().unwrap());
    let p_top = ks(a.iter().map(top).collect(), b.iter().map(top).collect());
    let p_low = ks(a.iter().map(low).collect(), b.iter().map(low).collect());
    ps.push(p_top);
    ps.push(p_low);
    let min_bits = ps[..381].iter().cloned().fold(1.0, f64::min);
    let min = ps.iter().cloned().fold(1.0, f64::min);
    (
        min,
        ps.len(),
        json!({
            "min_p_over_381_bits_of_x": min_bits,
            "p_parity_of_y": p_y,
            "p_ks_top_64_bits_of_x": p_top,
            "p_ks_low_64_bits_of_x": p_low,
        }),
    )
}

fn uniformity(n: usize, seed: u64) -> serde_json::Value {
    let m0 = vec![0u8; 106];
    let m1 = vec![0xffu8; 106];
    let mut r = rng(seed);
    let sample = |m: &[u8], r: &mut rand_chacha::ChaCha20Rng| -> Vec<[u8; 128]> {
        (0..n)
            .map(|_| encode_g1(&bls::blind(m, &random_scalar(r)).unwrap()))
            .collect()
    };
    let a = sample(&m0, &mut r);
    let b = sample(&m1, &mut r);
    let (min, size, stats) = family(&a, &b);
    // A control the family must tell apart: blinding factors drawn from
    // 1..=16 only, so the requests for each message take 16 values.
    let small = |m: &[u8]| -> Vec<[u8; 128]> {
        let h = bls::hash(m);
        (0..n)
            .map(|i| encode_g1(&(h * &ticket_core::Scalar::from_u64(1 + (i % 16) as u64))))
            .collect()
    };
    let (cmin, csize, cstats) = family(&small(&m0), &small(&m1));
    json!({
        "claim": "a request does not depend on the message inside it",
        "would_show_it_wrong": "a statistical test on requests for two fixed messages tells them apart",
        "threshold": format!("the smallest p-value times the family size below {ALPHA} (Bonferroni)"),
        "messages": [ticket_vectors::h(&m0), ticket_vectors::h(&m1)],
        "requests_per_message": n,
        "seed": seed,
        "family_size": size,
        "statistics": stats,
        "smallest_p": min,
        "bonferroni_p": (min * size as f64).min(1.0),
        "told_apart": min * (size as f64) < ALPHA,
        "control": {
            "what": "blinding factors in 1..=16 only, which the family must tell apart",
            "statistics": cstats,
            "bonferroni_p": (cmin * csize as f64).min(1.0),
            "told_apart": cmin * (csize as f64) < ALPHA,
        },
    })
}

/// Issuer `j` of request `k`'s quorum: a window of `t` issuers starting at
/// `k * t`, so every issuer serves equally often.
fn window(k: usize, n: usize, t: usize) -> Vec<usize> {
    (0..t).map(|j| (k * t + j) % n).collect()
}

fn over_issuance() -> serde_json::Value {
    let chi = [0xc1u8; 32];
    let buyer = [0xbbu8; 20];
    let mut runs = Vec::new();
    for (n, paid, seed) in [(4u32, 3u64, 1u64), (7, 5, 2), (10, 7, 3), (4, 30, 4)] {
        let (sharing, shares) = dkg::run(n, 0, seed).unwrap();
        let t = sharing.required() as usize;
        let pk = *sharing.public();
        let tries = (n as u64 * paid) as usize;
        let mut r = rng(100 + seed);
        let requests: Vec<(Vec<u8>, ticket_core::Scalar, G1)> = (0..tries)
            .map(|k| {
                let m = [vec![k as u8; 74], vec![0; 32]].concat();
                let s = random_scalar(&mut r);
                let b = bls::blind(&m, &s).unwrap();
                (m, s, b)
            })
            .collect();
        let count = |answer: &mut Answer| -> u64 {
            let mut got = 0;
            for (k, (m, s, b)) in requests.iter().enumerate() {
                let partials: Vec<_> = window(k, n as usize, t)
                    .into_iter()
                    .filter_map(|i| answer(i, k, b).ok())
                    .collect();
                if partials.len() < t {
                    continue;
                }
                let resp = bls::combine(&sharing, &partials).unwrap();
                let sigma = bls::unblind(&resp, s).unwrap();
                if bls::verify(&pk, m, &sigma).is_ok() {
                    got += 1;
                }
            }
            got
        };
        let mut counting: Vec<CountingIssuer> =
            shares.iter().cloned().map(CountingIssuer::new).collect();
        let by_count = count(&mut |i, _, b| counting[i].answer(buyer, paid, b));
        let mut book = PurchaseBook::default();
        let ids: Vec<u64> = requests[..paid as usize]
            .iter()
            .map(|(_, _, b)| book.record(chi, buyer, encode_g1(b)))
            .collect();
        let mut recording: Vec<Issuer> = shares
            .iter()
            .cloned()
            .map(|s| Issuer::new(chi, s))
            .collect();
        let by_record = count(&mut |i, k, _| match ids.get(k) {
            Some(id) => recording[i].answer(&book, *id),
            None => Err(IssueError::NotPurchased),
        });
        runs.push(json!({
            "issuers": n,
            "quorum": t,
            "paid": paid,
            "requests_sent": tries,
            "tickets_under_counting_rule": by_count,
            "tickets_under_record_rule": by_record,
            "dkg_seed": seed,
        }));
    }
    json!({
        "claim": "a buyer gets exactly one ticket per purchase, whoever answered",
        "would_show_it_wrong": "a buyer who sends each request to a different quorum gets more tickets than the requests it paid for",
        "method": "each issuer is a share from a key generation; request k goes to the window of quorum-many issuers starting at k * quorum, modulo the issuers. The counting rule answers a buyer while the issuer has answered fewer than paid of its requests; the record rule answers recorded purchases only, each once.",
        "runs": runs,
    })
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("write") => {
            let dir = Path::new(args.get(2).expect("a directory"));
            fs::create_dir_all(dir).unwrap();
            for (name, v) in all() {
                fs::write(dir.join(name), render(&v)).unwrap();
                println!("wrote {}", dir.join(name).display());
            }
        }
        Some("check") => {
            let dir = Path::new(args.get(2).expect("a directory"));
            let mut ok = true;
            for (name, v) in all() {
                let have = fs::read_to_string(dir.join(name)).unwrap_or_default();
                if have != render(&v) {
                    eprintln!("{name}: differs from what would be written");
                    ok = false;
                }
            }
            if !ok {
                exit(1);
            }
            println!("vectors match");
        }
        Some("uniformity") => {
            let n = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20_000);
            let seed = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(1);
            println!("{}", render(&uniformity(n, seed)));
        }
        Some("over-issuance") => println!("{}", render(&over_issuance())),
        _ => {
            eprintln!(
                "usage: ticket-vectors write DIR | check DIR | uniformity [N] [SEED] | over-issuance"
            );
            exit(2);
        }
    }
}
