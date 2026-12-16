//! `ticket-vectors write DIR` writes the vector files into DIR.
//! `ticket-vectors check DIR` fails if any file in DIR differs from what
//! would be written.
//! `ticket-vectors uniformity N SEED` and `ticket-vectors over-issuance`
//! run Phase 1's measurements and print JSON (the plan's Phase 1, "Would
//! show it wrong": `PLAN.md` on the branch `plan`).
//! `ticket-vectors reshare RUNS` runs Phase 5's: a key generation and a
//! reshare for several committee sizes, their messages and times, and whether
//! the key, the new committee and the old shares still sign.
//! `ticket-vectors read-crowd N SEED` runs Phase 5's other: whether the
//! requests for read tickets can be told from the requests for gas tickets
//! under the same key.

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

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

fn max(v: &[f64]) -> f64 {
    v.iter().cloned().fold(0.0, f64::max)
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// One round's messages, the same in every run, and its times, as medians
/// over the runs.
fn round_json(ms: &[dkg::RoundMetrics]) -> serde_json::Value {
    let m = &ms[0];
    let per_run = |f: &dyn Fn(&dkg::RoundMetrics) -> f64| -> f64 {
        round3(median(ms.iter().map(f).collect()))
    };
    json!({
        "dealers": m.dealers,
        "players": m.players,
        "quorum_after": m.quorum,
        "messages": {
            "public": {"count": m.public_messages, "bytes": m.public_bytes,
                       "each": m.public_bytes / m.public_messages.max(1)},
            "private": {"count": m.private_messages, "bytes": m.private_bytes,
                        "each": m.private_bytes / m.private_messages.max(1)},
            "acks": {"count": m.acks, "bytes": m.ack_bytes,
                     "each": m.ack_bytes / m.acks.max(1)},
            "signed_logs": {"count": m.logs, "bytes": m.log_bytes,
                            "each": m.log_bytes / m.logs.max(1)},
            "point_to_point_total": m.public_messages + m.private_messages + m.acks,
            "bytes_total": m.public_bytes + m.private_bytes + m.ack_bytes + m.log_bytes,
            "bytes_total_public_broadcast_once":
                m.public_bytes / m.players.max(1) as u64 + m.private_bytes + m.ack_bytes + m.log_bytes,
        },
        "output_bytes": m.output_bytes,
        "ms": {
            "dealer_median": per_run(&|r| median(r.dealer_ms.clone())),
            "dealer_max": per_run(&|r| max(&r.dealer_ms)),
            "player_median": per_run(&|r| median(r.player_ms.clone())),
            "player_max": per_run(&|r| max(&r.player_ms)),
            "log_check_median": per_run(&|r| median(r.log_check_ms.clone())),
            "member_estimate": per_run(&|r| max(&r.dealer_ms) + max(&r.player_ms)
                + r.log_check_ms.iter().sum::<f64>()),
            "whole_round_one_process": per_run(&|r| r.total_ms),
        },
    })
}

/// A key generation among `from` members, then a reshare to `to`, `runs`
/// times with seeds of their own; and the checks on the outcome.
fn reshare_case(from: u32, to: u32, runs: u64) -> serde_json::Value {
    let mut generated = Vec::new();
    let mut res = Vec::new();
    let mut checks = Vec::new();
    for run in 0..runs {
        let seed = 1000 * from as u64 + 10 * to as u64 + run;
        let (old, g) = dkg::generate(from, 1, seed).unwrap();
        let (new, r) = dkg::reshare(&old, to, 2, seed + 500_000).unwrap();
        generated.push(g);
        res.push(r);
        let pk = *old.sharing().public();
        let b = bls::hash(format!("a request, run {run}").as_bytes());
        let sign = |c: &dkg::Committee, idx: &[usize], over: &dkg::Committee| -> bool {
            let ps: Vec<_> = idx.iter().map(|&i| bls::answer(&c.shares[i], &b)).collect();
            bls::combine(over.sharing(), &ps)
                .map(|s| bls::check_answer(&pk, &b, &s).is_ok())
                .unwrap_or(false)
        };
        let q_new: Vec<usize> = (0..new.quorum() as usize).collect();
        let q_old: Vec<usize> = (0..old.quorum() as usize).collect();
        // The new quorum with its first place, index 0, taken by the old
        // share at the same index.
        let mixed: bool = {
            let mut ps: Vec<_> = q_new
                .iter()
                .map(|&i| bls::answer(&new.shares[i], &b))
                .collect();
            ps[0] = bls::answer(&old.shares[0], &b);
            bls::combine(new.sharing(), &ps)
                .map(|s| bls::check_answer(&pk, &b, &s).is_ok())
                .unwrap_or(false)
        };
        checks.push(json!({
            "key_unchanged": *new.sharing().public() == pk,
            "new_committee_signs": sign(&new, &q_new, &new),
            "old_quorum_still_signs": sign(&old, &q_old, &old),
            "mixed_quorum_signs": mixed,
        }));
    }
    let all = |k: &str| checks.iter().all(|c| c[k] == json!(true));
    let any = |k: &str| checks.iter().any(|c| c[k] == json!(true));
    json!({
        "from": from,
        "to": to,
        "runs": runs,
        "key_generation": round_json(&generated),
        "reshare": round_json(&res),
        "checks_in_every_run": {
            "key_unchanged": all("key_unchanged"),
            "new_committee_signs": all("new_committee_signs"),
            "old_quorum_still_signs": all("old_quorum_still_signs"),
            "mixed_quorum_signs_in_any_run": any("mixed_quorum_signs"),
        },
    })
}

/// Requests as wallets make them, each from a wallet seed of its own: for a
/// read ticket (key mode, the read server as payer) and for a gas ticket
/// (slot mode, the payer, a fresh sender), under one key.
fn read_crowd(n: usize, seed: u64) -> serde_json::Value {
    use rand_core::Rng;
    use ticket_core::message::{MODE_KEY, MODE_SLOT, Slot};
    use ticket_wallet::{Path, request};
    let chi = [0x5c; 32];
    let server = [0x5e; 20];
    let payer = [0x9a; 20];
    let mut r = rng(seed);
    let wallet = |r: &mut rand_chacha::ChaCha20Rng| -> [u8; 32] {
        let mut w = [0u8; 32];
        r.fill_bytes(&mut w);
        w
    };
    let reads: Vec<[u8; 128]> = (0..n)
        .map(|i| {
            let w = wallet(&mut r);
            let path = Path {
                chi,
                payer: server,
                mode: MODE_KEY,
                index: i as u64,
            };
            encode_g1(&request(&w, path, None).unwrap().request)
        })
        .collect();
    let gas: Vec<[u8; 128]> = (0..n)
        .map(|i| {
            let w = wallet(&mut r);
            let mut sender = [0u8; 20];
            r.fill_bytes(&mut sender);
            let path = Path {
                chi,
                payer,
                mode: MODE_SLOT,
                index: i as u64,
            };
            let slot = Slot {
                sender,
                nonce: [0; 32],
            };
            encode_g1(&request(&w, path, Some(slot)).unwrap().request)
        })
        .collect();
    let (min, size, stats) = family(&reads, &gas);
    json!({
        "claim": "a request for a read ticket cannot be told from a request for a gas ticket under the same key",
        "would_show_it_wrong": "a read server can tell a read ticket from a gas ticket's buyer beyond the shared crowd",
        "threshold": format!("the smallest p-value times the family size below {ALPHA} (Bonferroni), the family of Phase 1"),
        "requests_per_kind": n,
        "seed": seed,
        "how": "each request from a wallet seed of its own, with r derived as the wallet derives it: read tickets in key mode naming the read server, gas tickets in slot mode naming the payer and a random fresh sender",
        "family_size": size,
        "statistics": stats,
        "smallest_p": min,
        "bonferroni_p": (min * size as f64).min(1.0),
        "told_apart": min * (size as f64) < ALPHA,
    })
}

/// The committee sizes Phase 5 measures, fixed before the first run.
const RESHARES: [(u32, u32); 7] = [
    (4, 4),
    (4, 7),
    (7, 7),
    (7, 10),
    (10, 16),
    (16, 16),
    (16, 31),
];

fn reshare_measure(runs: u64) -> serde_json::Value {
    json!({
        "claim": "a reshare keeps the key and the new committee signs; old shares are recorded",
        "would_show_it_wrong": "a reshare changes the key, or the new committee cannot sign",
        "fault_model": "N3f1: quorum n - f, f = floor((n - 1) / 3)",
        "what_is_timed": "every member in one process, one after another, Commonware's Sequential strategy; no network. member_estimate is the slowest dealer's work plus the slowest player's, plus checking every dealer's log once",
        "cases": RESHARES.iter().map(|&(a, b)| reshare_case(a, b, runs)).collect::<Vec<_>>(),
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
        Some("read-crowd") => {
            let n = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(20_000);
            let seed = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(5);
            println!("{}", render(&read_crowd(n, seed)));
        }
        Some("reshare") => {
            let runs = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(5);
            println!("{}", render(&reshare_measure(runs)));
        }
        _ => {
            eprintln!(
                "usage: ticket-vectors write DIR | check DIR | uniformity [N] [SEED] | over-issuance | reshare [RUNS] | read-crowd [N] [SEED]"
            );
            exit(2);
        }
    }
}
