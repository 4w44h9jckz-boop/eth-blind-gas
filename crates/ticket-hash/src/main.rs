//! `ticket-hash`: Phase 7's measurements and the wallet's side of scheme
//! `0x05` for Foundry's FFI.
//!
//! ```text
//! ticket-hash measure [NAME ...]          R1, R2 and R4's table and PIR, per set
//! ticket-hash view SESSIONS SEED [leak]   the issuer-view distinguisher
//! ticket-hash forge TRIALS QUERIES SEED   q+1 tickets from q, at reduced parameters
//! ticket-hash vectors                     check vectors for the contracts
//! ticket-hash key NAME SEED               abi.encode(bytes pk)
//! ticket-hash sign NAME SEED M            abi.encode(bytes pk, bytes sigma), the issuer signing itself
//! ticket-hash issue NAME SEED R M         abi.encode(bytes sigma, uint256 up, uint256 down)
//! ```
//!
//! `NAME` is a set's name, such as `q8-k32-a12`, or `k-a-q` for any shape;
//! `SEED` is a 32-byte hex word from which the key is derived; `R` is `r1`
//! or `r2`; `M` is the message in hex.

use serde_json::{Value, json};
use std::time::Instant;
use std::{env, process::exit};
use ticket_hash::fors::{H, Instance, encode_sigma, levels_from_leaves, verify};
use ticket_hash::retrieve::{Cost, Layout, paths_pir, r1, r2, r4_pir, r4_table};
use ticket_hash::{N, Params, SETS, keccak256, name};

fn fail(msg: &str) -> ! {
    eprintln!("ticket-hash: {msg}");
    exit(2)
}

fn params(s: &str) -> Params {
    if let Some(p) = SETS.iter().find(|p| name(p) == s) {
        return *p;
    }
    let v: Vec<u32> = s
        .split('-')
        .map(|x| x.parse().unwrap_or_else(|_| fail("bad set")))
        .collect();
    if v.len() != 3 {
        fail("a set is a name or k-a-q");
    }
    Params::new(v[0], v[1], v[2])
}

fn bytes(s: &str) -> Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).unwrap_or_else(|_| fail("bad hex"))
}

/// The key a seed names: `pp` and the secret seed both derived from it.
fn instance(p: Params, seed: &[u8]) -> Instance {
    let pp: H = keccak256(&[b"pp".as_slice(), seed].concat())[..N]
        .try_into()
        .unwrap();
    Instance::new(p, pp, keccak256(&[b"seed".as_slice(), seed].concat()))
}

fn word(v: usize) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&(v as u64).to_be_bytes());
    w
}

/// `abi.encode` of bytes values then words.
fn abi(bs: &[&[u8]], words: &[usize]) -> Vec<u8> {
    let head_len = 32 * (bs.len() + words.len());
    let mut head = Vec::new();
    let mut tail = Vec::new();
    for b in bs {
        head.extend_from_slice(&word(head_len + tail.len()));
        tail.extend_from_slice(&word(b.len()));
        tail.extend_from_slice(b);
        tail.resize(tail.len().div_ceil(32) * 32, 0);
    }
    for &w in words {
        head.extend_from_slice(&word(w));
    }
    head.extend_from_slice(&tail);
    head
}

fn sigma_from(inst: &Instance, leaves: &[Vec<H>], m: &[u8], got: &[H]) -> Vec<u8> {
    let p = inst.pk.params;
    let idx = inst.pk.indices(m);
    let paths: Vec<Vec<H>> = (0..p.k)
        .map(|c| {
            let lv = levels_from_leaves(&p, &inst.pk.pp, c, leaves[c as usize].clone());
            (0..p.a as usize)
                .map(|z| lv[z][((idx[c as usize] >> z) ^ 1) as usize])
                .collect()
        })
        .collect();
    encode_sigma(got, &paths)
}

fn cost_json(c: &Cost) -> Value {
    json!({
        "up_bytes_per_ticket": c.up,
        "down_bytes_per_ticket": c.down,
        "bytes_per_ticket": c.up + c.down,
        "down_bytes_per_key": c.per_key_down,
        "round_trips_per_ticket": c.round_trips,
        "issuer_s_per_ticket": c.issuer_s,
        "buyer_s_per_ticket": c.buyer_s,
        "issuer_s_per_key": c.issuer_per_key_s,
        "parts": c.parts.iter().map(|(n, b)| json!({"part": n, "bytes": b})).collect::<Vec<_>>(),
    })
}

/// Pool's online cost per evaluation of a 128-bit output, at 128-bit
/// security with $(n, p, q) = (482, 2^8, 2^{12})$: Davidson, Deo and
/// Tremblay Thibault, ACM CCS 2025, ePrint 2025/1816, abstract and Table 3,
/// read 2026-12-16. Quoted, not measured here.
const POOL_ONLINE_BYTES: usize = 11_900;

fn measure(p: Params) -> Value {
    let m: Vec<u8> = (0..106u8).collect();
    let t0 = Instant::now();
    let inst = instance(p, b"phase-7 measure");
    let build_s = t0.elapsed().as_secs_f64();
    let leaves = inst.leaf_hashes();
    let entries = p.k as usize * p.t();

    let t1 = Instant::now();
    let reference = inst.sign(&m);
    let ok = verify(&inst.pk.encode(), &m, &reference);
    let verify_s = t1.elapsed().as_secs_f64();

    let (got1, c1, _) = r1(&inst, &leaves, &m, [1; 32]).unwrap_or_else(|| fail("r1"));
    let r1_ok = sigma_from(&inst, &leaves, &m, &got1) == reference;

    let l2 = Layout::best(entries, p.k as usize, 1.0);
    let (got2, c2, _) = r2(&inst, &leaves, &m, [2; 32], l2).unwrap_or_else(|| fail("r2"));
    let r2_ok = sigma_from(&inst, &leaves, &m, &got2) == reference;
    eprintln!("{}: r1 and r2 done", name(&p));

    let t4 = Instant::now();
    let table = r4_table(&inst, &[4; 32]);
    let table_s = t4.elapsed().as_secs_f64();
    let l4 = Layout::best(entries, p.k as usize, 1.0);
    let c4 = r4_pir(&inst, &table, &m, [5; 32], l4).unwrap_or_else(|| fail("r4"));
    let oprf = p.k as usize * POOL_ONLINE_BYTES;
    let paths = paths_pir(&inst, &m, [6; 32]).unwrap_or_else(|| fail("paths"));

    json!({
        "set": name(&p),
        "params": {"k": p.k, "a": p.a, "q": p.q, "t": p.t()},
        "security_bits": p.security_bits(),
        "pk_bytes": Params::PK_BYTES,
        "sigma_bytes": p.sig_bytes(),
        "table_bytes": p.table_bytes(),
        "check_keccak_calls": p.verify_hashes(),
        "build_key_s": build_s,
        "sign_and_verify_s": verify_s,
        "verifies": ok,
        "paths": {
            "bulk": {"down_bytes_per_key": p.table_bytes(), "how": "every leaf hash, downloaded once per key; the buyer rebuilds each tree"},
            "pir": {"how": "SimplePIR on each height's nodes, a hint per height per key, k queries per height per ticket", "cost": cost_json(&paths)},
        },
        "r1": {"leaves_verify": r1_ok, "cost": cost_json(&c1)},
        "r2": {"leaves_verify": r2_ok, "layout": {"rows": l2.rows, "cols": l2.cols, "per_col": l2.per_col}, "cost": cost_json(&c2)},
        "r4": {
            "table_issuer_s_per_key": table_s,
            "prf": "keccak256 stands in for the oblivious PRF here; its cost is quoted below",
            "oprf_quoted": {
                "source": "Pool, Davidson, Deo and Tremblay Thibault, ACM CCS 2025, ePrint 2025/1816, abstract and Table 3, read 2026-12-16",
                "online_bytes_per_evaluation": POOL_ONLINE_BYTES,
                "evaluations_per_ticket": p.k,
                "online_bytes_per_ticket": oprf,
            },
            "table_variant": {
                "bytes_per_ticket": oprf,
                "down_bytes_per_key": 2 * p.table_bytes(),
                "parts_per_key": [{"part": "masked_table", "bytes": p.table_bytes()}, {"part": "leaf_hashes", "bytes": p.table_bytes()}],
            },
            "pir_variant": {
                "layout": {"rows": l4.rows, "cols": l4.cols, "per_col": l4.per_col},
                "bytes_per_ticket": c4.up + c4.down + oprf,
                "cost_without_oprf": cost_json(&c4),
            },
        },
    })
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let a = |i: usize| {
        args.get(i)
            .map(String::as_str)
            .unwrap_or_else(|| fail("missing argument"))
    };
    match args.first().map(String::as_str) {
        Some("measure") => {
            let sets: Vec<Params> = if args.len() > 1 {
                args[1..].iter().map(|s| params(s)).collect()
            } else {
                SETS.to_vec()
            };
            let out: Vec<Value> = sets.into_iter().map(measure).collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"sets": out})).unwrap()
            );
        }
        Some("view") => {
            let v = ticket_hash::view::issuer_view(
                Params::new(4, 8, 16),
                a(1).parse().unwrap_or_else(|_| fail("sessions")),
                a(2).parse().unwrap_or_else(|_| fail("seed")),
                args.get(3).is_some_and(|s| s == "leak"),
            );
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("forge") => {
            let v = ticket_hash::forge::experiment(
                Params::new(2, 6, 4),
                a(1).parse().unwrap_or_else(|_| fail("trials")),
                a(2).parse().unwrap_or_else(|_| fail("queries")),
                a(3).parse().unwrap_or_else(|_| fail("seed")),
            );
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("vectors") => print!("{}", ticket_hash::vectors::render()),
        Some("key") => {
            let inst = instance(params(a(1)), &bytes(a(2)));
            println!("0x{}", hex::encode(abi(&[&inst.pk.encode()], &[])));
        }
        Some("sign") => {
            let inst = instance(params(a(1)), &bytes(a(2)));
            let sigma = inst.sign(&bytes(a(3)));
            println!("0x{}", hex::encode(abi(&[&inst.pk.encode(), &sigma], &[])));
        }
        Some("issue") => {
            let p = params(a(1));
            let inst = instance(p, &bytes(a(2)));
            let m = bytes(a(4));
            let leaves = inst.leaf_hashes();
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&keccak256(&[b"purchase".as_slice(), &m].concat()));
            let (got, cost, _) = match a(3) {
                "r1" => r1(&inst, &leaves, &m, seed),
                "r2" => r2(
                    &inst,
                    &leaves,
                    &m,
                    seed,
                    Layout::best(p.k as usize * p.t(), p.k as usize, 1.0),
                ),
                _ => fail("the retrieval is r1 or r2"),
            }
            .unwrap_or_else(|| fail("the retrieval failed"));
            let sigma = sigma_from(&inst, &leaves, &m, &got);
            if !verify(&inst.pk.encode(), &m, &sigma) {
                fail("the leaves do not verify");
            }
            println!("0x{}", hex::encode(abi(&[&sigma], &[cost.up, cost.down])));
        }
        _ => fail("usage: ticket-hash measure|view|forge|vectors|key|sign|issue ..."),
    }
}
