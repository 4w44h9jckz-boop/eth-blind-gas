//! `ticket-hash`: Phase 7's measurements and the wallet's side of scheme
//! `0x05` for Foundry's FFI.
//!
//! ```text
//! ticket-hash measure [NAME ...]          R1 and R2, and the paths by PIR, per set
//! ticket-hash r4 NAME [per-tree]          R4 end to end, with Pool's PRF run by ext/r4
//! ticket-hash r4s NAME SUITE              R4 end to end, with Sylvanite's PRF run by ext/r4s
//! ticket-hash view-r4s SESSIONS [leak]    the issuer-view distinguisher for R4 with Sylvanite
//! ticket-hash view SESSIONS SEED [leak]   the issuer-view distinguisher
//! ticket-hash forge TRIALS QUERIES SEED   q+1 tickets from q, at reduced parameters
//! ticket-hash vectors                     check vectors for the contracts
//! ticket-hash key NAME SEED               abi.encode(bytes pk)
//! ticket-hash sign NAME SEED M            abi.encode(bytes pk, bytes sigma), the issuer signing itself
//! ticket-hash issue NAME SEED R M         abi.encode(bytes sigma, uint256 up, uint256 down)
//! ```
//!
//! `NAME` is a set's name, such as `q8-k32-a12`, or `k-a-q` for any shape;
//! `SEED` is a 32-byte hex word from which the key is derived; `R` is `r1`,
//! `r2`, `r4` or `r4s`; `M` is the message in hex. `r4` needs the driver
//! `ext/r4`, built by `ext/setup.sh` or named by `POOL_R4`. R4 uses one PRF
//! key for all trees (`decisions/0029` on the branch `plan`); `per-tree` runs
//! it with one key per tree instead, for comparison. `r4s` needs the driver
//! `ext/r4s`, built by `ext/setup.sh r4s` or named by `SYLVANITE_R4`; `SUITE`
//! is `b192` (31 inputs a request, so $k = 31$) or `v192`
//! (`decisions/0031`). `issue ... r4s` uses B192 when $k$ is a multiple of
//! 31 and V192 otherwise.

use serde_json::{Value, json};
use std::time::Instant;
use std::{env, process::exit};
use ticket_hash::fors::{H, Instance, encode_sigma, levels_from_leaves, verify};
use ticket_hash::retrieve::{Cost, Layout, paths_pir, r1, r2};
use ticket_hash::sylv::Suite;
use ticket_hash::{N, Params, SETS, keccak256, name};

fn fail(msg: &str) -> ! {
    eprintln!("ticket-hash: {msg}");
    exit(2)
}

fn params(s: &str) -> Params {
    if let Some(p) = ticket_hash::named(s) {
        return p;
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

fn measure(p: Params) -> Value {
    let m = fixed_message();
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
    })
}

/// The message every measurement signs.
fn fixed_message() -> Vec<u8> {
    (0..106u8).collect()
}

fn pool_driver() -> std::path::PathBuf {
    ticket_hash::pool::driver()
        .unwrap_or_else(|| fail("no R4 driver: run ext/setup.sh, or set POOL_R4"))
}

fn r4_measure(p: Params, one: bool) -> Value {
    let m = fixed_message();
    let inst = instance(p, b"phase-7 measure");
    let leaves = inst.leaf_hashes();
    let layout = Layout::best(p.k as usize * p.t(), p.k as usize, 1.0);
    let r = ticket_hash::pool::r4(&inst, &leaves, &m, &pool_driver(), one, [5; 32], layout)
        .unwrap_or_else(|e| fail(&e));
    let sigma = sigma_from(&inst, &leaves, &m, &r.got);
    json!({
        "set": name(&p),
        "params": {"k": p.k, "a": p.a, "q": p.q, "t": p.t()},
        "security_bits": p.security_bits(),
        "table_bytes": p.table_bytes(),
        "prf_keys": if one { "one" } else { "per-tree" },
        "leaves_verify": true,
        "sigma_verifies": verify(&inst.pk.encode(), &m, &sigma),
        "sigma_equals_issuers": sigma == inst.sign(&m),
        "driver": r.report,
        "table_variant": cost_json(&r.table),
        "pir_variant": {
            "layout": {"rows": layout.rows, "cols": layout.cols, "per_col": layout.per_col},
            "cost": cost_json(&r.pir),
        },
    })
}

fn sylvanite_driver() -> std::path::PathBuf {
    ticket_hash::sylv::driver().unwrap_or_else(|| {
        fail("no R4 Sylvanite driver: run ext/setup.sh r4s, or set SYLVANITE_R4")
    })
}

fn r4s_measure(p: Params, suite: Suite) -> Value {
    let m = fixed_message();
    let inst = instance(p, b"phase-7 measure");
    let leaves = inst.leaf_hashes();
    let layout = Layout::best(p.k as usize * p.t(), p.k as usize, 1.0);
    let r = ticket_hash::sylv::r4s(
        &inst,
        &leaves,
        &m,
        &sylvanite_driver(),
        suite,
        b"phase-8 sylvanite",
        [5; 32],
        layout,
    )
    .unwrap_or_else(|e| fail(&e));
    let sigma = sigma_from(&inst, &leaves, &m, &r.got);
    json!({
        "set": name(&p),
        "params": {"k": p.k, "a": p.a, "q": p.q, "t": p.t()},
        "security_bits": p.security_bits(),
        "table_bytes": p.table_bytes(),
        "sigma_bytes": p.sig_bytes(),
        "suite": suite.name(),
        "prf_keys": "one",
        "leaves_verify": true,
        "sigma_verifies": verify(&inst.pk.encode(), &m, &sigma),
        "sigma_equals_issuers": sigma == inst.sign(&m),
        "driver": r.report,
        "buyer_s_per_key": r.report["validate_s"],
        "table_variant": cost_json(&r.table),
        "pir_variant": {
            "layout": {"rows": layout.rows, "cols": layout.cols, "per_col": layout.per_col},
            "cost": cost_json(&r.pir),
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
        Some("r4") => {
            let v = r4_measure(params(a(1)), args.get(2).is_none_or(|s| s != "per-tree"));
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("r4s") => {
            let suite = Suite::parse(a(2)).unwrap_or_else(|| fail("the suite is b192 or v192"));
            let v = r4s_measure(params(a(1)), suite);
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("view-r4s") => {
            let v = ticket_hash::sylv::issuer_view(
                &sylvanite_driver(),
                Suite::B192,
                ticket_hash::SETS_K31[0],
                a(1).parse().unwrap_or_else(|_| fail("sessions")),
                args.get(2).is_some_and(|s| s == "leak"),
            )
            .unwrap_or_else(|e| fail(&e));
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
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
            let layout = Layout::best(p.k as usize * p.t(), p.k as usize, 1.0);
            let (got, cost) = match a(3) {
                "r1" => r1(&inst, &leaves, &m, seed).map(|(g, c, _)| (g, c)),
                "r2" => r2(&inst, &leaves, &m, seed, layout).map(|(g, c, _)| (g, c)),
                // R4-table, one PRF key for all trees (decisions/0029 on
                // the branch plan): the bytes are the oblivious PRF's.
                "r4" => {
                    let r = ticket_hash::pool::r4(
                        &inst,
                        &leaves,
                        &m,
                        &pool_driver(),
                        true,
                        seed,
                        layout,
                    )
                    .unwrap_or_else(|e| fail(&e));
                    Some((r.got, r.table))
                }
                // R4-table with Sylvanite (decisions/0031): the bytes are
                // the oblivious PRF's, the key counted once a key.
                "r4s" => {
                    let suite = if p.k.is_multiple_of(31) {
                        Suite::B192
                    } else {
                        Suite::V192
                    };
                    let r = ticket_hash::sylv::r4s(
                        &inst,
                        &leaves,
                        &m,
                        &sylvanite_driver(),
                        suite,
                        &bytes(a(2)),
                        seed,
                        layout,
                    )
                    .unwrap_or_else(|e| fail(&e));
                    Some((r.got, r.table))
                }
                _ => fail("the retrieval is r1, r2, r4 or r4s"),
            }
            .unwrap_or_else(|| fail("the retrieval failed"));
            let sigma = sigma_from(&inst, &leaves, &m, &got);
            if !verify(&inst.pk.encode(), &m, &sigma) {
                fail("the leaves do not verify");
            }
            println!("0x{}", hex::encode(abi(&[&sigma], &[cost.up, cost.down])));
        }
        _ => {
            fail("usage: ticket-hash measure|r4|r4s|view|view-r4s|forge|vectors|key|sign|issue ...")
        }
    }
}
