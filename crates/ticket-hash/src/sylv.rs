//! R4 with Sylvanite's oblivious PRF in Pool's place (Phase 8,
//! `decisions/0031` on the branch `plan`).
//!
//! The driver `ext/r4s` (built by `ext/setup.sh r4s`) runs Sylvanite's part
//! of one purchase: the issuer's key, the mask of every entry, the buyer's
//! check of the key's proof, and one request and one answer per
//! `inputs_per_request` entries over a localhost socket whose bytes it
//! counts. Here, as for Pool (`pool.rs`), the issuer publishes the table of
//! secrets under those masks, and the buyer takes its $k$ entries from it, by
//! downloading the table or by SimplePIR, removes its masks and checks each
//! leaf against its published hash.

use crate::fors::{H, Instance};
use crate::pool::{Oprf, R4, table, unmask};
use crate::retrieve::{Cost, Layout, r4_pir};
use crate::view::{ALPHA, ks, proportion};
use crate::{N, Params, keccak256};
use serde_json::{Value, json};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

/// A Sylvanite suite, as the driver names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// The batch suite: 31 inputs a request.
    B192,
    /// The single verifiable suite: one input a request.
    V192,
}

impl Suite {
    pub fn name(self) -> &'static str {
        match self {
            Suite::B192 => "b192",
            Suite::V192 => "v192",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "b192" => Some(Suite::B192),
            "v192" => Some(Suite::V192),
            _ => None,
        }
    }

    pub fn inputs_per_request(self) -> u32 {
        match self {
            Suite::B192 => 31,
            Suite::V192 => 1,
        }
    }
}

/// The driver: `SYLVANITE_R4` if set, otherwise `target/ext/bin/r4s` beside
/// the `target/release/` this binary was built in.
pub fn driver() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("SYLVANITE_R4") {
        return Some(p.into());
    }
    let exe = std::env::current_exe().ok()?;
    let p = exe.parent()?.parent()?.join("ext").join("bin").join("r4s");
    p.exists().then_some(p)
}

/// The 56-byte seed of the issuer's Sylvanite key, from the key's seed.
pub fn key_seed(seed: &[u8]) -> [u8; 56] {
    let a = keccak256(&[b"sylvanite key 0".as_slice(), seed].concat());
    let b = keccak256(&[b"sylvanite key 1".as_slice(), seed].concat());
    let mut s = [0u8; 56];
    s[..32].copy_from_slice(&a);
    s[32..].copy_from_slice(&b[..24]);
    s
}

fn field<'a>(v: &'a Value, path: &[&str]) -> Result<&'a Value, String> {
    path.iter()
        .try_fold(v, |v, k| v.get(k))
        .ok_or_else(|| format!("the driver's report has no {}", path.join(".")))
}

fn num(v: &Value, path: &[&str]) -> Result<f64, String> {
    field(v, path)?
        .as_f64()
        .ok_or_else(|| format!("{} is not a number", path.join(".")))
}

/// Runs the driver for indices `idx` of a key of shape `p`.
pub fn run(bin: &Path, suite: Suite, p: &Params, idx: &[u32], seed: &[u8]) -> Result<Oprf, String> {
    let out = std::env::temp_dir().join(format!("ticket-hash-r4s-{}.bin", std::process::id()));
    let list = idx.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let o = Command::new(bin)
        .args([
            "purchase",
            suite.name(),
            &p.k.to_string(),
            &p.a.to_string(),
            &list,
        ])
        .arg(&out)
        .arg(hex::encode(key_seed(seed)))
        .output()
        .map_err(|e| format!("cannot run {}: {e}", bin.display()))?;
    let raw = std::fs::read(&out);
    let _ = std::fs::remove_file(&out);
    if !o.status.success() {
        return Err(format!(
            "the driver failed ({}): {}{}",
            o.status,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    let mut report: Value =
        serde_json::from_slice(&o.stdout).map_err(|e| format!("the driver's report: {e}"))?;
    let raw = raw.map_err(|e| format!("the driver's masks: {e}"))?;
    if raw.len() != p.k as usize * p.t() * N {
        return Err("the driver's masks have the wrong length".into());
    }
    let masks = raw.as_chunks::<N>().0.to_vec();
    let buyer = field(&report, &["buyer_masks"])?
        .as_array()
        .ok_or("buyer_masks is not a list")?
        .iter()
        .map(|x| {
            let b = hex::decode(x.as_str().unwrap_or("")).map_err(|e| e.to_string())?;
            <H>::try_from(b.as_slice()).map_err(|_| "a buyer mask has the wrong length".to_string())
        })
        .collect::<Result<Vec<H>, String>>()?;
    if buyer.len() != p.k as usize {
        return Err("the driver gave the wrong number of buyer masks".into());
    }
    report.as_object_mut().unwrap().remove("buyer_masks");
    Ok(Oprf {
        report,
        masks,
        buyer,
    })
}

/// R4 with Sylvanite for one purchase of message `m`, under both variants.
/// The key and its proof, which the buyer downloads and checks once a key,
/// are counted in `per_key_down`.
#[allow(clippy::too_many_arguments)]
pub fn r4s(
    inst: &Instance,
    leaves: &[Vec<H>],
    m: &[u8],
    bin: &Path,
    suite: Suite,
    key_seed_: &[u8],
    pir_seed: [u8; 32],
    layout: Layout,
) -> Result<R4, String> {
    let p = inst.pk.params;
    let idx = inst.pk.indices(m);
    let o = run(bin, suite, &p, &idx, key_seed_)?;
    if num(&o.report, &["outputs_wrong"])? != 0.0 {
        return Err("the driver found outputs that differ from the PRF".into());
    }

    let t0 = Instant::now();
    let tab = table(inst, &o.masks);
    let xor_s = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let entries: Vec<H> = (0..p.k as usize)
        .map(|c| tab[c * p.t() + idx[c] as usize])
        .collect();
    let got = unmask(inst, leaves, &idx, &entries, &o.buyer).ok_or("the leaves do not verify")?;
    let unmask_s = t1.elapsed().as_secs_f64();

    let up = num(&o.report, &["online", "client_sent"])? as usize;
    let down = num(&o.report, &["online", "server_sent"])? as usize;
    let key_bytes = num(&o.report, &["pk_bytes"])? as usize;
    let issuer_s = num(&o.report, &["online", "server_s"])?;
    let buyer_s = num(&o.report, &["online", "client_s"])? + unmask_s;
    let issuer_per_key_s =
        num(&o.report, &["keygen_s"])? + num(&o.report, &["table", "issuer_cpu_s"])? + xor_s;
    let table_cost = Cost {
        up,
        down,
        per_key_down: 2 * p.table_bytes() + key_bytes,
        round_trips: 1,
        issuer_s,
        buyer_s,
        issuer_per_key_s,
        parts: vec![
            ("oprf_requests_up".into(), up),
            ("oprf_answers_down".into(), down),
            ("oprf_key_and_proof_per_key".into(), key_bytes),
            ("masked_table_per_key".into(), p.table_bytes()),
            ("leaf_hashes_per_key".into(), p.table_bytes()),
        ],
    };

    let c = r4_pir(inst, &tab, m, pir_seed, layout).ok_or("R4-PIR returned a wrong entry")?;
    let mut parts = vec![
        ("oprf_requests_up".into(), up),
        ("oprf_answers_down".into(), down),
        ("oprf_key_and_proof_per_key".into(), key_bytes),
    ];
    parts.extend(c.parts.iter().cloned());
    let pir_cost = Cost {
        up: up + c.up,
        down: down + c.down,
        per_key_down: c.per_key_down + key_bytes,
        round_trips: 1,
        issuer_s: issuer_s + c.issuer_s,
        buyer_s: buyer_s + c.buyer_s,
        issuer_per_key_s: issuer_per_key_s + c.issuer_per_key_s,
        parts,
    };
    Ok(R4 {
        got,
        table: table_cost,
        pir: pir_cost,
        report: o.report,
    })
}

/// One session from the driver's view: a 4-byte little-endian length and
/// the request.
fn read_session(r: &mut impl Read) -> Option<Vec<u8>> {
    let mut w = [0u8; 4];
    r.read_exact(&mut w).ok()?;
    let mut b = vec![0u8; u32::from_le_bytes(w) as usize];
    r.read_exact(&mut b).ok()?;
    Some(b)
}

/// The issuer's view of R4 with Sylvanite at shape `p`, which must take one
/// request a ticket: `n` sessions under each of two fixed messages whose
/// indices differ in every tree and in every bit of the first tree's index.
/// The family is Phase 1's, as `decisions/0031` (item 7 and its note) fixes
/// it: the proportion of ones at every bit of the shortest request's length,
/// counted from the start and from the end; Kolmogorov-Smirnov on the
/// request's length, its Hamming weight, and 64 of its 16-bit words spread
/// evenly; all judged together by Bonferroni at $\alpha = 0.001$.
pub fn issuer_view(
    bin: &Path,
    suite: Suite,
    p: Params,
    n: usize,
    leak: bool,
) -> Result<Value, String> {
    if p.k != suite.inputs_per_request() {
        return Err("the view needs one request a ticket".into());
    }
    let inst = Instance::new(p, [0x11; N], [0x22; 32]);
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
    let list = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let t0 = Instant::now();
    let mut child = Command::new(bin)
        .args([
            "view",
            suite.name(),
            &p.k.to_string(),
            &p.a.to_string(),
            &list(&i0),
            &list(&i1),
            &n.to_string(),
            if leak { "1" } else { "0" },
        ])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {}: {e}", bin.display()))?;
    let mut r = BufReader::with_capacity(1 << 20, child.stdout.take().unwrap());
    let sessions: [Vec<Vec<u8>>; 2] = {
        let (mut a, mut b) = (Vec::with_capacity(n), Vec::with_capacity(n));
        for _ in 0..n {
            a.push(read_session(&mut r).ok_or("the driver's view ended early")?);
            b.push(read_session(&mut r).ok_or("the driver's view ended early")?);
        }
        [a, b]
    };
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("the driver failed: {status}"));
    }
    let gen_s = t0.elapsed().as_secs_f64();

    let lens: Vec<Vec<u64>> = sessions
        .iter()
        .map(|v| v.iter().map(|x| x.len() as u64).collect())
        .collect();
    let min_len = lens.iter().flatten().copied().min().unwrap() as usize;
    let max_len = lens.iter().flatten().copied().max().unwrap() as usize;
    let mut ps: Vec<f64> = Vec::new();
    let mut named = serde_json::Map::new();

    // Every bit of the first and of the last min_len bytes.
    for (label, from_end) in [("from_start", false), ("from_end", true)] {
        let mut ones = [vec![0u32; 8 * min_len], vec![0u32; 8 * min_len]];
        for (side, v) in sessions.iter().enumerate() {
            for x in v {
                let bytes = if from_end {
                    &x[x.len() - min_len..]
                } else {
                    &x[..min_len]
                };
                for (i, &byte) in bytes.iter().enumerate() {
                    let mut b = byte;
                    while b != 0 {
                        let j = b.trailing_zeros() as usize;
                        ones[side][8 * i + j] += 1;
                        b &= b - 1;
                    }
                }
            }
        }
        let mut min_p: f64 = 1.0;
        for (a, b) in ones[0].iter().zip(&ones[1]) {
            let pv = proportion(*a as u64, *b as u64, n as u64);
            min_p = min_p.min(pv);
            ps.push(pv);
        }
        named.insert(format!("min_p_bits_{label}"), json!(min_p));
    }
    let pv = ks(lens[0].clone(), lens[1].clone());
    named.insert("p_ks_length".into(), json!(pv));
    ps.push(pv);
    let weight = |v: &Vec<Vec<u8>>| -> Vec<u64> {
        v.iter()
            .map(|x| x.iter().map(|b| b.count_ones() as u64).sum())
            .collect()
    };
    let pv = ks(weight(&sessions[0]), weight(&sessions[1]));
    named.insert("p_ks_hamming_weight".into(), json!(pv));
    ps.push(pv);
    let mut min_w: f64 = 1.0;
    for j in 0..64 {
        let at = (j * (min_len - 2)) / 63;
        let word = |v: &Vec<Vec<u8>>| -> Vec<u64> {
            v.iter()
                .map(|x| u16::from_le_bytes([x[at], x[at + 1]]) as u64)
                .collect()
        };
        let pv = ks(word(&sessions[0]), word(&sessions[1]));
        min_w = min_w.min(pv);
        ps.push(pv);
    }
    named.insert("min_p_ks_words".into(), json!(min_w));

    let min = ps.iter().cloned().fold(1.0, f64::min);
    let size = ps.len();
    Ok(json!({
        "claim": "the issuer's view of a session does not depend on the message or on the leaves chosen",
        "would_show_it_wrong": "the issuer's view depends on the message or on the leaves chosen",
        "retrieval": format!("R4 with Sylvanite {}: the buyer's request, which is all the issuer receives in a purchase", suite.name()),
        "negative_control": if leak { "yes: each request starts with the buyer's first index, and the family must tell them apart" } else { "no" },
        "params": {"k": p.k, "a": p.a, "q": p.q},
        "sessions_per_message": n,
        "messages": "two fixed messages whose indices differ in every tree and in every bit of tree 0's index",
        "request_length": {"min": min_len, "max": max_len},
        "family_size": size,
        "statistics": Value::Object(named),
        "smallest_p": min,
        "bonferroni_p": (min * size as f64).min(1.0),
        "threshold": format!("the smallest p-value times the family size below {ALPHA} (Bonferroni), the family of Phase 1"),
        "told_apart": min * (size as f64) < ALPHA,
        "generation_s": gen_s,
    }))
}
