//! R4 end to end: the masks come from Pool's oblivious PRF, run by the driver
//! `ext/r4` (built by `ext/setup.sh`), and the rest of the purchase runs here
//! (`docs/spec/10-hash-ticket.md`, section 5.4).
//!
//! One run of the driver is one purchase. It runs Pool's preprocessing for
//! each PRF key, then one request and one response carrying the $16 k$ rows
//! of the buyer's $k$ masks, both over a localhost socket whose bytes it
//! counts. It checks every row against the PRF computed in the clear, and
//! writes the issuer's mask for every entry of every tree. Here the issuer
//! publishes the table of secrets under those masks, and the buyer takes its
//! $k$ entries from it, by downloading the table (R4-table) or by SimplePIR
//! with a hint kept for the key (R4-PIR), removes its masks, and checks each
//! leaf against its published hash.

use crate::fors::{H, Instance, leaf_hash};
use crate::retrieve::{Cost, Layout, r4_pir};
use crate::{N, Params};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

/// The driver: `POOL_R4` if set, otherwise `target/ext/bin/r4` beside the
/// `target/release/` this binary was built in.
pub fn driver() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("POOL_R4") {
        return Some(p.into());
    }
    let exe = std::env::current_exe().ok()?;
    let p = exe.parent()?.parent()?.join("ext").join("bin").join("r4");
    p.exists().then_some(p)
}

/// One run of the driver.
pub struct Oprf {
    /// The driver's report: bytes counted on its sockets, its times, and the
    /// rows it checked; the buyer's masks are taken out.
    pub report: Value,
    /// The issuer's mask for every entry, tree by tree.
    pub masks: Vec<H>,
    /// The buyer's mask for its entry in each tree.
    pub buyer: Vec<H>,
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

/// Runs the driver for indices `idx` of a key of shape `p`, with one PRF key
/// per tree, or one for all trees if `one`.
pub fn run(bin: &Path, p: &Params, idx: &[u32], one: bool) -> Result<Oprf, String> {
    let out = std::env::temp_dir().join(format!("ticket-hash-r4-{}.bin", std::process::id()));
    let list = idx.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let mut cmd = Command::new(bin);
    cmd.arg(p.k.to_string())
        .arg(p.a.to_string())
        .arg(list)
        .arg(&out);
    if one {
        cmd.arg("one");
    }
    let o = cmd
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
    let masks = raw.chunks_exact(N).map(|x| x.try_into().unwrap()).collect();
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

/// The issuer's public table: each secret under its mask.
pub fn table(inst: &Instance, masks: &[H]) -> Vec<H> {
    let t = inst.pk.params.t();
    masks
        .iter()
        .enumerate()
        .map(|(g, m)| {
            let x = &inst.trees[g / t].secrets[g % t];
            std::array::from_fn(|z| x[z] ^ m[z])
        })
        .collect()
}

/// The buyer's leaves from its entries and masks, each checked against the
/// published leaf hash. `None` if any fails.
pub fn unmask(
    inst: &Instance,
    leaves: &[Vec<H>],
    idx: &[u32],
    entries: &[H],
    buyer: &[H],
) -> Option<Vec<H>> {
    let p = inst.pk.params;
    (0..p.k as usize)
        .map(|c| {
            let x: H = std::array::from_fn(|z| entries[c][z] ^ buyer[c][z]);
            (leaf_hash(&p, &inst.pk.pp, c as u32, idx[c], &x) == leaves[c][idx[c] as usize])
                .then_some(x)
        })
        .collect()
}

/// R4 for one purchase, end to end, under each variant.
pub struct R4 {
    /// The leaves the buyer got; the same under both variants.
    pub got: Vec<H>,
    /// R4-table: the oblivious PRF per ticket, the table downloaded per key.
    pub table: Cost,
    /// R4-PIR: the oblivious PRF and $k$ SimplePIR queries per ticket.
    pub pir: Cost,
    /// The driver's report.
    pub report: Value,
}

/// Runs R4 for message `m` with the driver at `bin`.
pub fn r4(
    inst: &Instance,
    leaves: &[Vec<H>],
    m: &[u8],
    bin: &Path,
    one: bool,
    seed: [u8; 32],
    layout: Layout,
) -> Result<R4, String> {
    let p = inst.pk.params;
    let idx = inst.pk.indices(m);
    let o = run(bin, &p, &idx, one)?;
    if num(&o.report, &["rows_wrong"])? != 0.0 {
        return Err("the driver found rows that differ from the PRF".into());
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
    let issuer_s = num(&o.report, &["online", "server_s"])?;
    let buyer_s = num(&o.report, &["online", "client_s"])? + unmask_s;
    let issuer_per_key_s = num(&o.report, &["table", "issuer_s"])? + xor_s;
    let table_cost = Cost {
        up,
        down,
        per_key_down: 2 * p.table_bytes(),
        round_trips: 1,
        issuer_s,
        buyer_s,
        issuer_per_key_s,
        parts: vec![
            ("oprf_requests_up".into(), up),
            ("oprf_responses_down".into(), down),
            ("masked_table_per_key".into(), p.table_bytes()),
            ("leaf_hashes_per_key".into(), p.table_bytes()),
        ],
    };

    // The same entries by SimplePIR; r4_pir checks each against the table.
    let c = r4_pir(inst, &tab, m, seed, layout).ok_or("R4-PIR returned a wrong entry")?;
    let mut parts = vec![
        ("oprf_requests_up".into(), up),
        ("oprf_responses_down".into(), down),
    ];
    parts.extend(c.parts.iter().cloned());
    let pir_cost = Cost {
        up: up + c.up,
        down: down + c.down,
        per_key_down: c.per_key_down,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fors::Instance;

    #[test]
    fn a_wrong_mask_is_caught_by_the_leaf_hash() {
        let inst = Instance::new(Params::new(4, 6, 4), [3; N], [4; 32]);
        let leaves = inst.leaf_hashes();
        let p = inst.pk.params;
        let masks: Vec<H> = (0..p.k as usize * p.t())
            .map(|g| {
                crate::keccak256(&(g as u32).to_be_bytes())[..N]
                    .try_into()
                    .unwrap()
            })
            .collect();
        let tab = table(&inst, &masks);
        let idx = inst.pk.indices(&[1u8; 106]);
        let entries: Vec<H> = (0..p.k as usize)
            .map(|c| tab[c * p.t() + idx[c] as usize])
            .collect();
        let mut buyer: Vec<H> = (0..p.k as usize)
            .map(|c| masks[c * p.t() + idx[c] as usize])
            .collect();
        assert!(unmask(&inst, &leaves, &idx, &entries, &buyer).is_some());
        buyer[1][0] ^= 1;
        assert!(unmask(&inst, &leaves, &idx, &entries, &buyer).is_none());
    }
}
