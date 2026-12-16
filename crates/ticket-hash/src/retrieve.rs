//! The private retrievals by which a buyer fetches its $k$ leaves
//! (`docs/spec/10-hash-ticket.md`, section 5). Each runs here with the issuer
//! and the buyer in one process, every message serialized and counted.
//!
//! - **R1, the whole masked table.** For each tree $c$ and bit position $b$
//!   the issuer holds two 16-byte keys, the outputs of one random oblivious
//!   transfer (`ot`), of which the buyer gets the one its index's bit picks.
//!   Entry $i$ of tree $c$ is masked by
//!   `keccak256(TAG || be32(c) || be32(i) || K_{c,0,i_0} || ... || K_{c,a-1,i_{a-1}})[..18]`,
//!   bits taken from the most significant. Naor and Pinkas give this
//!   construction (Journal of Cryptology 18(1), 2005); the keys are fresh
//!   for each purchase. The issuer sends the whole masked table.
//! - **R2, R1's masks and SimplePIR.** The buyer fetches its $k$ masked
//!   entries by `ticket_read::pir`. The table changes with each purchase,
//!   so its hint does too, and is sent with the answers.
//! - **R4's table, fixed for the key.** Each entry is masked once by a PRF
//!   under the issuer's key and the table is public: a buyer downloads it
//!   once per key, or fetches entries by SimplePIR with a hint it keeps for
//!   the key. The masks themselves come from an oblivious PRF, measured
//!   outside this crate.

use crate::fors::{H, Instance, leaf_hash};
use crate::{N, Params, ot};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use sha3::{Digest, Keccak256};
use std::time::Instant;
use ticket_read::pir;

/// The mask's domain tag.
pub const TAG: &[u8] = b"ETH_BLIND_GAS_FORS_MASK_V1";

/// Bit $b$ of index $i$, from the most significant of $a$ bits.
fn bit(a: u32, i: u32, b: u32) -> usize {
    ((i >> (a - 1 - b)) & 1) as usize
}

/// The mask of entry `i` of tree `c` under the keys for its bits.
pub fn mask(c: u32, i: u32, keys: impl Iterator<Item = [u8; 16]>) -> H {
    let mut h = Keccak256::new();
    h.update(TAG);
    h.update(c.to_be_bytes());
    h.update(i.to_be_bytes());
    for k in keys {
        h.update(k);
    }
    h.finalize()[..N].try_into().unwrap()
}

fn threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// The masked table, tree after tree: `keys[c * a + b][v]` is the key for
/// bit $b$ of tree $c$ equal to $v$.
pub fn masked_table(inst: &Instance, keys: &[[[u8; 16]; 2]]) -> Vec<H> {
    let p = inst.pk.params;
    let t = p.t();
    let mut out = vec![[0u8; N]; p.k as usize * t];
    let per = out.len().div_ceil(threads());
    std::thread::scope(|s| {
        for (w, chunk) in out.chunks_mut(per).enumerate() {
            s.spawn(move || {
                for (j, e) in chunk.iter_mut().enumerate() {
                    let g = w * per + j;
                    let (c, i) = ((g / t) as u32, (g % t) as u32);
                    let m = mask(
                        c,
                        i,
                        (0..p.a).map(|b| keys[(c * p.a + b) as usize][bit(p.a, i, b)]),
                    );
                    let x = &inst.trees[c as usize].secrets[i as usize];
                    for z in 0..N {
                        e[z] = x[z] ^ m[z];
                    }
                }
            });
        }
    });
    out
}

/// Where the entries sit in a SimplePIR matrix: each entry down one column,
/// `per_col` entries to a column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub rows: usize,
    pub cols: usize,
    pub per_col: usize,
}

impl Layout {
    /// The layout for `entries` entries that minimises
    /// `hint_weight * hint + queries * (query + answer)` bytes, where the
    /// hint is `rows * 1024` words and a query and its answer are
    /// `cols + rows` words.
    pub fn best(entries: usize, queries: usize, hint_weight: f64) -> Self {
        let mut best: Option<(f64, Layout)> = None;
        let mut per_col = 1usize;
        while per_col <= entries {
            let rows = per_col * N;
            let cols = entries.div_ceil(per_col);
            let cost = 4.0
                * (hint_weight * (rows * pir::N) as f64 + queries as f64 * (cols + rows) as f64);
            if best.is_none_or(|(b, _)| cost < b) {
                best = Some((
                    cost,
                    Layout {
                        rows,
                        cols,
                        per_col,
                    },
                ));
            }
            per_col = if per_col < 64 {
                per_col + 1
            } else {
                per_col * 9 / 8
            };
        }
        best.unwrap().1
    }

    /// The column and first row of global entry `g`.
    pub fn place(&self, g: usize) -> (usize, usize) {
        (g / self.per_col, (g % self.per_col) * N)
    }

    pub fn db(&self, entries: &[H]) -> pir::Db {
        let mut data = vec![0u8; self.rows * self.cols];
        for (g, e) in entries.iter().enumerate() {
            let (col, row) = self.place(g);
            for z in 0..N {
                data[(row + z) * self.cols + col] = e[z];
            }
        }
        pir::Db {
            rows: self.rows,
            cols: self.cols,
            data,
        }
    }
}

fn centred(v: u8) -> u32 {
    (v as i32 - 128) as u32
}

/// SimplePIR's hint $D A$, in blocks of rows across threads, with the same
/// result as `ticket_read::pir::hint`.
pub fn hint(db: &pir::Db, a: &[u32]) -> Vec<u32> {
    const BLOCK: usize = 32;
    let n = pir::N;
    let mut h = vec![0u32; db.rows * n];
    let per = (db.rows.div_ceil(threads())).div_ceil(BLOCK) * BLOCK;
    std::thread::scope(|s| {
        for (w, chunk) in h.chunks_mut(per * n).enumerate() {
            s.spawn(move || {
                let r0 = w * per;
                let rows = chunk.len() / n;
                for rb in (0..rows).step_by(BLOCK) {
                    let rend = (rb + BLOCK).min(rows);
                    for c in 0..db.cols {
                        let ac = &a[c * n..(c + 1) * n];
                        for r in rb..rend {
                            let d = centred(db.data[(r0 + r) * db.cols + c]);
                            let row = &mut chunk[r * n..(r + 1) * n];
                            for k in 0..n {
                                row[k] = row[k].wrapping_add(d.wrapping_mul(ac[k]));
                            }
                        }
                    }
                }
            });
        }
    });
    h
}

/// The answers to several queries at once, rows across threads.
pub fn answers(db: &pir::Db, queries: &[Vec<u32>]) -> Vec<Vec<u32>> {
    let mut out = vec![vec![0u32; db.rows]; queries.len()];
    let mut flat = vec![0u32; db.rows * queries.len()];
    let per = db.rows.div_ceil(threads());
    std::thread::scope(|s| {
        for (w, chunk) in flat.chunks_mut(per * queries.len()).enumerate() {
            s.spawn(move || {
                for (j, x) in chunk.iter_mut().enumerate() {
                    let (r, qi) = (w * per + j / queries.len(), j % queries.len());
                    let row = &db.data[r * db.cols..(r + 1) * db.cols];
                    let q = &queries[qi];
                    *x = row.iter().zip(q).fold(0u32, |acc, (&d, &qc)| {
                        acc.wrapping_add(centred(d).wrapping_mul(qc))
                    });
                }
            });
        }
    });
    for (j, x) in flat.into_iter().enumerate() {
        out[j % queries.len()][j / queries.len()] = x;
    }
    out
}

/// What one retrieval cost.
#[derive(Clone, Debug, Default)]
pub struct Cost {
    /// Bytes the buyer sends for one ticket.
    pub up: usize,
    /// Bytes the buyer receives for one ticket.
    pub down: usize,
    /// Bytes the buyer receives once per key: the leaf hashes, and for R4 the
    /// public table or its hint.
    pub per_key_down: usize,
    /// Round trips for one ticket.
    pub round_trips: u32,
    /// Seconds of the issuer's work for one ticket.
    pub issuer_s: f64,
    /// Seconds of the buyer's work for one ticket.
    pub buyer_s: f64,
    /// Seconds of the issuer's work once per key, beyond building the
    /// instance.
    pub issuer_per_key_s: f64,
    /// The parts, named, in bytes.
    pub parts: Vec<(String, usize)>,
}

/// What the issuer saw from the buyer in one session: every byte the buyer
/// sent, in order.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub ot: Vec<u8>,
    pub queries: Vec<u8>,
}

/// The buyer's side of the key transfers for the indices `idx`.
pub(crate) fn buyer_ots(
    p: &Params,
    sid: &[u8],
    idx: &[u32],
    rng: &mut ChaCha20Rng,
) -> (Vec<ot::Receiver>, Vec<u8>) {
    let mut rs = Vec::with_capacity((p.k * p.a) as usize);
    let mut msg = Vec::with_capacity((p.k * p.a) as usize * ot::RECEIVER_BYTES);
    for c in 0..p.k {
        for b in 0..p.a {
            let (r, m) = ot::receive(
                &transfer_id(sid, c, b),
                bit(p.a, idx[c as usize], b) as u8,
                rng,
            );
            rs.push(r);
            msg.extend_from_slice(&m);
        }
    }
    (rs, msg)
}

fn transfer_id(sid: &[u8], c: u32, b: u32) -> Vec<u8> {
    let mut v = sid.to_vec();
    v.extend_from_slice(&c.to_be_bytes());
    v.extend_from_slice(&b.to_be_bytes());
    v
}

/// The issuer's two keys for each transfer.
type Keys = Vec<[[u8; 16]; 2]>;

/// The issuer's side: its keys and its answer. `None` on a malformed message.
fn issuer_ots(
    p: &Params,
    sid: &[u8],
    msg: &[u8],
    rng: &mut ChaCha20Rng,
) -> Option<(Keys, Vec<u8>)> {
    let n = (p.k * p.a) as usize;
    if msg.len() != n * ot::RECEIVER_BYTES {
        return None;
    }
    let mut keys = Vec::with_capacity(n);
    let mut out = Vec::with_capacity(n * ot::SENDER_BYTES);
    for c in 0..p.k {
        for b in 0..p.a {
            let j = (c * p.a + b) as usize;
            let (ans, k) = ot::send(
                &transfer_id(sid, c, b),
                &msg[j * ot::RECEIVER_BYTES..(j + 1) * ot::RECEIVER_BYTES],
                rng,
            )?;
            keys.push(k);
            out.extend_from_slice(&ans);
        }
    }
    Some((keys, out))
}

fn buyer_keys(p: &Params, rs: &[ot::Receiver], answer: &[u8]) -> Option<Vec<[u8; 16]>> {
    (0..(p.k * p.a) as usize)
        .map(|j| rs[j].finish(&answer[j * ot::SENDER_BYTES..(j + 1) * ot::SENDER_BYTES]))
        .collect()
}

/// Unmasks and checks the buyer's entries against the published leaf hashes.
fn unmask(
    inst_pk: &crate::fors::PublicKey,
    leaves: &[Vec<H>],
    idx: &[u32],
    entries: &[H],
    keys: &[[u8; 16]],
) -> Option<Vec<H>> {
    let p = inst_pk.params;
    let mut out = Vec::with_capacity(p.k as usize);
    for c in 0..p.k {
        let i = idx[c as usize];
        let m = mask(c, i, (0..p.a).map(|b| keys[(c * p.a + b) as usize]));
        let mut x = entries[c as usize];
        for z in 0..N {
            x[z] ^= m[z];
        }
        if leaf_hash(&p, &inst_pk.pp, c, i, &x) != leaves[c as usize][i as usize] {
            return None;
        }
        out.push(x);
    }
    Some(out)
}

/// R1 for one purchase: the buyer's leaves for `m`, the cost, and the view.
pub fn r1(
    inst: &Instance,
    leaves: &[Vec<H>],
    m: &[u8],
    seed: [u8; 32],
) -> Option<(Vec<H>, Cost, View)> {
    let p = inst.pk.params;
    let mut brng = ChaCha20Rng::from_seed(seed);
    let mut irng = ChaCha20Rng::from_seed(crate::keccak256(&seed));
    let sid = crate::keccak256(&[&seed[..], b"sid"].concat());
    let idx = inst.pk.indices(m);

    let t0 = Instant::now();
    let (rs, up) = buyer_ots(&p, &sid, &idx, &mut brng);
    let mut buyer_s = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let (keys, ot_down) = issuer_ots(&p, &sid, &up, &mut irng)?;
    let table = masked_table(inst, &keys);
    let issuer_s = t1.elapsed().as_secs_f64();

    let t2 = Instant::now();
    let mine = buyer_keys(&p, &rs, &ot_down)?;
    let entries: Vec<H> = (0..p.k)
        .map(|c| table[c as usize * p.t() + idx[c as usize] as usize])
        .collect();
    let got = unmask(&inst.pk, leaves, &idx, &entries, &mine)?;
    buyer_s += t2.elapsed().as_secs_f64();

    let down = ot_down.len() + table.len() * N;
    let cost = Cost {
        up: up.len(),
        down,
        per_key_down: p.table_bytes(),
        round_trips: 1,
        issuer_s,
        buyer_s,
        issuer_per_key_s: 0.0,
        parts: vec![
            ("ot_up".into(), up.len()),
            ("ot_down".into(), ot_down.len()),
            ("table_down".into(), table.len() * N),
            ("leaf_hashes_per_key".into(), p.table_bytes()),
        ],
    };
    Some((
        got,
        cost,
        View {
            ot: up,
            queries: vec![],
        },
    ))
}

/// R2 for one purchase.
pub fn r2(
    inst: &Instance,
    leaves: &[Vec<H>],
    m: &[u8],
    seed: [u8; 32],
    layout: Layout,
) -> Option<(Vec<H>, Cost, View)> {
    let p = inst.pk.params;
    let mut brng = ChaCha20Rng::from_seed(seed);
    let mut irng = ChaCha20Rng::from_seed(crate::keccak256(&seed));
    let sid = crate::keccak256(&[&seed[..], b"sid"].concat());
    let a_seed = crate::keccak256(b"ETH_BLIND_GAS_FORS_PIR_A");
    let idx = inst.pk.indices(m);

    // The public matrix A depends only on the layout: both sides expand it
    // from a fixed seed, once.
    let a = pir::matrix_a(&a_seed, layout.cols);

    let t0 = Instant::now();
    let (rs, ot_up) = buyer_ots(&p, &sid, &idx, &mut brng);
    let mut secrets = Vec::with_capacity(p.k as usize);
    let mut queries = Vec::with_capacity(p.k as usize);
    for c in 0..p.k {
        let (col, _) = layout.place(c as usize * p.t() + idx[c as usize] as usize);
        let mut qs = [0u8; 32];
        brng.fill_bytes(&mut qs);
        let (s, q) = pir::query(&a, layout.cols, col, qs);
        secrets.push(s);
        queries.push(q);
    }
    let mut buyer_s = t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    let (keys, ot_down) = issuer_ots(&p, &sid, &ot_up, &mut irng)?;
    let table = masked_table(inst, &keys);
    let db = layout.db(&table);
    let h = hint(&db, &a);
    let ans = answers(&db, &queries);
    let issuer_s = t1.elapsed().as_secs_f64();

    let t2 = Instant::now();
    let mine = buyer_keys(&p, &rs, &ot_down)?;
    let mut entries = Vec::with_capacity(p.k as usize);
    for c in 0..p.k as usize {
        let column = pir::recover(&h, &secrets[c], &ans[c]);
        let (_, row) = layout.place(c * p.t() + idx[c] as usize);
        entries.push(column[row..row + N].try_into().unwrap());
    }
    let got = unmask(&inst.pk, leaves, &idx, &entries, &mine)?;
    buyer_s += t2.elapsed().as_secs_f64();

    let q_bytes = p.k as usize * layout.cols * 4;
    let a_bytes = p.k as usize * layout.rows * 4;
    let h_bytes = layout.rows * pir::N * 4;
    let query_view: Vec<u8> = queries.iter().flat_map(|q| pir::to_bytes(q)).collect();
    let cost = Cost {
        up: ot_up.len() + q_bytes,
        down: ot_down.len() + h_bytes + a_bytes,
        per_key_down: p.table_bytes(),
        round_trips: 1,
        issuer_s,
        buyer_s,
        issuer_per_key_s: 0.0,
        parts: vec![
            ("ot_up".into(), ot_up.len()),
            ("pir_queries_up".into(), q_bytes),
            ("ot_down".into(), ot_down.len()),
            ("pir_hint_down".into(), h_bytes),
            ("pir_answers_down".into(), a_bytes),
            ("leaf_hashes_per_key".into(), p.table_bytes()),
        ],
    };
    Some((
        got,
        cost,
        View {
            ot: ot_up,
            queries: query_view,
        },
    ))
}

/// R4's public table under a PRF of the same shape as the oblivious PRF's
/// (`docs/spec/10-hash-ticket.md`, section 5.4): here keccak256 of the PRF
/// key and the entry's position stands in for it, since only the table's
/// size and the PIR's cost are measured in this crate.
pub fn r4_table(inst: &Instance, key: &[u8; 32]) -> Vec<H> {
    let p = inst.pk.params;
    let t = p.t();
    let mut out = vec![[0u8; N]; p.k as usize * t];
    let per = out.len().div_ceil(threads());
    std::thread::scope(|s| {
        for (w, chunk) in out.chunks_mut(per).enumerate() {
            s.spawn(move || {
                for (j, e) in chunk.iter_mut().enumerate() {
                    let g = w * per + j;
                    let (c, i) = ((g / t) as u32, (g % t) as u32);
                    let m = mask(
                        c,
                        i,
                        std::iter::once(key[..16].try_into().unwrap())
                            .chain(std::iter::once(key[16..].try_into().unwrap())),
                    );
                    let x = &inst.trees[c as usize].secrets[i as usize];
                    for z in 0..N {
                        e[z] = x[z] ^ m[z];
                    }
                }
            });
        }
    });
    out
}

/// R4's table part by SimplePIR with a hint kept for the key: the cost of
/// fetching $k$ entries, per ticket, and the hint, per key.
pub fn r4_pir(
    inst: &Instance,
    table: &[H],
    m: &[u8],
    seed: [u8; 32],
    layout: Layout,
) -> Option<Cost> {
    let p = inst.pk.params;
    let mut brng = ChaCha20Rng::from_seed(seed);
    let a = pir::matrix_a(&crate::keccak256(b"ETH_BLIND_GAS_FORS_PIR_A"), layout.cols);
    let idx = inst.pk.indices(m);
    let db = layout.db(table);
    let t_key = Instant::now();
    let h = hint(&db, &a);
    let issuer_per_key_s = t_key.elapsed().as_secs_f64();

    let t0 = Instant::now();
    let mut secrets = Vec::new();
    let mut queries = Vec::new();
    for c in 0..p.k {
        let (col, _) = layout.place(c as usize * p.t() + idx[c as usize] as usize);
        let mut qs = [0u8; 32];
        brng.fill_bytes(&mut qs);
        let (s, q) = pir::query(&a, layout.cols, col, qs);
        secrets.push(s);
        queries.push(q);
    }
    let mut buyer_s = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let ans = answers(&db, &queries);
    let issuer_s = t1.elapsed().as_secs_f64();
    let t2 = Instant::now();
    for c in 0..p.k as usize {
        let column = pir::recover(&h, &secrets[c], &ans[c]);
        let (_, row) = layout.place(c * p.t() + idx[c] as usize);
        let got: H = column[row..row + N].try_into().unwrap();
        if got != table[c * p.t() + idx[c] as usize] {
            return None;
        }
    }
    buyer_s += t2.elapsed().as_secs_f64();
    let q_bytes = p.k as usize * layout.cols * 4;
    let a_bytes = p.k as usize * layout.rows * 4;
    let h_bytes = layout.rows * pir::N * 4;
    Some(Cost {
        up: q_bytes,
        down: a_bytes,
        per_key_down: p.table_bytes() + h_bytes,
        round_trips: 1,
        issuer_s,
        buyer_s,
        issuer_per_key_s,
        parts: vec![
            ("pir_queries_up".into(), q_bytes),
            ("pir_answers_down".into(), a_bytes),
            ("pir_hint_per_key".into(), h_bytes),
            ("leaf_hashes_per_key".into(), p.table_bytes()),
        ],
    })
}

/// The authentication paths by SimplePIR on the public tree, in place of
/// downloading every leaf hash: for each height $z < a$, one database holds
/// every tree's nodes at that height, and the buyer fetches the sibling of
/// its node in each tree. The hints depend on the key alone.
pub fn paths_pir(inst: &Instance, m: &[u8], seed: [u8; 32]) -> Option<Cost> {
    let p = inst.pk.params;
    let mut brng = ChaCha20Rng::from_seed(seed);
    let idx = inst.pk.indices(m);
    let mut cost = Cost {
        round_trips: 1,
        ..Cost::default()
    };
    let (mut q_bytes, mut a_bytes, mut h_bytes) = (0, 0, 0);
    for z in 0..p.a as usize {
        let width = p.t() >> z;
        let nodes: Vec<H> = inst
            .trees
            .iter()
            .flat_map(|tr| tr.levels[z].iter().copied())
            .collect();
        let layout = Layout::best(nodes.len(), p.k as usize, 1.0);
        let a = pir::matrix_a(
            &crate::keccak256(
                &[
                    b"ETH_BLIND_GAS_FORS_PATH_A".as_slice(),
                    &(z as u32).to_be_bytes(),
                ]
                .concat(),
            ),
            layout.cols,
        );
        let db = layout.db(&nodes);
        let t_key = Instant::now();
        let h = hint(&db, &a);
        cost.issuer_per_key_s += t_key.elapsed().as_secs_f64();

        let t0 = Instant::now();
        let mut secrets = Vec::with_capacity(p.k as usize);
        let mut queries = Vec::with_capacity(p.k as usize);
        let want: Vec<usize> = (0..p.k as usize)
            .map(|c| c * width + ((idx[c] >> z) ^ 1) as usize)
            .collect();
        for &g in &want {
            let mut qs = [0u8; 32];
            brng.fill_bytes(&mut qs);
            let (s, q) = pir::query(&a, layout.cols, layout.place(g).0, qs);
            secrets.push(s);
            queries.push(q);
        }
        cost.buyer_s += t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        let ans = answers(&db, &queries);
        cost.issuer_s += t1.elapsed().as_secs_f64();
        let t2 = Instant::now();
        for (c, &g) in want.iter().enumerate() {
            let column = pir::recover(&h, &secrets[c], &ans[c]);
            let (_, row) = layout.place(g);
            if column[row..row + N] != nodes[g] {
                return None;
            }
        }
        cost.buyer_s += t2.elapsed().as_secs_f64();
        q_bytes += p.k as usize * layout.cols * 4;
        a_bytes += p.k as usize * layout.rows * 4;
        h_bytes += layout.rows * pir::N * 4;
    }
    cost.up = q_bytes;
    cost.down = a_bytes;
    cost.per_key_down = h_bytes;
    cost.parts = vec![
        ("path_queries_up".into(), q_bytes),
        ("path_answers_down".into(), a_bytes),
        ("path_hints_per_key".into(), h_bytes),
    ];
    Some(cost)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fors::{encode_sigma, levels_from_leaves, verify};

    fn inst() -> Instance {
        Instance::new(Params::new(4, 6, 2), [5u8; N], [6u8; 32])
    }

    fn sigma(inst: &Instance, leaves: &[Vec<H>], m: &[u8], got: &[H]) -> Vec<u8> {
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

    #[test]
    fn r1_gives_a_ticket_that_verifies() {
        let inst = inst();
        let leaves = inst.leaf_hashes();
        let m = [1u8; 106];
        let (got, cost, view) = r1(&inst, &leaves, &m, [3; 32]).unwrap();
        assert!(verify(
            &inst.pk.encode(),
            &m,
            &sigma(&inst, &leaves, &m, &got)
        ));
        assert_eq!(view.ot.len(), (4 * 6) * ot::RECEIVER_BYTES);
        assert_eq!(
            cost.down,
            24 * ot::SENDER_BYTES + inst.pk.params.table_bytes()
        );
    }

    #[test]
    fn r2_gives_a_ticket_that_verifies() {
        let inst = inst();
        let leaves = inst.leaf_hashes();
        let m = [2u8; 106];
        let p = inst.pk.params;
        let layout = Layout::best(p.k as usize * p.t(), p.k as usize, 1.0);
        let (got, _, _) = r2(&inst, &leaves, &m, [4; 32], layout).unwrap();
        assert!(verify(
            &inst.pk.encode(),
            &m,
            &sigma(&inst, &leaves, &m, &got)
        ));
    }

    #[test]
    fn paths_by_pir_match_the_tree() {
        assert!(paths_pir(&inst(), &[6u8; 106], [7; 32]).is_some());
    }

    #[test]
    fn r4_pir_returns_the_entries() {
        let inst = inst();
        let p = inst.pk.params;
        let table = r4_table(&inst, &[8; 32]);
        let layout = Layout::best(p.k as usize * p.t(), p.k as usize, 0.0);
        assert!(r4_pir(&inst, &table, &[3u8; 106], [5; 32], layout).is_some());
    }

    #[test]
    fn the_parallel_hint_matches_the_reference() {
        let entries: Vec<H> = (0..500u32)
            .map(|i| crate::keccak256(&i.to_be_bytes())[..N].try_into().unwrap())
            .collect();
        let layout = Layout {
            rows: 4 * N,
            cols: 125,
            per_col: 4,
        };
        let db = layout.db(&entries);
        let a = pir::matrix_a(&[1; 32], layout.cols);
        assert_eq!(hint(&db, &a), pir::hint(&db, &a));
        let q: Vec<u32> = (0..layout.cols as u32).collect();
        assert_eq!(
            answers(&db, std::slice::from_ref(&q))[0],
            pir::answer(&db, &q)
        );
    }

    #[test]
    fn a_wrong_key_is_caught_by_the_leaf_hash() {
        let inst = inst();
        let leaves = inst.leaf_hashes();
        let p = inst.pk.params;
        let idx = inst.pk.indices(&[9u8; 106]);
        let keys = vec![[[1u8; 16], [2u8; 16]]; (p.k * p.a) as usize];
        let table = masked_table(&inst, &keys);
        let entries: Vec<H> = (0..p.k)
            .map(|c| table[c as usize * p.t() + idx[c as usize] as usize])
            .collect();
        let right: Vec<[u8; 16]> = (0..p.k * p.a)
            .map(|j| keys[j as usize][bit(p.a, idx[(j / p.a) as usize], j % p.a)])
            .collect();
        assert!(unmask(&inst.pk, &leaves, &idx, &entries, &right).is_some());
        let mut wrong = right.clone();
        wrong[0][0] ^= 1;
        assert!(unmask(&inst.pk, &leaves, &idx, &entries, &wrong).is_none());
    }
}
