//! `r4s`: R4 with Sylvanite's oblivious PRF inside one purchase of a `0x05`
//! ticket (`decisions/0031` on the branch `plan`).
//!
//! Sylvanite is note 000005 of `anthropics/crypto-notes` at commit
//! `a9d52cd52f439085d5bcb306a8c318cd258878e9` (MIT or CC0), which
//! `ext/setup.sh` fetches. This driver does Sylvanite's part of a purchase;
//! `crates/ticket-hash` does the rest.
//!
//! ```text
//! r4s purchase SUITE K A INDICES OUT SEED
//! r4s view SUITE K A INDICES_A INDICES_B SESSIONS LEAK
//! r4s alter SUITE TRIALS
//! ```
//!
//! `SUITE` is `b192` or `v192`. A key has `K` trees of `2^A` entries; one
//! Sylvanite key serves all of them, and entry `i` of tree `c` is evaluated
//! on `be32(c) || be32(i)` with an empty tag. Its mask is the first 18 bytes
//! of the 56-byte output.
//!
//! - `purchase` generates the issuer's key from `SEED` (56 bytes, hex),
//!   builds every entry's mask on all hardware threads and writes them to
//!   `OUT`, `K * 2^A * 18` bytes. It validates the key as the buyer, then
//!   carries the buyer's requests and the issuer's answers over a localhost
//!   socket whose bytes it counts. Each output is checked against the key's
//!   evaluator. It prints a JSON report.
//! - `view` writes, for each session, the request under `INDICES_A` and then
//!   the request under `INDICES_B`, each as a 4-byte little-endian length and
//!   the bytes. With `LEAK` = 1 each request starts with its first index, as
//!   a control that must be told apart.
//! - `alter` puts answers altered by the issuer to the buyer, `TRIALS` times,
//!   and prints how many the buyer accepted.

use serde_json::{Value, json};
use std::io::{BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::exit;
use std::time::Instant;
use sylvanite::rand_core::TryRng;
use sylvanite::{B192, Evaluator, PublicKey, Server, Suite, SysRng, V192};
use sylvanite_core::params::HW;
use sylvanite_core::params_ctx::{Ctx, F};
use sylvanite_core::{client, keygen, server, wire};

/// Bytes of a hash value in a `0x05` key.
const N: usize = 18;

fn fail(msg: &str) -> ! {
    eprintln!("r4s: {msg}");
    exit(2)
}

fn random_bytes(out: &mut [u8]) {
    SysRng
        .try_fill_bytes(out)
        .unwrap_or_else(|_| fail("no system randomness"));
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    random_bytes(&mut b);
    u64::from_le_bytes(b)
}

fn random_digest() -> [u64; HW] {
    std::array::from_fn(|_| random_u64())
}

/// The PRF's input for entry `i` of tree `c`.
fn input(c: u32, i: u32) -> [u8; 8] {
    let mut x = [0u8; 8];
    x[..4].copy_from_slice(&c.to_be_bytes());
    x[4..].copy_from_slice(&i.to_be_bytes());
    x
}

fn threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Every entry's mask, tree by tree, with the threads' time added up and the
/// wall time.
fn all_masks<S: Suite>(server: &Server<S>, k: u32, a: u32) -> (Vec<u8>, f64, f64) {
    let ek = server.evaluation_key();
    let total = (k as usize) << a;
    let nt = threads().min(total).max(1);
    let per = total.div_ceil(nt);
    let wall = Instant::now();
    let parts: Vec<(Vec<u8>, f64)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..nt)
            .map(|w| {
                let ek = &ek;
                s.spawn(move || {
                    let t = Instant::now();
                    let ev = Evaluator::<S>::from_bytes(ek).unwrap_or_else(|_| fail("evaluator"));
                    let (lo, hi) = (w * per, ((w + 1) * per).min(total));
                    let mut out = Vec::with_capacity((hi - lo) * N);
                    for g in lo..hi {
                        let (c, i) = ((g >> a) as u32, (g & ((1 << a) - 1)) as u32);
                        let y = ev
                            .evaluate(&input(c, i), b"")
                            .unwrap_or_else(|_| fail("evaluate"));
                        out.extend_from_slice(&y.as_bytes()[..N]);
                    }
                    (out, t.elapsed().as_secs_f64())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let wall_s = wall.elapsed().as_secs_f64();
    let cpu_s = parts.iter().map(|p| p.1).sum();
    let mut masks = Vec::with_capacity(total * N);
    for (p, _) in parts {
        masks.extend_from_slice(&p);
    }
    (masks, cpu_s, wall_s)
}

/// Writes frames as a count, then each frame's length and bytes, all
/// little-endian. Returns the bytes written.
fn send(stream: &mut TcpStream, frames: &[Vec<u8>]) -> usize {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(frames.len() as u32).to_le_bytes());
    for f in frames {
        buf.extend_from_slice(&(f.len() as u32).to_le_bytes());
        buf.extend_from_slice(f);
    }
    stream
        .write_all(&buf)
        .unwrap_or_else(|e| fail(&format!("send: {e}")));
    buf.len()
}

fn recv(stream: &mut TcpStream) -> (Vec<Vec<u8>>, usize) {
    let mut word = [0u8; 4];
    let mut read = |buf: &mut [u8]| {
        stream
            .read_exact(buf)
            .unwrap_or_else(|e| fail(&format!("recv: {e}")))
    };
    read(&mut word);
    let count = u32::from_le_bytes(word) as usize;
    let mut bytes = 4;
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        read(&mut word);
        let len = u32::from_le_bytes(word) as usize;
        let mut f = vec![0u8; len];
        read(&mut f);
        bytes += 4 + len;
        frames.push(f);
    }
    (frames, bytes)
}

fn purchase<S: Suite>(suite: &str, k: u32, a: u32, idx: &[u32], out: &Path, seed: &[u8]) -> Value {
    let groups = k as usize / S::OUTPUTS;
    if groups * S::OUTPUTS != k as usize {
        fail(&format!(
            "{suite} takes {} inputs a request; k = {k} is not a multiple",
            S::OUTPUTS
        ));
    }
    let seed: [u8; 56] = seed
        .try_into()
        .unwrap_or_else(|_| fail("the seed is 56 bytes"));

    // The issuer: its key, then every entry's mask.
    let t = Instant::now();
    let (server, pk) = Server::<S>::from_seed(&seed).unwrap_or_else(|_| fail("key generation"));
    let keygen_s = t.elapsed().as_secs_f64();
    let (masks, table_cpu_s, table_wall_s) = all_masks(&server, k, a);
    std::fs::write(out, &masks).unwrap_or_else(|e| fail(&format!("write masks: {e}")));

    // The buyer: the key's proof, checked once a key.
    let t = Instant::now();
    let key =
        PublicKey::<S>::validate_any(&pk).unwrap_or_else(|_| fail("the key does not validate"));
    let validate_s = t.elapsed().as_secs_f64();

    let inputs: Vec<[u8; 8]> = (0..k).map(|c| input(c, idx[c as usize])).collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| fail(&format!("bind: {e}")));
    let addr = listener.local_addr().unwrap();

    let (server_side, buyer_side) = std::thread::scope(|s| {
        let issuer = s.spawn(|| {
            let (mut stream, _) = listener
                .accept()
                .unwrap_or_else(|e| fail(&format!("accept: {e}")));
            stream.set_nodelay(true).ok();
            let (requests, got) = recv(&mut stream);
            let t = Instant::now();
            let answers: Vec<Vec<u8>> = requests
                .iter()
                .map(|r| {
                    server
                        .blind_evaluate(r, b"")
                        .unwrap_or_else(|_| fail("the issuer refused a request"))
                })
                .collect();
            let server_s = t.elapsed().as_secs_f64();
            let sent = send(&mut stream, &answers);
            (
                server_s,
                sent,
                got,
                requests.iter().map(Vec::len).sum::<usize>(),
                answers.iter().map(Vec::len).sum::<usize>(),
            )
        });
        let mut stream =
            TcpStream::connect(addr).unwrap_or_else(|e| fail(&format!("connect: {e}")));
        stream.set_nodelay(true).ok();
        let t = Instant::now();
        let mut requests = Vec::with_capacity(groups);
        let mut states = Vec::with_capacity(groups);
        for g in 0..groups {
            let refs: Vec<&[u8]> = inputs[g * S::OUTPUTS..(g + 1) * S::OUTPUTS]
                .iter()
                .map(|x| x.as_slice())
                .collect();
            let (r, st) = key
                .blind_batch(&refs, b"", &mut SysRng)
                .unwrap_or_else(|_| fail("blind"));
            requests.push(r);
            states.push(st);
        }
        let blind_s = t.elapsed().as_secs_f64();
        let client_sent = send(&mut stream, &requests);
        let (answers, client_got) = recv(&mut stream);
        let t = Instant::now();
        let mut outputs = Vec::with_capacity(k as usize);
        for (st, ans) in states.into_iter().zip(&answers) {
            outputs.extend(
                st.finalize_batch(ans)
                    .unwrap_or_else(|_| fail("finalize refused an answer")),
            );
        }
        let finalize_s = t.elapsed().as_secs_f64();
        (
            issuer.join().unwrap(),
            (blind_s, finalize_s, client_sent, client_got, outputs),
        )
    });
    let (server_s, server_sent, server_got, request_bytes, answer_bytes) = server_side;
    let (blind_s, finalize_s, client_sent, client_got, outputs) = buyer_side;
    if client_sent != server_got || server_sent != client_got {
        fail("the two ends of the socket disagree on the bytes");
    }

    // Every output against the evaluator, and its mask against the table's.
    let ev =
        Evaluator::<S>::from_bytes(&server.evaluation_key()).unwrap_or_else(|_| fail("evaluator"));
    let t_leaves = 1usize << a;
    let mut wrong = 0;
    let mut buyer_masks = Vec::with_capacity(k as usize);
    for (c, o) in outputs.iter().enumerate() {
        let y = ev
            .evaluate(&inputs[c], b"")
            .unwrap_or_else(|_| fail("evaluate"));
        let g = c * t_leaves + idx[c] as usize;
        if o.as_bytes() != y.as_bytes() || o.as_bytes()[..N] != masks[g * N..(g + 1) * N] {
            wrong += 1;
        }
        buyer_masks.push(hex::encode(&o.as_bytes()[..N]));
    }

    json!({
        "suite": suite,
        "k": k,
        "a": a,
        "inputs_per_request": S::OUTPUTS,
        "requests": groups,
        "pk_bytes": pk.len(),
        "key_ref_bytes": sylvanite::KEY_REF_LEN,
        "keygen_s": keygen_s,
        "validate_s": validate_s,
        "table": {
            "evaluations": (k as usize) << a,
            "threads": threads(),
            "issuer_cpu_s": table_cpu_s,
            "issuer_wall_s": table_wall_s,
        },
        "online": {
            "round_trips": 1,
            "client_sent": client_sent,
            "server_sent": server_sent,
            "request_bytes": request_bytes,
            "answer_bytes": answer_bytes,
            "framing_bytes": client_sent + server_sent - request_bytes - answer_bytes,
            "client_blind_s": blind_s,
            "client_finalize_s": finalize_s,
            "client_s": blind_s + finalize_s,
            "server_s": server_s,
        },
        "outputs_wrong": wrong,
        "buyer_masks": buyer_masks,
    })
}

fn view<S: Suite>(k: u32, a_idx: &[u32], b_idx: &[u32], sessions: usize, leak: bool) {
    if k as usize != S::OUTPUTS {
        fail("view takes one request a session: k must equal the suite's inputs a request");
    }
    let (_, pk) = Server::<S>::from_seed(&[7u8; 56]).unwrap_or_else(|_| fail("key generation"));
    let key = PublicKey::<S>::validate_any(&pk).unwrap_or_else(|_| fail("validate"));
    let request = |idx: &[u32]| {
        let ins: Vec<[u8; 8]> = (0..k).map(|c| input(c, idx[c as usize])).collect();
        let refs: Vec<&[u8]> = ins.iter().map(|x| x.as_slice()).collect();
        let (r, _) = key
            .blind_batch(&refs, b"", &mut SysRng)
            .unwrap_or_else(|_| fail("blind"));
        if leak {
            return [idx[0].to_be_bytes().as_slice(), &r].concat();
        }
        r
    };
    let mut out = BufWriter::new(std::io::stdout().lock());
    let nt = threads();
    let batch = 8;
    let mut done = 0;
    while done < sessions {
        let n = (sessions - done).min(nt * batch);
        let chunks: Vec<Vec<(Vec<u8>, Vec<u8>)>> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..n.div_ceil(batch))
                .map(|w| {
                    let m = batch.min(n - w * batch);
                    let request = &request;
                    s.spawn(move || (0..m).map(|_| (request(a_idx), request(b_idx))).collect())
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (ra, rb) in chunks.into_iter().flatten() {
            for r in [ra, rb] {
                out.write_all(&(r.len() as u32).to_le_bytes())
                    .unwrap_or_else(|_| exit(0));
                out.write_all(&r).unwrap_or_else(|_| exit(0));
            }
        }
        done += n;
    }
    out.flush().ok();
}

/// The four alterations of `decisions/0031`, item 6.
const KINDS: [&str; 4] = [
    "one_slot_scaled",
    "slots_scaled_with_probability_one_half",
    "decrypted_under_another_key",
    "one_bit_of_the_answer_flipped",
];

fn alter<S: Suite>(suite: &str, trials: usize) -> Value {
    let nt = threads().min(trials).max(1);
    let t0 = Instant::now();
    let per: Vec<([u64; 4], [u64; 4], u64, u64)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..nt)
            .map(|w| {
                s.spawn(move || {
                    let cx = Ctx::new(S::PARAMS);
                    let (pk, sk) =
                        keygen::generate(&cx, &random_digest()).unwrap_or_else(|_| fail("keygen"));
                    let key = keygen::validate(&cx, &pk).unwrap_or_else(|_| fail("validate"));
                    let srv = server::load_sk(&cx, &sk).unwrap_or_else(|_| fail("load"));
                    let (_, sk2) =
                        keygen::generate(&cx, &random_digest()).unwrap_or_else(|_| fail("keygen"));
                    let other = server::load_sk(&cx, &sk2).unwrap_or_else(|_| fail("load"));
                    let (mut tried, mut accepted) = ([0u64; 4], [0u64; 4]);
                    let (mut honest, mut honest_ok) = (0u64, 0u64);
                    let ct_len = 8 * wire::ct_words(&cx);
                    let mut trial = w;
                    while trial < trials {
                        let ins: Vec<Vec<u8>> = (0..S::OUTPUTS)
                            .map(|_| {
                                let mut x = vec![0u8; 8];
                                random_bytes(&mut x);
                                x
                            })
                            .collect();
                        let (request, st) = client::blind(&cx, &key, b"", ins, &random_digest())
                            .unwrap_or_else(|_| fail("blind"));
                        let (u, v) = server::verify_request(&cx, &key, b"", &request)
                            .unwrap_or_else(|| fail("the issuer refused an honest request"));
                        let ct = &request[..ct_len];
                        // Some requests are also answered honestly, as a
                        // control that the buyer accepts an honest answer:
                        // those whose trial number matches the thread's
                        // modulo 100, one in 25 on four threads.
                        if trial % 100 == w % 100 {
                            let z = server::decrypt(&cx, &srv.st, &u, &v);
                            honest += 1;
                            if client::finalize(
                                &cx,
                                &st,
                                &server::respond(&cx, &key.kid, b"", ct, &z),
                            )
                            .is_ok()
                            {
                                honest_ok += 1;
                            }
                        }
                        let kind = trial % 4;
                        let scale = |z: &mut Vec<F>, j: usize| {
                            let d = cx.fc.from_wide(&[2 + (random_u64() >> 2)]);
                            z[j] = cx.fc.mul(&z[j], &d);
                        };
                        let answer = match kind {
                            0 => {
                                let mut z = server::decrypt(&cx, &srv.st, &u, &v);
                                let j = (random_u64() % z.len() as u64) as usize;
                                scale(&mut z, j);
                                server::respond(&cx, &key.kid, b"", ct, &z)
                            }
                            1 => {
                                let mut z = server::decrypt(&cx, &srv.st, &u, &v);
                                let mut chosen: Vec<usize> =
                                    (0..z.len()).filter(|_| random_u64() & 1 == 1).collect();
                                if chosen.is_empty() {
                                    chosen.push((random_u64() % z.len() as u64) as usize);
                                }
                                for j in chosen {
                                    scale(&mut z, j);
                                }
                                server::respond(&cx, &key.kid, b"", ct, &z)
                            }
                            2 => {
                                let z = server::decrypt(&cx, &other.st, &u, &v);
                                server::respond(&cx, &key.kid, b"", ct, &z)
                            }
                            _ => {
                                let z = server::decrypt(&cx, &srv.st, &u, &v);
                                let mut r = server::respond(&cx, &key.kid, b"", ct, &z);
                                let bit = (random_u64() % (8 * r.len() as u64)) as usize;
                                r[bit / 8] ^= 1 << (bit % 8);
                                r
                            }
                        };
                        tried[kind] += 1;
                        if client::finalize(&cx, &st, &answer).is_ok() {
                            accepted[kind] += 1;
                        }
                        trial += nt;
                    }
                    (tried, accepted, honest, honest_ok)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut kinds = Vec::new();
    let (mut all_tried, mut all_accepted) = (0, 0);
    for (i, name) in KINDS.iter().enumerate() {
        let tried: u64 = per.iter().map(|p| p.0[i]).sum();
        let accepted: u64 = per.iter().map(|p| p.1[i]).sum();
        all_tried += tried;
        all_accepted += accepted;
        kinds.push(json!({"alteration": name, "trials": tried, "accepted": accepted}));
    }
    json!({
        "suite": suite,
        "inputs_per_request": S::OUTPUTS,
        "trials": all_tried,
        "accepted": all_accepted,
        "kinds": kinds,
        "honest_controls": per.iter().map(|p| p.2).sum::<u64>(),
        "honest_controls_accepted": per.iter().map(|p| p.3).sum::<u64>(),
        "threads": nt,
        "wall_s": t0.elapsed().as_secs_f64(),
    })
}

fn indices(s: &str) -> Vec<u32> {
    s.split(',')
        .map(|x| x.parse().unwrap_or_else(|_| fail("bad index")))
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = |i: usize| {
        args.get(i)
            .map(String::as_str)
            .unwrap_or_else(|| fail("missing argument"))
    };
    let num = |i: usize| -> u32 { a(i).parse().unwrap_or_else(|_| fail("bad number")) };
    let suite = a(1);
    let report = match (a(0), suite) {
        ("purchase", _) => {
            let (k, h) = (num(2), num(3));
            let idx = indices(a(4));
            if idx.len() != k as usize || idx.iter().any(|&i| i >> h != 0) {
                fail("the indices do not fit the key's shape");
            }
            let seed = hex::decode(a(6)).unwrap_or_else(|_| fail("bad seed"));
            let out = Path::new(a(5));
            match suite {
                "b192" => purchase::<B192>(suite, k, h, &idx, out, &seed),
                "v192" => purchase::<V192>(suite, k, h, &idx, out, &seed),
                _ => fail("the suite is b192 or v192"),
            }
        }
        ("view", _) => {
            let (k, sessions) = (num(2), num(6) as usize);
            let (ia, ib) = (indices(a(4)), indices(a(5)));
            let leak = a(7) == "1";
            match suite {
                "b192" => view::<B192>(k, &ia, &ib, sessions, leak),
                "v192" => view::<V192>(k, &ia, &ib, sessions, leak),
                _ => fail("the suite is b192 or v192"),
            }
            return;
        }
        ("alter", _) => {
            let trials = num(2) as usize;
            match suite {
                "b192" => alter::<B192>(suite, trials),
                "v192" => alter::<V192>(suite, trials),
                _ => fail("the suite is b192 or v192"),
            }
        }
        _ => fail("usage: r4s purchase|view|alter SUITE ..."),
    };
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}
