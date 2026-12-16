//! The issuer daemon: a committee that watches the issuer contract on one or
//! more chains, answers the purchases under its keys in the order they were
//! made, and posts the answers in batches (`docs/spec/03-issuance.md`,
//! section 3).
//!
//! ```text
//! POSTER_KEY=0x... ticket-issuerd CONFIG.json
//! ```
//!
//! The committee is replayed from its history, a key generation and then
//! reshares (`ticket_issuer::dkg::replay`); the last committee serves. Each
//! member runs in a thread of its own and holds only its own share: it
//! returns its partial answer signed with its identity key. The coordinator
//! checks every partial answer against the member's public share, blames a
//! member whose signed answer is wrong, combines a quorum of correct ones,
//! checks the result against the key as the contract does, and posts.
//!
//! The configuration:
//!
//! ```text
//! {
//!   "history": "4:1:71/5:2:72",
//!   "chains": [{"name": "anvil", "rpc": "http://127.0.0.1:8545",
//!               "chain_id": 31337, "issuer": "0x...", "chis": ["0x..."],
//!               "from_block": 0}],
//!   "batch_max": 16, "batch_wait_ms": 2000, "poll_ms": 250,
//!   "faulty": [1],                  members that answer wrongly, for blame
//!   "refuse_buyers": ["0x..."],     a policy at purchase: never answered
//!   "log": "target/phase-5/daemon.jsonl"
//! }
//! ```
//!
//! The poster's key comes from the environment as `POSTER_KEY`: on a local
//! chain, a development key. It is never printed. Every event is one JSON
//! line in the log, flushed as it is written.

use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Write,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use ticket_core::{
    G1, bls,
    encoding::{decode_g1, encode_g1, encode_g2},
};
use ticket_issuer::{
    blame::{self, PublicCommittee, SignedPartial},
    chain::{self, ChainError, Node, Tx, hex0x, quantity, quantity128, unhex},
    dkg,
};

fn fail(msg: &str) -> ! {
    eprintln!("ticket-issuerd: {msg}");
    std::process::exit(1)
}

struct Log {
    file: File,
    start: Instant,
}

impl Log {
    fn event(&mut self, kind: &str, mut body: Value) {
        body["event"] = json!(kind);
        body["t_ms"] = json!(self.start.elapsed().as_millis() as u64);
        body["unix_ms"] = json!(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        );
        let _ = writeln!(self.file, "{body}");
        let _ = self.file.flush();
    }
}

/// A request to a member: answer purchase `id` of key `chi`.
struct Ask {
    chi: [u8; 32],
    id: u64,
    request: G1,
    reply: mpsc::Sender<SignedPartial>,
}

/// Starts each member in a thread of its own, holding its own share.
fn start_members(committee: &dkg::Committee, faulty: &BTreeSet<u32>) -> Vec<mpsc::Sender<Ask>> {
    let wrong_point = bls::hash(b"eth-blind-gas: a faulty member answers another point");
    (0..committee.size() as u32)
        .map(|i| {
            let (tx, rx) = mpsc::channel::<Ask>();
            let share = committee.shares[i as usize].clone();
            let identity = committee.members[i as usize].clone();
            let is_faulty = faulty.contains(&i);
            thread::spawn(move || {
                for ask in rx {
                    let point = if is_faulty { wrong_point } else { ask.request };
                    let value = bls::answer(&share, &point).value;
                    let p =
                        SignedPartial::sign(&identity, i, ask.chi, ask.id, &ask.request, &value);
                    let _ = ask.reply.send(p);
                }
            });
            tx
        })
        .collect()
}

struct Open {
    chi: [u8; 32],
    request: [u8; 128],
    buyer: [u8; 20],
    block: u64,
    seen: Instant,
}

struct Chain {
    name: String,
    node: Node,
    chain_id: u64,
    issuer: [u8; 20],
    chis: BTreeSet<[u8; 32]>,
    next_block: u64,
    open: BTreeMap<u64, Open>,
    refused: BTreeSet<u64>,
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| fail(&format!("expected {N} bytes: {s}")))
}

fn topic_hex(t: &[u8; 32]) -> String {
    hex0x(t)
}

/// Reads the new purchases, answers and expiries.
fn scan(c: &mut Chain, log: &mut Log, refuse: &BTreeSet<[u8; 20]>) -> Result<(), ChainError> {
    let latest = c.node.block_number()?;
    if latest < c.next_block {
        return Ok(());
    }
    let bought = chain::topic("Bought(uint256,bytes32,address,bytes)");
    let answered = chain::topic("Answered(uint256,bytes32,bytes)");
    let expired = chain::topic("Expired(uint256,bytes32,uint256)");
    let logs = c.node.call(
        "eth_getLogs",
        json!([{
            "fromBlock": format!("0x{:x}", c.next_block),
            "toBlock": format!("0x{latest:x}"),
            "address": hex0x(&c.issuer),
            "topics": [[topic_hex(&bought), topic_hex(&answered), topic_hex(&expired)]],
        }]),
    )?;
    for l in logs.as_array().cloned().unwrap_or_default() {
        let topics: Vec<[u8; 32]> = l["topics"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|t| arr::<32>(t.as_str().unwrap_or("")))
            .collect();
        if topics.len() < 3 {
            continue;
        }
        let id = u64::from_be_bytes(topics[1][24..].try_into().expect("8 bytes"));
        let chi = topics[2];
        if !c.chis.contains(&chi) {
            continue;
        }
        let block = quantity(&l["blockNumber"])?;
        if topics[0] == bought && topics.len() == 4 {
            let data = unhex(l["data"].as_str().unwrap_or(""))?;
            if data.len() < 64 + 128 {
                continue;
            }
            let request: [u8; 128] = data[64..192].try_into().expect("128 bytes");
            let buyer: [u8; 20] = topics[3][12..].try_into().expect("20 bytes");
            log.event(
                "seen",
                json!({"chain": c.name, "chi": hex0x(&chi), "id": id, "buyer": hex0x(&buyer), "block": block}),
            );
            if refuse.contains(&buyer) {
                c.refused.insert(id);
                log.event(
                    "refused_by_policy",
                    json!({"chain": c.name, "id": id, "buyer": hex0x(&buyer)}),
                );
                continue;
            }
            c.open.insert(
                id,
                Open {
                    chi,
                    request,
                    buyer,
                    block,
                    seen: Instant::now(),
                },
            );
        } else if topics[0] == answered {
            if let Some(o) = c.open.remove(&id) {
                log.event(
                    "answered_elsewhere",
                    json!({"chain": c.name, "id": id, "buyer": hex0x(&o.buyer)}),
                );
            }
        } else if topics[0] == expired {
            c.open.remove(&id);
            log.event(
                "expired",
                json!({"chain": c.name, "id": id, "block": block}),
            );
        }
    }
    c.next_block = latest + 1;
    Ok(())
}

struct Settings {
    batch_max: usize,
    batch_wait: Duration,
    tip: u128,
}

/// Answers up to `batch_max` open purchases of one key, in order, in one call.
fn answer_batch(
    c: &mut Chain,
    log: &mut Log,
    members: &[mpsc::Sender<Ask>],
    public: &PublicCommittee,
    poster: &[u8; 32],
    s: &Settings,
) -> Result<(), ChainError> {
    let Some((_, first)) = c.open.iter().next() else {
        return Ok(());
    };
    let chi = first.chi;
    let ready: Vec<u64> = c
        .open
        .iter()
        .filter(|(_, o)| o.chi == chi)
        .map(|(id, _)| *id)
        .take(s.batch_max)
        .collect();
    let oldest = c.open[&ready[0]].seen;
    if ready.len() < s.batch_max && oldest.elapsed() < s.batch_wait {
        return Ok(());
    }
    let compute = Instant::now();
    let mut ids = Vec::new();
    let mut reqs = Vec::new();
    let mut resps = Vec::new();
    for id in ready {
        let o = &c.open[&id];
        let Ok(request) = decode_g1(&o.request) else {
            log.event("bad_request", json!({"chain": c.name, "id": id}));
            c.open.remove(&id);
            continue;
        };
        let (reply, from_members) = mpsc::channel();
        for m in members {
            let _ = m.send(Ask {
                chi,
                id,
                request,
                reply: reply.clone(),
            });
        }
        drop(reply);
        let partials: Vec<SignedPartial> = from_members.iter().take(members.len()).collect();
        match blame::combine_checked(public, &chi, id, &request, &partials) {
            Ok((s, blamed)) => {
                for b in blamed {
                    log.event(
                        "blame",
                        json!({
                            "chain": c.name, "chi": hex0x(&chi), "id": id, "member": b.index,
                            "request": hex0x(&o.request),
                            "value": hex0x(&b.evidence.value),
                            "signature": hex0x(&b.evidence.signature),
                        }),
                    );
                }
                ids.push(id);
                reqs.push(o.request);
                resps.push(encode_g1(&s));
            }
            Err(e) => log.event(
                "not_combined",
                json!({"chain": c.name, "id": id, "why": e.to_string()}),
            ),
        }
    }
    let compute_ms = compute.elapsed().as_secs_f64() * 1e3;
    if ids.is_empty() {
        return Ok(());
    }
    let data = chain::answer_call(&chi, &ids, &reqs, &resps);
    let from = chain::address_of(poster)?;
    let nonce = quantity(
        &c.node
            .call("eth_getTransactionCount", json!([hex0x(&from), "pending"]))?,
    )?;
    let head = c
        .node
        .call("eth_getBlockByNumber", json!(["latest", false]))?;
    let base = quantity128(&head["baseFeePerGas"]).unwrap_or(1_000_000_000);
    let estimate = quantity(&c.node.call(
        "eth_estimateGas",
        json!([{"from": hex0x(&from), "to": hex0x(&c.issuer), "data": hex0x(&data)}]),
    )?)?;
    let tx = Tx {
        chain_id: c.chain_id,
        nonce,
        tip: s.tip,
        max_fee: 2 * base + s.tip,
        gas: estimate + estimate / 2,
        to: c.issuer,
        value: 0,
        data,
    };
    let sent = Instant::now();
    let hash = c
        .node
        .call("eth_sendRawTransaction", json!([hex0x(&tx.sign(poster)?)]))?;
    let hash = hash.as_str().unwrap_or("").to_string();
    let receipt = loop {
        let r = c.node.call("eth_getTransactionReceipt", json!([hash]))?;
        if !r.is_null() {
            break r;
        }
        if sent.elapsed() > Duration::from_secs(120) {
            return Err(ChainError::Bad(format!("no receipt for {hash}")));
        }
        thread::sleep(Duration::from_millis(100));
    };
    let block = quantity(&receipt["blockNumber"])?;
    let status = quantity(&receipt["status"])?;
    let answered_topic = chain::topic("Answered(uint256,bytes32,bytes)");
    let accepted: BTreeSet<u64> = receipt["logs"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter(|l| l["topics"][0].as_str() == Some(&topic_hex(&answered_topic)))
        .filter_map(|l| l["topics"][1].as_str().map(arr::<32>))
        .map(|t| u64::from_be_bytes(t[24..].try_into().expect("8 bytes")))
        .collect();
    let items: Vec<Value> = ids
        .iter()
        .map(|id| {
            let o = &c.open[id];
            json!({
                "id": id,
                "accepted": accepted.contains(id),
                "bought_block": o.block,
                "blocks_to_answer": block.saturating_sub(o.block),
                "ms_seen_to_included": o.seen.elapsed().as_millis() as u64,
            })
        })
        .collect();
    log.event(
        "batch",
        json!({
            "chain": c.name, "chi": hex0x(&chi), "size": ids.len(), "tx": hash, "block": block,
            "status": status, "gas_used": quantity(&receipt["gasUsed"])?,
            "compute_ms": (compute_ms * 1000.0).round() / 1000.0,
            "ms_send_to_receipt": sent.elapsed().as_millis() as u64,
            "items": items,
        }),
    );
    for id in &ids {
        if accepted.contains(id) {
            c.open.remove(id);
        }
    }
    Ok(())
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| fail("usage: POSTER_KEY=0x... ticket-issuerd CONFIG.json"));
    let cfg: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|e| fail(&format!("{path}: {e}"))),
    )
    .unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    let poster: [u8; 32] = std::env::var("POSTER_KEY")
        .ok()
        .and_then(|k| unhex(&k).ok())
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| fail("POSTER_KEY must hold a 32-byte key"));

    let history = cfg["history"].as_str().unwrap_or_else(|| fail("history"));
    let replay_start = Instant::now();
    let committees =
        dkg::replay(&dkg::parse_history(history).unwrap_or_else(|e| fail(&e.to_string())))
            .unwrap_or_else(|e| fail(&e.to_string()));
    let replay_ms = replay_start.elapsed().as_millis() as u64;
    let committee = committees.last().expect("a committee").clone();
    let public = PublicCommittee::from(&committee);
    let faulty: BTreeSet<u32> = cfg["faulty"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_u64)
        .map(|x| x as u32)
        .collect();
    let refuse: BTreeSet<[u8; 20]> = cfg["refuse_buyers"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|a| arr::<20>(a.as_str().unwrap_or("")))
        .collect();
    let s = Settings {
        batch_max: cfg["batch_max"].as_u64().unwrap_or(16) as usize,
        batch_wait: Duration::from_millis(cfg["batch_wait_ms"].as_u64().unwrap_or(2000)),
        tip: cfg["tip_wei"].as_u64().unwrap_or(1_000_000_000) as u128,
    };
    let poll = Duration::from_millis(cfg["poll_ms"].as_u64().unwrap_or(250));
    let mut log = Log {
        file: File::create(cfg["log"].as_str().unwrap_or_else(|| fail("log")))
            .unwrap_or_else(|e| fail(&e.to_string())),
        start: Instant::now(),
    };
    let mut chains: Vec<Chain> = cfg["chains"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| Chain {
            name: c["name"].as_str().unwrap_or("chain").into(),
            node: Node {
                url: c["rpc"].as_str().unwrap_or_else(|| fail("rpc")).into(),
            },
            chain_id: c["chain_id"].as_u64().unwrap_or_else(|| fail("chain_id")),
            issuer: arr(c["issuer"].as_str().unwrap_or("")),
            chis: c["chis"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|x| arr::<32>(x.as_str().unwrap_or("")))
                .collect(),
            next_block: c["from_block"].as_u64().unwrap_or(0),
            open: BTreeMap::new(),
            refused: BTreeSet::new(),
        })
        .collect();
    log.event(
        "start",
        json!({
            "history": history,
            "committees": committees.len(),
            "size": committee.size(),
            "quorum": committee.quorum(),
            "pk": hex0x(&encode_g2(committee.sharing().public())),
            "members": public.members.iter().map(|m| hex0x(m.as_ref())).collect::<Vec<_>>(),
            "faulty": faulty,
            "replay_ms": replay_ms,
            "poster": hex0x(&chain::address_of(&poster).unwrap_or_else(|e| fail(&e.to_string()))),
            "chains": chains.iter().map(|c| json!({"name": c.name, "from_block": c.next_block})).collect::<Vec<_>>(),
        }),
    );
    let members = start_members(&committee, &faulty);
    loop {
        for c in chains.iter_mut() {
            if let Err(e) = scan(c, &mut log, &refuse) {
                log.event(
                    "error",
                    json!({"chain": c.name, "where": "scan", "error": e.to_string()}),
                );
                continue;
            }
            if let Err(e) = answer_batch(c, &mut log, &members, &public, &poster, &s) {
                log.event(
                    "error",
                    json!({"chain": c.name, "where": "answer", "error": e.to_string()}),
                );
            }
        }
        thread::sleep(poll);
    }
}
