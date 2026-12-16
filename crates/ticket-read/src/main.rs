//! The read server and its client.
//!
//! ```text
//! ticket-read serve CONFIG.json
//! ticket-read read URL ADDRESS PAY KAPPA_SECRET [valid|other_query|forged]
//! ```
//!
//! The server's configuration names its port, the key ($\chi$ and the public
//! key, EIP-2537 encoded), its own address (the payer field its tickets
//! name), the account table, its shape, and a log. It serves:
//! - `GET /manifest`: the table's shape, the PIR parameters, the key;
//! - `GET /hint`: the hint, once per table;
//! - `POST /read`: `{pay, signature, query}`, answered only for a ticket.
//!
//! It logs, per request, what it was sent and its verdict, and never the
//! peer's address. The client prints one JSON object: the verdict, and the
//! account read back.

use serde_json::{Value, json};
use std::{fs::File, io::Write, net::TcpListener, time::Instant};
use ticket_core::{bls, encoding::decode_g2, encoding::encode_g1, keccak256, message::Pay};
use ticket_read::{
    Server, http, pir,
    table::{self, Account},
};

fn fail(msg: &str) -> ! {
    eprintln!("ticket-read: {msg}");
    std::process::exit(1)
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).unwrap_or_else(|_| fail(&format!("not hex: {s}")))
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s)
        .try_into()
        .unwrap_or_else(|_| fail(&format!("expected {N} bytes: {s}")))
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// The seed the public matrix is expanded from, fixed by the table's salt.
fn seed_a(salt: &[u8; 32]) -> [u8; 32] {
    keccak256(&[b"ETH_BLIND_GAS_READ_V1_A".as_slice(), salt].concat())
}

fn serve(path: &str) {
    let cfg: Value = serde_json::from_str(
        &std::fs::read_to_string(path).unwrap_or_else(|e| fail(&e.to_string())),
    )
    .unwrap_or_else(|e| fail(&e.to_string()));
    let chi: [u8; 32] = arr(cfg["chi"].as_str().unwrap_or(""));
    let address: [u8; 20] = arr(cfg["address"].as_str().unwrap_or(""));
    let pk_bytes = unhex(cfg["pk"].as_str().unwrap_or(""));
    let pk = decode_g2(&pk_bytes).unwrap_or_else(|e| fail(&format!("pk: {}", e.code())));
    let accounts: Vec<Account> = cfg["table"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|a| Account {
            address: arr(a["address"].as_str().unwrap_or("")),
            balance: a["balance"]
                .as_str()
                .and_then(|b| b.parse().ok())
                .unwrap_or_else(|| fail("balance")),
            nonce: a["nonce"].as_u64().unwrap_or_else(|| fail("nonce")),
        })
        .collect();
    let cols = cfg["cols"].as_u64().unwrap_or(16) as usize;
    let per_bucket = cfg["per_bucket"].as_u64().unwrap_or(8) as usize;
    let built = Instant::now();
    let (layout, db) =
        table::build(&accounts, cols, per_bucket).unwrap_or_else(|| fail("the table does not fit"));
    let seed = seed_a(&layout.salt);
    let a = pir::matrix_a(&seed, cols);
    let hint = pir::to_bytes(&pir::hint(&db, &a));
    let build_ms = built.elapsed().as_secs_f64() * 1e3;
    let mut server = Server::new(chi, address, pk);
    let manifest = json!({
        "chi": hex0x(&chi),
        "server": hex0x(&address),
        "pk": hex0x(&pk_bytes),
        "block": cfg["block"],
        "accounts": accounts.len(),
        "rows": db.rows,
        "cols": db.cols,
        "per_bucket": per_bucket,
        "record_bytes": table::RECORD,
        "salt": hex0x(&layout.salt),
        "seed_a": hex0x(&seed),
        "lwe": {"n": pir::N, "q": "2^32", "p": 256, "sigma": pir::SIGMA},
        "hint_bytes": hint.len(),
    })
    .to_string();
    let mut log = File::create(cfg["log"].as_str().unwrap_or_else(|| fail("log")))
        .unwrap_or_else(|e| fail(&e.to_string()));
    let mut event = |body: Value| {
        let _ = writeln!(log, "{body}");
        let _ = log.flush();
    };
    event(
        json!({"event": "start", "accounts": accounts.len(), "rows": db.rows, "cols": db.cols,
                 "database_bytes": db.rows * db.cols, "hint_bytes": hint.len(),
                 "build_ms": (build_ms * 1000.0).round() / 1000.0}),
    );
    let port = cfg["port"].as_u64().unwrap_or(18600);
    let listener =
        TcpListener::bind(("127.0.0.1", port as u16)).unwrap_or_else(|e| fail(&e.to_string()));
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let Ok(req) = http::read_request(&mut s) else {
            continue;
        };
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/manifest") => {
                let _ = http::respond(&mut s, 200, "application/json", manifest.as_bytes());
            }
            ("GET", "/hint") => {
                event(json!({"event": "hint", "bytes": hint.len()}));
                let _ = http::respond(&mut s, 200, "application/octet-stream", &hint);
            }
            ("POST", "/read") => {
                let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                let field = |k: &str| {
                    hex::decode(body[k].as_str().unwrap_or("").trim_start_matches("0x"))
                        .unwrap_or_default()
                };
                let (pay, sig, query) = (field("pay"), field("signature"), field("query"));
                let kappa = Pay::decode(&pay, 128).map(|p| hex0x(&p.kappa)).ok();
                let t = Instant::now();
                let verdict = server.check(&pay, &sig, &query);
                let check_us = t.elapsed().as_micros() as u64;
                match verdict {
                    Ok(_) => {
                        let Some(q) = pir::from_bytes(&query).filter(|q| q.len() == db.cols) else {
                            event(
                                json!({"event": "read", "kappa": kappa, "verdict": "refused",
                                         "why": "a query of the wrong size, after the ticket was spent",
                                         "check_us": check_us, "query_bytes": query.len()}),
                            );
                            let _ = http::respond(
                                &mut s,
                                400,
                                "application/json",
                                br#"{"refused":"ErrReadQuery"}"#,
                            );
                            continue;
                        };
                        let t = Instant::now();
                        let ans = pir::to_bytes(&pir::answer(&db, &q));
                        let answer_us = t.elapsed().as_micros() as u64;
                        event(
                            json!({"event": "read", "kappa": kappa, "verdict": "answered",
                                     "check_us": check_us, "answer_us": answer_us,
                                     "query_bytes": query.len(), "answer_bytes": ans.len(),
                                     "spent": server.spent()}),
                        );
                        let out = json!({"answer": hex0x(&ans)}).to_string();
                        let _ = http::respond(&mut s, 200, "application/json", out.as_bytes());
                    }
                    Err(r) => {
                        event(
                            json!({"event": "read", "kappa": kappa, "verdict": "refused",
                                     "refusal": r.code(), "why": r.to_string(),
                                     "check_us": check_us, "query_bytes": query.len()}),
                        );
                        let out = json!({"refused": r.code(), "why": r.to_string()}).to_string();
                        let _ = http::respond(&mut s, 403, "application/json", out.as_bytes());
                    }
                }
            }
            _ => {
                let _ = http::respond(&mut s, 404, "text/plain", b"not found");
            }
        }
    }
}

fn read(url: &str, address: &str, pay_hex: &str, kappa_secret: &str, variant: &str) {
    let address: [u8; 20] = arr(address);
    let kappa_secret: [u8; 32] = arr(kappa_secret);
    let get = |p: &str| -> Vec<u8> {
        let (status, body) =
            http::send(&format!("{url}{p}"), "GET", b"").unwrap_or_else(|e| fail(&e.to_string()));
        if status != 200 {
            fail(&format!("{p}: {status}"));
        }
        body
    };
    let manifest: Value =
        serde_json::from_slice(&get("/manifest")).unwrap_or_else(|e| fail(&e.to_string()));
    let hint = pir::from_bytes(&get("/hint")).unwrap_or_else(|| fail("hint"));
    let cols = manifest["cols"].as_u64().unwrap_or(0) as usize;
    let server: [u8; 20] = arr(manifest["server"].as_str().unwrap_or(""));
    let salt: [u8; 32] = arr(manifest["salt"].as_str().unwrap_or(""));
    let a = pir::matrix_a(&arr(manifest["seed_a"].as_str().unwrap_or("")), cols);
    let col = table::bucket(&salt, &address, cols);
    // The query's secret: from kappa's secret, which is secret and used once.
    let seed = keccak256(
        &[
            b"ETH_BLIND_GAS_READ_V1_PIR".as_slice(),
            &kappa_secret,
            variant.as_bytes(),
        ]
        .concat(),
    );
    let (secret, q) = pir::query(&a, cols, col, seed);
    let query = pir::to_bytes(&q);
    let mut pay = unhex(pay_hex);
    let signed_query = match variant {
        "other_query" => pir::to_bytes(&pir::query(&a, cols, (col + 1) % cols, keccak256(&seed)).1),
        _ => query.clone(),
    };
    if variant == "forged" && pay.len() == 181 {
        pay[53..].copy_from_slice(&encode_g1(&bls::hash(
            b"eth-blind-gas: a forged read ticket",
        )));
    }
    let signature = ticket_core::binding::sign_hash(
        &kappa_secret,
        &ticket_read::read_digest(&server, &signed_query),
    )
    .unwrap_or_else(|e| fail(&format!("bind: {e:?}")));
    let body = json!({"pay": hex0x(&pay), "signature": hex0x(&signature), "query": hex0x(&query)})
        .to_string();
    let t = Instant::now();
    let (status, resp) = http::send(&format!("{url}/read"), "POST", body.as_bytes())
        .unwrap_or_else(|e| fail(&e.to_string()));
    let ms = t.elapsed().as_secs_f64() * 1e3;
    let resp: Value = serde_json::from_slice(&resp).unwrap_or(Value::Null);
    let mut out = json!({
        "variant": variant, "status": status, "column": col,
        "bytes": {"query": query.len(), "hint": hint.len() * 4},
        "ms_request": (ms * 1000.0).round() / 1000.0,
    });
    if let Some(ans_hex) = resp["answer"].as_str() {
        let ans = pir::from_bytes(&unhex(ans_hex)).unwrap_or_else(|| fail("answer"));
        out["bytes"]["answer"] = json!(ans.len() * 4);
        let bucket = pir::recover(&hint, &secret, &ans);
        out["verdict"] = json!("answered");
        out["account"] = match table::find(&bucket, &address) {
            Some(acc) => {
                json!({"address": hex0x(&acc.address), "balance": acc.balance.to_string(), "nonce": acc.nonce})
            }
            None => {
                json!({"address": hex0x(&address), "balance": "0", "nonce": 0, "in_table": false})
            }
        };
    } else {
        out["verdict"] = json!("refused");
        out["refusal"] = resp["refused"].clone();
        out["why"] = resp["why"].clone();
    }
    println!("{out}");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") if args.len() == 2 => serve(&args[1]),
        Some("read") if args.len() == 5 || args.len() == 6 => read(
            &args[1],
            &args[2],
            &args[3],
            &args[4],
            args.get(5).map(String::as_str).unwrap_or("valid"),
        ),
        _ => fail(
            "usage: ticket-read serve CONFIG.json | read URL ADDRESS PAY KAPPA_SECRET [valid|other_query|forged]",
        ),
    }
}
