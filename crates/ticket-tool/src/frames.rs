//! `ticket-tool frames-tx <json>`: a ticket-paid frame transaction, and the
//! variants an attacker or a broken wallet would send, for the runs of
//! Phase 4. Reads one JSON object and prints one:
//!
//! ```text
//! {"profile", "chain_id", "sender_secret", "nonce", "payer", "pay",
//!  "kappa_secret", "deadline", "calls": [{"target", "data", "gas", "state"?}],
//!  "max_fee", "tip",
//!  "limits": {"proof", "expiry", "verify", "pay", "pay_state", "post_op"},
//!  "variant"?, "attacker_secret"?}
//! -> {"raw", "sig_hash", "tx_hash", "sender"}
//! ```
//!
//! Variants, each of the valid transaction built first:
//! - `valid`: as built;
//! - `raise_fee`: the priority fee raised by one wei, proofs kept;
//! - `other_sender`: the attacker's sender, which re-signs its own proof, and
//!   $\kappa$'s proof kept;
//! - `other_kappa`: $\kappa$'s proof replaced by a valid proof from the
//!   attacker's key;
//! - `junk_ticket`: one byte of $\sigma$ changed, then both proofs re-signed,
//!   so the binding holds and the ticket does not;
//! - `no_post_op`: the payer's post-op left out, both proofs re-signed;
//! - `late_deadline`: the expiry deadline one second later, re-signed.

use serde_json::{Value, json};
use ticket_core::binding;
use ticket_frames::{FrameTx, Limits, PROFILES, Profile, TicketTx, sign, word};

fn hex_of(v: &Value, k: &str) -> Vec<u8> {
    let s = v[k]
        .as_str()
        .unwrap_or_else(|| super::fail(&format!("frames-tx: {k} is missing")));
    super::bytes(s)
}

fn arr<const N: usize>(v: &Value, k: &str) -> [u8; N] {
    hex_of(v, k)
        .try_into()
        .unwrap_or_else(|_| super::fail(&format!("frames-tx: {k} is not {N} bytes")))
}

fn uint(v: &Value, k: &str) -> u128 {
    match &v[k] {
        Value::Number(n) => n.as_u64().map(u128::from),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
    .unwrap_or_else(|| super::fail(&format!("frames-tx: {k} is not an integer")))
}

fn profile(name: &str) -> Profile {
    PROFILES
        .into_iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| super::fail(&format!("frames-tx: no profile {name}")))
}

pub fn frames_tx(input: &str) -> String {
    let v: Value =
        serde_json::from_str(input).unwrap_or_else(|e| super::fail(&format!("frames-tx: {e}")));
    let p = profile(v["profile"].as_str().unwrap_or(""));
    let l = &v["limits"];
    let calls = v["calls"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| ticket_frames::Frame {
            state: if c["state"].is_null() {
                0
            } else {
                uint(c, "state") as u64
            },
            ..ticket_frames::Frame::new(
                ticket_frames::MODE_SENDER,
                0,
                Some(arr(c, "target")),
                uint(c, "gas") as u64,
                hex_of(c, "data"),
            )
        })
        .collect();
    let spec = TicketTx {
        chain_id: uint(&v, "chain_id") as u64,
        sender_secret: arr(&v, "sender_secret"),
        nonce: uint(&v, "nonce") as u64,
        payer: arr(&v, "payer"),
        pay: hex_of(&v, "pay"),
        kappa_secret: arr(&v, "kappa_secret"),
        deadline: uint(&v, "deadline") as u64,
        calls,
        max_fee: uint(&v, "max_fee"),
        max_priority_fee_per_gas: uint(&v, "tip"),
        limits: Limits {
            proof: uint(l, "proof") as u64,
            expiry: uint(l, "expiry") as u64,
            verify: uint(l, "verify") as u64,
            pay: uint(l, "pay") as u64,
            pay_state: uint(l, "pay_state") as u64,
            post_op: uint(l, "post_op") as u64,
        },
    };
    let mut tx = spec
        .build(&p)
        .unwrap_or_else(|e| super::fail(&format!("frames-tx: {e}")));
    let resign = |tx: &mut FrameTx, sender: &[u8; 32], kappa: &[u8; 32]| {
        sign(tx, &p, sender, kappa).unwrap_or_else(|e| super::fail(&format!("frames-tx: {e}")))
    };
    match v["variant"].as_str().unwrap_or("valid") {
        "valid" => {}
        "raise_fee" => tx.max_priority_fee_per_gas += 1,
        "other_sender" => {
            let attacker: [u8; 32] = arr(&v, "attacker_secret");
            tx.sender = binding::kappa_address(&attacker)
                .unwrap_or_else(|_| super::fail("attacker_secret"));
            tx.frames[0].data[..32].copy_from_slice(&word(&tx.sender));
            // Only the sender's proof can be re-signed: kappa's secret is not the attacker's.
            let kappa_proof = tx.frames[1].data.clone();
            resign(&mut tx, &attacker, &attacker);
            tx.frames[1].data = kappa_proof;
        }
        "other_kappa" => {
            let attacker: [u8; 32] = arr(&v, "attacker_secret");
            let other = binding::kappa_address(&attacker)
                .unwrap_or_else(|_| super::fail("attacker_secret"));
            tx.frames[1].data[..32].copy_from_slice(&word(&other));
            resign(&mut tx, &spec.sender_secret, &attacker);
        }
        "junk_ticket" => {
            let pay = &mut tx.frames[ticket_frames::PAY_INDEX as usize].data;
            pay[100] ^= 0x01;
            resign(&mut tx, &spec.sender_secret, &spec.kappa_secret);
        }
        "no_post_op" => {
            tx.frames.pop();
            resign(&mut tx, &spec.sender_secret, &spec.kappa_secret);
        }
        "late_deadline" => {
            tx.frames[2].data = (spec.deadline + 1).to_be_bytes().to_vec();
            resign(&mut tx, &spec.sender_secret, &spec.kappa_secret);
        }
        other => super::fail(&format!("frames-tx: no variant {other}")),
    }
    json!({
        "raw": format!("0x{}", hex::encode(tx.raw(&p))),
        "sig_hash": format!("0x{}", hex::encode(tx.sig_hash(&p))),
        "tx_hash": format!("0x{}", hex::encode(tx.tx_hash(&p))),
        "sender": format!("0x{}", hex::encode(tx.sender)),
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    //! `vectors/frames-run.json`: the transactions Phase 4's runs sent, checked
    //! offline. Each is rebuilt from its inputs, byte for byte, and each
    //! valid ticket is checked as the payer checks it.
    use super::*;
    use ticket_core::bls;
    use ticket_core::encoding::{decode_g1, decode_g2};
    use ticket_core::message::{Pay, Slot};

    fn vectors() -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/frames-run.json");
        serde_json::from_str(&std::fs::read_to_string(path).expect("vectors/frames-run.json"))
            .expect("JSON")
    }

    fn sections(v: &Value) -> Vec<&Value> {
        ["client", "admission"].iter().map(|s| &v[*s]).collect()
    }

    #[test]
    fn every_recorded_transaction_rebuilds() {
        let v = vectors();
        let mut n = 0;
        for section in sections(&v) {
            for t in section["transactions"].as_array().expect("transactions") {
                let out: Value =
                    serde_json::from_str(&frames_tx(&t["input"].to_string())).expect("JSON");
                for k in ["raw", "sig_hash", "tx_hash"] {
                    assert_eq!(out[k], t[k], "{}: {k}", t["name"]);
                }
                n += 1;
            }
        }
        assert!(n > 0);
    }

    #[test]
    fn recorded_tickets_verify_as_the_payer_checks_them() {
        let v = vectors();
        for section in sections(&v) {
            for t in section["transactions"].as_array().expect("transactions") {
                let input = &t["input"];
                let variant = input["variant"].as_str().expect("variant");
                if variant != "valid" && variant != "junk_ticket" {
                    continue;
                }
                let payer = input["payer"].as_str().expect("payer").to_lowercase();
                let key = section["keys"]
                    .as_array()
                    .expect("keys")
                    .iter()
                    .find(|k| k["payer"].as_str().map(str::to_lowercase) == Some(payer.clone()))
                    .expect("the payer's key");
                let mut pay_bytes = hex_of(input, "pay");
                if variant == "junk_ticket" {
                    pay_bytes[100] ^= 0x01;
                }
                let pay = Pay::decode(&pay_bytes, 128).expect("pay");
                let secret: [u8; 32] = arr(input, "sender_secret");
                let slot = Slot {
                    sender: binding::kappa_address(&secret).expect("sender"),
                    nonce: {
                        let mut w = [0u8; 32];
                        w[24..].copy_from_slice(&(uint(input, "nonce") as u64).to_be_bytes());
                        w
                    },
                };
                let m = pay
                    .message(arr(key, "chi"), arr(key, "payer"), Some(slot))
                    .expect("message")
                    .encode();
                let pk = decode_g2(&hex_of(key, "pk")).expect("pk");
                let ok = decode_g1(&pay.sigma)
                    .map(|s| bls::verify(&pk, &m, &s).is_ok())
                    .unwrap_or(false);
                assert_eq!(ok, variant == "valid", "{}", t["name"]);
            }
        }
    }
}
