//! The committed vectors are the ones this crate writes, and the Rust
//! implementation accepts what the TypeScript one made alone
//! (`vectors/ts-made.json`, written by `ts/ticket/scripts/make-vectors.ts`).

use commonware_math::algebra::CryptoGroup;
use serde_json::Value;
use std::{fs, path::PathBuf};
use ticket_core::{
    G1, G2, Scalar, binding, bls,
    encoding::{decode_g1, decode_g2, encode_g1, encode_g2},
    message::{KeyTerms, Pay, Slot},
    scheme::Scheme,
};
use ticket_vectors::{all, h, render};
use ticket_wallet::{Path, finish, request};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

fn load(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(dir().join(name)).unwrap()).unwrap()
}

fn b(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().strip_prefix("0x").unwrap()).unwrap()
}

fn a<const N: usize>(v: &Value) -> [u8; N] {
    b(v).try_into().unwrap()
}

fn slot(v: &Value) -> Option<Slot> {
    if v.is_null() {
        None
    } else {
        Some(Slot {
            sender: a(&v["sender"]),
            nonce: a(&v["nonce"]),
        })
    }
}

/// A scalar from 32 bytes, big-endian.
fn scalar(v: &Value) -> Scalar {
    let be: [u8; 32] = a(v);
    let limb = |i: usize| u64::from_be_bytes(be[24 - 8 * i..32 - 8 * i].try_into().unwrap());
    Scalar::from_limbs([limb(0), limb(1), limb(2), limb(3)])
}

#[test]
fn committed_vectors_are_the_written_ones() {
    for (name, v) in all() {
        let have = fs::read_to_string(dir().join(name)).unwrap();
        assert!(
            have == render(&v),
            "{name} differs from what ticket-vectors writes"
        );
    }
}

#[test]
fn rust_accepts_the_ts_made_vectors() {
    let v = load("ts-made.json");
    let pk_bytes = b(&v["pk"]);
    let pk: G2 = decode_g2(&pk_bytes).unwrap();
    bls::BlindBls::check_key(&pk_bytes).unwrap();

    let t = &v["terms"];
    let terms = KeyTerms {
        chain_id: a(&t["chain_id"]),
        issuer: a(&t["issuer"]),
        scheme: t["scheme"].as_u64().unwrap() as u8,
        pk: b(&t["pk"]),
        start: t["start"].as_u64().unwrap(),
        end: t["end"].as_u64().unwrap(),
        denomination: a(&t["denomination"]),
        fee: a(&t["fee"]),
    };
    assert_eq!(terms.pk, pk_bytes);
    assert_eq!(h(&terms.chi()), v["chi"].as_str().unwrap());

    // Each share's key is its scalar times the generator of G2.
    let mut shares = Vec::new();
    for s in v["shares"].as_array().unwrap() {
        let x = scalar(&s["x"]);
        assert_eq!(
            h(&commonware_codec::Encode::encode(&x)),
            s["x"].as_str().unwrap(),
            "a canonical scalar"
        );
        assert_eq!(
            h(&encode_g2(&(G2::generator() * &x))),
            s["pk"].as_str().unwrap()
        );
        shares.push((x, decode_g2(&b(&s["pk"])).unwrap()));
    }

    let tickets = v["tickets"].as_array().unwrap();
    assert!(!tickets.is_empty());
    for c in tickets {
        let name = c["name"].as_str().unwrap();
        let p = &c["path"];
        let path = Path {
            chi: a(&p["chi"]),
            payer: a(&p["payer"]),
            mode: p["mode"].as_u64().unwrap() as u8,
            index: p["index"].as_u64().unwrap(),
        };
        // The wallet's derivation, the message and the request, recomputed.
        let req = request(&a(&c["seed"]), path, slot(&c["slot"])).unwrap();
        assert_eq!(
            h(&req.secrets.kappa_secret),
            c["kappa_secret"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            h(&req.secrets.kappa),
            c["kappa"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            h(&commonware_codec::Encode::encode(&req.secrets.r)),
            c["r"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(h(&req.secrets.rho), c["rho"].as_str().unwrap(), "{name}");
        let m = req.message.encode();
        assert_eq!(h(&m), c["m"].as_str().unwrap(), "{name}");
        assert_eq!(
            h(&encode_g1(&req.request)),
            c["request"].as_str().unwrap(),
            "{name}"
        );
        // Each partial answer is the share times the request, and passes the
        // pairing check against the share's key.
        for part in c["partials"].as_array().unwrap() {
            let i = part["index"].as_u64().unwrap() as usize;
            let s: G1 = decode_g1(&b(&part["s"])).unwrap();
            assert_eq!(
                encode_g1(&(req.request * &shares[i].0)),
                encode_g1(&s),
                "{name}: partial {i}"
            );
            bls::check_answer(&shares[i].1, &req.request, &s).unwrap();
        }
        // The combined answer passes the issuer contract's check, which fixes
        // it uniquely; it unblinds to the ticket, which verifies.
        let response = decode_g1(&b(&c["response"])).unwrap();
        bls::BlindBls::check_answer(&pk_bytes, &b(&c["request"]), &b(&c["response"])).unwrap();
        let ticket = finish(&pk, req, &response).unwrap();
        assert_eq!(
            h(&encode_g1(&ticket.sigma)),
            c["sigma"].as_str().unwrap(),
            "{name}"
        );
        bls::BlindBls::verify(&pk_bytes, &m, &b(&c["sigma"])).unwrap();
        assert_eq!(
            h(&ticket.pay().encode()),
            c["pay"].as_str().unwrap(),
            "{name}"
        );
        let pay = Pay::decode(&b(&c["pay"]), bls::BlindBls::SIG_BYTES).unwrap();
        assert_eq!(
            pay.message(path.chi, path.payer, slot(&c["slot"]))
                .unwrap()
                .encode(),
            m,
            "{name}"
        );
    }

    for set in v["batch"].as_array().unwrap() {
        let name = set["name"].as_str().unwrap();
        let items: Vec<(Vec<u8>, Vec<u8>)> = set["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| (b(&i["m"]), b(&i["sigma"])))
            .collect();
        let joined: Vec<Vec<u8>> = items
            .iter()
            .map(|(m, s)| [m.as_slice(), s.as_slice()].concat())
            .collect();
        let cs = bls::transcript_coefficients(&pk_bytes, &joined);
        let want: Vec<String> = set["coefficients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            cs.iter().map(|c| h(&c.to_be_bytes())).collect::<Vec<_>>(),
            want,
            "{name}"
        );
        let parsed: Vec<(Vec<u8>, G1)> = items
            .iter()
            .map(|(m, s)| (m.clone(), decode_g1(s).unwrap()))
            .collect();
        let bad: Vec<usize> = set["bad"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i.as_u64().unwrap() as usize)
            .collect();
        assert_eq!(bls::batch_verify(&pk, &parsed, &cs), bad, "{name}");
    }

    let bind = &v["binding"];
    let hash: [u8; 32] = a(&bind["hash"]);
    binding::check(&a(&bind["kappa"]), &hash, &b(&bind["signature"])).unwrap();
    let sk: [u8; 32] = a(&tickets[0]["kappa_secret"]);
    assert_eq!(
        h(&binding::sign_hash(&sk, &hash).unwrap()),
        bind["signature"].as_str().unwrap()
    );
}
