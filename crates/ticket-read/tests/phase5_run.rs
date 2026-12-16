//! Phase 5's run, checked offline from `vectors/phase5-run.json`: the tickets
//! spent on both routes, issued by three committees under one key; the
//! evidence against the member that answered wrongly; and the read tickets.

use serde_json::Value;
use ticket_core::{
    bls,
    encoding::{decode_g1, decode_g2},
    message::{Pay, Slot},
};
use ticket_issuer::{
    blame::{PublicCommittee, SignedPartial},
    dkg,
};

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

fn fixture() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/phase5-run.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn verifies(
    pk: &ticket_core::G2,
    chi: [u8; 32],
    payer: [u8; 20],
    pay: &Pay,
    slot: Option<Slot>,
) -> bool {
    let Some(m) = pay.message(chi, payer, slot) else {
        return false;
    };
    let Ok(sigma) = decode_g1(&pay.sigma) else {
        return false;
    };
    bls::verify(pk, &m.encode(), &sigma).is_ok()
}

#[test]
fn every_spent_ticket_verifies_under_the_one_key() {
    let f = fixture();
    let pk = decode_g2(&bytes(&f["pk"])).unwrap();
    let spent = f["spent"].as_array().unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for s in spent {
        let pay = Pay::decode(&bytes(&s["pay"]), 128).unwrap();
        let mut nonce = [0u8; 32];
        nonce[24..].copy_from_slice(&s["nonce"].as_u64().unwrap().to_be_bytes());
        let slot = Slot {
            sender: arr(&s["sender"]),
            nonce,
        };
        let (chi, payer) = (arr(&s["chi"]), arr(&s["payer"]));
        assert!(verifies(&pk, chi, payer, &pay, Some(slot)), "{s}");
        // Not for another sender.
        let other = Slot {
            sender: [0xab; 20],
            nonce,
        };
        assert!(!verifies(&pk, chi, payer, &pay, Some(other)));
        seen.insert((
            s["route"].as_str().unwrap().to_string(),
            s["committee"].as_u64().unwrap(),
        ));
    }
    for route in ["erc-4337", "frames"] {
        for committee in 1..=3 {
            assert!(
                seen.contains(&(route.to_string(), committee)),
                "{route} {committee}"
            );
        }
    }
}

#[test]
fn the_blame_evidence_shows_the_fault() {
    let f = fixture();
    let blamed = f["blamed"].as_array().unwrap();
    assert!(!blamed.is_empty());
    for b in blamed {
        let history = dkg::parse_history(b["history"].as_str().unwrap()).unwrap();
        let committee = dkg::replay(&history).unwrap().pop().unwrap();
        let public = PublicCommittee::from(&committee);
        let chi: [u8; 32] = arr(&b["chi"]);
        let id = b["id"].as_u64().unwrap();
        let request = decode_g1(&bytes(&b["request"])).unwrap();
        let evidence = SignedPartial {
            chi,
            id,
            index: b["member"].as_u64().unwrap() as u32,
            value: arr(&b["value"]),
            signature: bytes(&b["signature"]),
        };
        assert!(public.shows_fault(&chi, id, &request, &evidence), "{b}");
        // The same evidence under another member's index blames no one.
        let mut moved = evidence.clone();
        moved.index = (evidence.index + 1) % committee.size() as u32;
        assert!(!public.shows_fault(&chi, id, &request, &moved));
    }
}

#[test]
fn the_read_tickets_name_their_server() {
    let f = fixture();
    let pk = decode_g2(&bytes(&f["pk"])).unwrap();
    let chi: [u8; 32] = arr(&f["read"]["chi"]);
    let server: [u8; 20] = arr(&f["read"]["server"]);
    let mut for_server = 0;
    for t in f["read"]["tickets"].as_array().unwrap() {
        let pay = Pay::decode(&bytes(&t["pay"]), 128).unwrap();
        let payer: [u8; 20] = arr(&t["payer"]);
        assert!(verifies(&pk, chi, payer, &pay, None));
        assert_eq!(verifies(&pk, chi, server, &pay, None), payer == server);
        for_server += (payer == server) as u32;
    }
    assert_eq!(for_server, 2);
}
