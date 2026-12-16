//! The read server's ticket check, with tickets issued by a committee, and a
//! whole read through the PIR scheme.

use ticket_core::{
    binding, bls,
    encoding::encode_g1,
    message::{MODE_KEY, MODE_SLOT, Slot},
};
use ticket_issuer::dkg;
use ticket_read::{Refusal, Server, pir, read_digest, table};
use ticket_wallet::{Path, Ticket, finish, request};

const CHI: [u8; 32] = [0x5c; 32];
const SERVER: [u8; 20] = [0x5e; 20];
const PAYER: [u8; 20] = [0x9a; 20];
const SEED: [u8; 32] = [0x11; 32];

/// A ticket for `payer` in `mode`, answered by a committee of four.
fn ticket(committee: &dkg::Committee, payer: [u8; 20], mode: u8, index: u64) -> Ticket {
    let path = Path {
        chi: CHI,
        payer,
        mode,
        index,
    };
    let slot = (mode == MODE_SLOT).then_some(Slot {
        sender: [0x77; 20],
        nonce: [0; 32],
    });
    let req = request(&SEED, path, slot).unwrap();
    let partials: Vec<_> = (0..3)
        .map(|i| bls::answer(&committee.shares[i], &req.request))
        .collect();
    let s = bls::combine(committee.sharing(), &partials).unwrap();
    finish(committee.sharing().public(), req, &s).unwrap()
}

fn sign(t: &Ticket, query: &[u8]) -> [u8; 65] {
    binding::sign_hash(
        &t.request.secrets.kappa_secret,
        &read_digest(&SERVER, query),
    )
    .unwrap()
}

#[test]
fn a_read_ticket_is_checked_once() {
    let cs = dkg::replay(&dkg::parse_history("4:1:5/4:2:6").unwrap()).unwrap();
    let pk = *cs[0].sharing().public();
    let mut server = Server::new(CHI, SERVER, pk);
    let query = b"a query".to_vec();

    // Issued by the first committee; the second does not change the key.
    let t = ticket(&cs[0], SERVER, MODE_KEY, 0);
    let pay = t.pay().encode();
    // A signature over another query is refused, and spends nothing.
    assert_eq!(
        server.check(&pay, &sign(&t, b"another query"), &query),
        Err(Refusal::Binding)
    );
    // A forged ticket under the same kappa is refused, and spends nothing.
    let mut forged = pay.clone();
    forged[53..].copy_from_slice(&encode_g1(&bls::hash(b"forged")));
    assert_eq!(
        server.check(&forged, &sign(&t, &query), &query),
        Err(Refusal::NotForThisServer)
    );
    assert_eq!(
        server.check(&pay, &sign(&t, &query), &query),
        Ok(t.request.secrets.kappa)
    );
    assert_eq!(
        server.check(&pay, &sign(&t, b"again"), b"again"),
        Err(Refusal::Spent)
    );

    // A ticket issued by the second committee is good too.
    let t2 = ticket(&cs[1], SERVER, MODE_KEY, 1);
    assert!(
        server
            .check(&t2.pay().encode(), &sign(&t2, &query), &query)
            .is_ok()
    );

    // A key-mode gas ticket names its payer, not this server.
    let gas = ticket(&cs[1], PAYER, MODE_KEY, 2);
    assert_eq!(
        server.check(&gas.pay().encode(), &sign(&gas, &query), &query),
        Err(Refusal::NotForThisServer)
    );
    // A slot-mode gas ticket is not a read ticket at all.
    let slot = ticket(&cs[1], PAYER, MODE_SLOT, 3);
    assert_eq!(
        server.check(&slot.pay().encode(), &sign(&slot, &query), &query),
        Err(Refusal::NotKeyMode)
    );
    assert_eq!(
        server.check(b"short", &[0; 65], &query),
        Err(Refusal::Malformed)
    );
    assert_eq!(server.spent(), 2);
}

#[test]
fn a_whole_read() {
    let accounts: Vec<table::Account> = (0..30u8)
        .map(|i| table::Account {
            address: [i + 1; 20],
            balance: 10u128.pow(18) * i as u128 + 7,
            nonce: i as u64 * 3,
        })
        .collect();
    let (layout, db) = table::build(&accounts, 16, 8).unwrap();
    let a = pir::matrix_a(&[4; 32], layout.cols);
    let hint = pir::hint(&db, &a);
    let me = accounts[17].clone();
    let col = table::bucket(&layout.salt, &me.address, layout.cols);
    let (secret, q) = pir::query(&a, layout.cols, col, [9; 32]);
    let ans = pir::answer(&db, &q);
    let bucket = pir::recover(&hint, &secret, &ans);
    assert_eq!(table::find(&bucket, &me.address), Some(me));
}
