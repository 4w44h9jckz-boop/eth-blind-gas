//! Issuance from a key generation, and the over-issuance test of Phase 1:
//! a buyer that sends each request to a different quorum must get no more
//! tickets than the requests it paid for (the plan's Phase 1: `PLAN.md` on
//! the branch `plan`).

use ticket_core::{G1, bls, encoding::encode_g1, message::MODE_KEY};
use ticket_issuer::{CountingIssuer, IssueError, Issuer, PurchaseBook, dkg};
use ticket_wallet::{Path, finish, request};

const CHI: [u8; 32] = [0xc1; 32];
const PAYER: [u8; 20] = [0xaa; 20];
const BUYER: [u8; 20] = [0xbb; 20];

fn requests(n: u64) -> Vec<ticket_wallet::Request> {
    let seed = [0x5e; 32];
    (0..n)
        .map(|i| {
            request(
                &seed,
                Path {
                    chi: CHI,
                    payer: PAYER,
                    mode: MODE_KEY,
                    index: i,
                },
                None,
            )
            .unwrap()
        })
        .collect()
}

/// The four quorums of three among four issuers.
const QUORUMS: [[usize; 3]; 4] = [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]];

#[test]
fn key_generation_then_tickets() {
    let (sharing, shares) = dkg::run(4, 0, 11).unwrap();
    assert_eq!(sharing.required(), 3);
    let pk = *sharing.public();
    let mut book = PurchaseBook::default();
    let mut issuers: Vec<Issuer> = shares
        .iter()
        .cloned()
        .map(|s| Issuer::new(CHI, s))
        .collect();
    for (k, req) in requests(4).into_iter().enumerate() {
        let id = book.record(CHI, BUYER, encode_g1(&req.request));
        let partials: Vec<_> = QUORUMS[k]
            .iter()
            .map(|&i| issuers[i].answer(&book, id).unwrap())
            .collect();
        for p in &partials {
            bls::check_partial(&sharing, &req.request, p).unwrap();
        }
        let s = bls::combine(&sharing, &partials).unwrap();
        finish(&pk, req, &s).unwrap();
    }
}

/// Counts the tickets a buyer ends with when it sends request k to quorum k.
fn tickets_from<F>(sent: u64, mut answer: F) -> u64
where
    F: FnMut(
        usize,
        u64,
        &G1,
    ) -> Result<ticket_core::PartialSignature<ticket_core::MinSig>, IssueError>,
{
    let (sharing, _) = SHARED.with(|s| s.clone());
    let pk = *sharing.public();
    let mut got = 0;
    for (k, req) in requests(sent).into_iter().enumerate() {
        let partials: Vec<_> = QUORUMS[k % 4]
            .iter()
            .filter_map(|&i| answer(i, k as u64, &req.request).ok())
            .collect();
        if partials.len() < sharing.required() as usize {
            continue;
        }
        let s = bls::combine(&sharing, &partials).unwrap();
        if finish(&pk, req, &s).is_ok() {
            got += 1;
        }
    }
    got
}

thread_local! {
    static SHARED: (ticket_core::Sharing<ticket_core::MinSig>, Vec<ticket_core::Share>) = dkg::run(4, 0, 12).unwrap();
}

#[test]
fn counting_rule_over_issues() {
    // The buyer pays for 3 and sends 4 requests, each to another quorum.
    let shares = SHARED.with(|s| s.1.clone());
    let mut issuers: Vec<CountingIssuer> = shares.into_iter().map(CountingIssuer::new).collect();
    let got = tickets_from(4, |i, _, b| issuers[i].answer(BUYER, 3, b));
    assert_eq!(
        got, 4,
        "each issuer answers 3, yet the buyer collects 4 tickets"
    );
}

#[test]
fn record_rule_issues_exactly_what_was_paid() {
    let shares = SHARED.with(|s| s.1.clone());
    let mut issuers: Vec<Issuer> = shares.into_iter().map(|s| Issuer::new(CHI, s)).collect();
    let mut book = PurchaseBook::default();
    let reqs = requests(4);
    // Three purchases are recorded. The fourth request was never bought.
    let ids: Vec<u64> = reqs[..3]
        .iter()
        .map(|r| book.record(CHI, BUYER, encode_g1(&r.request)))
        .collect();
    let got = tickets_from(4, |i, k, _| match ids.get(k as usize) {
        Some(id) => issuers[i].answer(&book, *id),
        None => Err(IssueError::NotPurchased),
    });
    assert_eq!(got, 3);
    // Asking again for a recorded purchase gets no second answer.
    assert_eq!(
        issuers[0].answer(&book, ids[0]).unwrap_err(),
        IssueError::AlreadyAnswered
    );
    // A purchase under another key is refused.
    let other = book.record([0xc2; 32], BUYER, encode_g1(&reqs[3].request));
    assert_eq!(
        issuers[0].answer(&book, other).unwrap_err(),
        IssueError::WrongKey
    );
}
