//! Resharing keeps the key, the new committee signs, and blame names a member
//! that answers wrongly.

use ticket_core::{G1, bls, encoding::encode_g2};
use ticket_issuer::{
    blame::{self, Fault, PublicCommittee, SignedPartial},
    dkg::{self, Committee},
};

fn request(tag: &[u8]) -> G1 {
    bls::hash(tag)
}

/// The combined answer of the members `quorum`, by index, over `committee`'s
/// own sharing.
fn sign_with(committee: &Committee, quorum: &[usize], b: &G1) -> G1 {
    let partials: Vec<_> = quorum
        .iter()
        .map(|&i| bls::answer(&committee.shares[i], b))
        .collect();
    bls::combine(committee.sharing(), &partials).unwrap()
}

#[test]
fn three_committees_share_one_key() {
    let history = dkg::parse_history("4:1:71/5:2:72/7:3:73").unwrap();
    let cs = dkg::replay(&history).unwrap();
    let pk = *cs[0].sharing().public();
    let b = request(b"a blinded request");
    for (i, c) in cs.iter().enumerate() {
        assert_eq!(*c.sharing().public(), pk, "committee {i} has the same key");
        assert_eq!(c.size(), [4, 5, 7][i]);
        let q: Vec<usize> = (0..c.quorum() as usize).collect();
        let s = sign_with(c, &q, &b);
        bls::check_answer(&pk, &b, &s).expect("each committee signs under the key");
    }
    // Each committee's quorum: 3 of 4, 4 of 5, 5 of 7.
    assert_eq!(
        cs.iter().map(Committee::quorum).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
    // The replay is deterministic.
    let again = dkg::replay(&history).unwrap();
    assert_eq!(
        encode_g2(again[2].sharing().public()),
        encode_g2(&pk),
        "same key"
    );
    assert_eq!(again[2].shares[0].private, cs[2].shares[0].private);
}

#[test]
fn old_shares_still_sign_after_a_reshare() {
    let cs = dkg::replay(&dkg::parse_history("4:1:81/4:2:82").unwrap()).unwrap();
    let pk = *cs[0].sharing().public();
    let b = request(b"after the handoff");
    // The old committee's quorum, after the new one took over.
    let s = sign_with(&cs[0], &[0, 1, 2], &b);
    assert!(bls::check_answer(&pk, &b, &s).is_ok());
    // A quorum that mixes old and new shares at the same indices does not.
    let mixed = [
        bls::answer(&cs[0].shares[0], &b),
        bls::answer(&cs[1].shares[1], &b),
        bls::answer(&cs[1].shares[2], &b),
    ];
    let s = bls::combine(cs[1].sharing(), &mixed).unwrap();
    assert!(bls::check_answer(&pk, &b, &s).is_err());
}

#[test]
fn a_wrong_answer_is_blamed_with_evidence() {
    let c = &dkg::replay(&dkg::parse_history("7:1:91").unwrap()).unwrap()[0];
    assert_eq!(c.quorum(), 5);
    let public = PublicCommittee::from(c);
    let chi = [7u8; 32];
    let b = request(b"purchase 3");
    let mut partials: Vec<SignedPartial> = (0..7)
        .map(|i| SignedPartial::answer(c, i, chi, 3, &b))
        .collect();
    // Member 1 signs a wrong answer: its share times another point.
    let wrong = bls::answer(&c.shares[1], &request(b"another point")).value;
    partials[1] = SignedPartial::sign(&c.members[1], 1, chi, 3, &b, &wrong);
    // Member 4's answer is relabelled as member 3's: unsigned, blames no one.
    let mut forged = partials[4].clone();
    forged.index = 3;
    partials[3] = forged;

    let (s, blamed) = blame::combine_checked(&public, &chi, 3, &b, &partials).unwrap();
    assert!(bls::check_answer(c.sharing().public(), &b, &s).is_ok());
    assert_eq!(blamed.iter().map(|x| x.index).collect::<Vec<_>>(), vec![1]);
    // Anyone with the public output checks the evidence.
    assert!(public.shows_fault(&chi, 3, &b, &blamed[0].evidence));
    assert_eq!(
        public.check(&chi, 3, &b, &partials[3]),
        Err(Fault::Unsigned)
    );
    // The evidence is about this purchase only.
    assert!(!public.shows_fault(&chi, 4, &b, &blamed[0].evidence));
    // An honest answer shows no fault.
    assert!(!public.shows_fault(&chi, 3, &b, &partials[0]));
}

#[test]
fn too_few_correct_answers_combine_nothing() {
    let c = &dkg::replay(&dkg::parse_history("4:1:92").unwrap()).unwrap()[0];
    let public = PublicCommittee::from(c);
    let chi = [9u8; 32];
    let b = request(b"purchase 0");
    let wrong = bls::answer(&c.shares[0], &request(b"elsewhere")).value;
    let partials = vec![
        SignedPartial::sign(&c.members[0], 0, chi, 0, &b, &wrong),
        SignedPartial::answer(c, 1, chi, 0, &b),
        SignedPartial::answer(c, 2, chi, 0, &b),
    ];
    match blame::combine_checked(&public, &chi, 0, &b, &partials) {
        Err(blame::CombineError::TooFew { good, need, blamed }) => {
            assert_eq!((good, need), (2, 3));
            assert_eq!(blamed[0].index, 0);
        }
        other => panic!("expected too few, got {:?}", other.map(|x| x.1.len())),
    }
}
