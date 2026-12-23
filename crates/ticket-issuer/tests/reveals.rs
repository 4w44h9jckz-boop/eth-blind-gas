//! The reveal count and the refusal (`decisions/0032` on the branch `plan`),
//! checked against the harness at a committee of 4.

use serde_json::{Value, json};
use ticket_issuer::{
    dkg::{self, Policy},
    harness::{self, Run},
};

fn run(policy: Policy, leak: bool) -> Value {
    harness::run(Run {
        n: 4,
        seed: 84,
        policy,
        leak,
        attack: true,
        reshares: 4,
    })
    .unwrap()
}

#[test]
fn count_off_reveals_expose_a_share_each_reshare_but_not_the_key() {
    let s = &run(Policy::Off, false)["summary"];
    assert_eq!(s["first_reshare_with_an_honest_share_worked_out"], json!(1));
    assert_eq!(s["key_learned"], json!(false));
    // Every share worked out was marked, and Commonware lists only the first.
    assert_eq!(s["of_which_not_marked"], json!(0));
    assert_eq!(s["honest_shares_worked_out_in_use"], json!(4));
    assert_eq!(s["of_which_not_listed_by_commonware"], json!(3));
}

#[test]
fn count_on_refuses_and_exposes_no_share_in_use() {
    let s = &run(Policy::Refuse, false)["summary"];
    assert_eq!(s["honest_shares_worked_out_in_use"], json!(0));
    assert_eq!(s["key_learned"], json!(false));
    assert_eq!(s["refused_rounds"].as_array().unwrap().len(), 4);
    assert_eq!(s["fresh_key_generations"], json!(1));
}

#[test]
fn one_leak_gives_the_key_with_the_count_off_only() {
    assert_eq!(
        run(Policy::Off, true)["summary"]["first_reshare_with_the_key"],
        json!(1)
    );
    let s = &run(Policy::Refuse, true)["summary"];
    assert_eq!(s["key_learned"], json!(false));
    // The count does not see the leak: the shares it leads to are not marked.
    assert!(s["of_which_not_marked"].as_u64().unwrap() > 0);
}

#[test]
fn in_synchrony_nothing_is_revealed_or_refused() {
    let h = harness::synchrony_history("4:1:71/5:2:72").unwrap();
    assert_eq!(h["reveals"], json!(0));
    assert_eq!(h["refusals"], json!(0));
    assert_eq!(h["same_as_replay"], json!(true));
    let c = dkg::replay(&dkg::parse_history("4:1:71/4:2:72").unwrap()).unwrap();
    assert!(c.iter().all(|c| c.marked.is_empty()));
}

#[test]
fn one_silent_member_is_marked_and_the_retry_without_it_passes() {
    let r = harness::silent(4, 74).unwrap();
    assert_eq!(r["with_it"]["refused"], json!(true));
    assert_eq!(r["with_it"]["marked"], json!([3]));
    assert_eq!(r["without_it"]["refused"], json!(false));
    assert_eq!(r["without_it"]["same_key"], json!(true));
}
