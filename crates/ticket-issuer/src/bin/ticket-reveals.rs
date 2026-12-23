//! `ticket-reveals`: the runs of the reveals harness (`decisions/0032` on the
//! branch `plan`, item 7), printed as one JSON document.
//!
//! - reveals only, at committees of 4 and 7, with the count off and on;
//! - reveals and one leaked honest share, the same;
//! - every acknowledgement in time, with the count on: Phase 5's committees
//!   `4:1:71/5:2:72/7:3:73`, and committees of 4, 5 and 7 resharing to
//!   themselves;
//! - one member silent, at committees of 4 and 7: the cost of item 5.
//!
//! Every run is deterministic from its seed.

use serde_json::{Value, json};
use ticket_issuer::{
    dkg::Policy,
    harness::{self, REFUSALS_BEFORE_FRESH_KEY, Run},
};

const RESHARES: u32 = 6;
const PHASE5: &str = "4:1:71/5:2:72/7:3:73";

fn main() {
    if let Err(e) = go() {
        eprintln!("ticket-reveals: {e}");
        std::process::exit(1);
    }
}

fn go() -> Result<(), Box<dyn std::error::Error>> {
    let mut runs = Vec::new();
    for n in [4u32, 7] {
        for leak in [false, true] {
            for policy in [Policy::Off, Policy::Refuse] {
                let r = harness::run(Run {
                    n,
                    seed: 80 + n as u64,
                    policy,
                    leak,
                    attack: true,
                    reshares: RESHARES,
                })
                .map_err(|e| e.0)?;
                runs.push(r);
            }
        }
    }
    let history = harness::synchrony_history(PHASE5).map_err(|e| e.0)?;
    let mut selves = Vec::new();
    for (n, seed) in [(4u32, 71u64), (5, 72), (7, 73)] {
        selves.push(harness::synchrony_self(n, seed, RESHARES).map_err(|e| e.0)?);
    }

    let mut silent = Vec::new();
    for (n, seed) in [(4u32, 74u64), (7, 77)] {
        silent.push(harness::silent(n, seed).map_err(|e| e.0)?);
    }

    let pick = |leak: bool, count: &str| -> Vec<&Value> {
        runs.iter()
            .filter(|r| r["leak"] == json!(leak) && r["count"] == json!(count))
            .collect()
    };
    let s = |r: &Value, k: &str| r["summary"][k].clone();
    let num = |r: &Value, k: &str| s(r, k).as_u64().unwrap_or(0);

    // Would show it wrong, as written in PLAN.md on the branch `plan`
    // (Phase 8, Part B) before any run.
    let on_unmarked = pick(false, "on")
        .iter()
        .any(|r| num(r, "of_which_not_marked") > 0 || s(r, "key_learned") == json!(true));
    let on_unmarked_leak = pick(true, "on")
        .iter()
        .any(|r| num(r, "of_which_not_marked") > 0 || s(r, "key_learned") == json!(true));
    let sync_refused = history["refusals"].as_u64().unwrap_or(0) > 0
        || selves
            .iter()
            .any(|r| r["refusals"].as_u64().unwrap_or(0) > 0);
    let off_cannot = pick(false, "off").iter().any(|r| {
        s(r, "first_reshare_with_an_honest_share_worked_out") != json!(1)
            || num(r, "of_which_not_listed_by_commonware") == 0
    });

    let out = json!({
        "harness": "decisions/0032 on the branch plan, items 6 and 7",
        "reshares_per_run": RESHARES,
        "refusals_before_a_fresh_key": REFUSALS_BEFORE_FRESH_KEY,
        "runs": runs,
        "synchrony": {
            "phase_5_history": history,
            "resharing_to_itself": selves,
        },
        "one_member_silent": {
            "note": "added after the runs of decisions/0032 item 7, to show the cost its item 5 states: a member that acknowledges nothing is marked, and the round refused",
            "runs": silent,
        },
        "would_show_it_wrong": [
            {
                "item": "with the count on, the harness works out a share that the count had not marked, or learns the key",
                "runs": "reveals only, count on, committees of 4 and 7",
                "met": on_unmarked,
                "in_the_leak_runs": on_unmarked_leak,
                "note": "decisions/0032, item 2, states before any run that the count does not see a share leaked some other way; the leak runs are reported beside the item, not in place of it",
            },
            {
                "item": "with every acknowledgement in time, the daemon refuses a reshare",
                "runs": "the Phase 5 history and committees of 4, 5 and 7 resharing to themselves, count on",
                "met": sync_refused,
            },
            {
                "item": "with the count off, the harness cannot work out the share that section 3 says it can",
                "runs": "reveals only, count off, committees of 4 and 7: an honest share in the first reshare, and later shares that Output::revealed does not list",
                "met": off_cannot,
            },
        ],
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
