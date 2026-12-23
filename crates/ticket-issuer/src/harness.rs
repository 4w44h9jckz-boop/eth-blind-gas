//! The reveals harness of `decisions/0032` on the branch `plan`.
//!
//! It plays $f$ Byzantine members of a committee of $n = 3f + 1$ that
//! reshares its key to itself. The Byzantine members follow the protocol,
//! acknowledge every dealing, reveal nothing, and pool what they hold. The
//! adversary also controls delivery: it delays chosen honest members'
//! acknowledgements past the dealers' deadline, so the dealers reveal those
//! dealings in their public logs, and chosen dealers' logs past the
//! selection, so `observe` selects the dealers it wants.
//!
//! - With no honest share known, $f + 1$ honest dealers are selected, and
//!   each reveals the dealings of the other $f$ honest members.
//! - With $k \le f$ honest shares known, those holders are selected with
//!   $f + 1 - k$ more honest dealers, which reveal the dealings of the $f$
//!   honest members left out. Each known holder spends its $f$ reveals on the
//!   honest members that are not targets, which with its known share and the
//!   $f$ dealings sent to Byzantine players fixes its polynomial.
//!
//! From what the adversary holds (every dealing to a Byzantine player, the
//! Byzantine dealers' whole polynomials, every revealed dealing, and every
//! share it knows), the harness works out every dealing and new share it can
//! by interpolation, checks each against the true value, and tries the key.
//! A share worked out of a refused round is reported apart: no member holds
//! it.

use crate::dkg::{self, Committee, Dealings, DkgError, End, Net, Policy, Seen, scalar_of};
use commonware_math::algebra::{CryptoGroup, Field};
use commonware_utils::{Faults, N3f1};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use ticket_core::{G2, Scalar};

/// The evaluation point of position `pos` (Commonware's `NonZeroCounter`).
fn x_of(pos: u32) -> Scalar {
    Scalar::from(pos as u64 + 1)
}

fn zero() -> Scalar {
    Scalar::from(0u64)
}

/// The value at `x` of the polynomial of degree `points.len() - 1` through
/// `points`, whose first coordinates are distinct.
pub fn interpolate(points: &[(Scalar, Scalar)], x: &Scalar) -> Scalar {
    let mut acc = zero();
    for (i, (xi, yi)) in points.iter().enumerate() {
        let mut num = Scalar::from(1u64);
        let mut den = Scalar::from(1u64);
        for (k, (xk, _)) in points.iter().enumerate() {
            if k != i {
                num *= &(x.clone() - xk);
                den *= &(xi.clone() - xk);
            }
        }
        acc += &(yi.clone() * &num * &den.inv());
    }
    acc
}

/// A player's new share from the selected dealers' dealings to it: their sum
/// in a key generation, and in a reshare their Lagrange combination at zero
/// over the dealers' previous points, so the secret does not change.
fn combine(
    selected: &[u32],
    dealing: impl Fn(u32) -> Option<Scalar>,
    reshare: bool,
) -> Option<Scalar> {
    let mut acc = zero();
    for &i in selected {
        let d = dealing(i)?;
        let w = if reshare {
            let mut num = Scalar::from(1u64);
            let mut den = Scalar::from(1u64);
            for &k in selected {
                if k != i {
                    num *= &(zero() - &x_of(k));
                    den *= &(x_of(i) - &x_of(k));
                }
            }
            num * &den.inv()
        } else {
            Scalar::from(1u64)
        };
        acc += &(w * &d);
    }
    Some(acc)
}

/// What the adversary works out of one round.
struct Worked {
    /// Honest dealers whose polynomial it fixed.
    fixed: BTreeSet<u32>,
    /// Every player's new share it can compute, Byzantine players included.
    shares: BTreeMap<u32, Scalar>,
    /// Every player's new share, from the true dealings.
    truth: Vec<Scalar>,
}

fn work_out(
    d: &Dealings,
    seen: &Seen,
    byz: &BTreeSet<u32>,
    known: &BTreeMap<u32, Scalar>,
    reshare: bool,
) -> Result<Worked, DkgError> {
    let n = d.values.len() as u32;
    let t = d.quorum as usize;
    let empty = BTreeSet::new();
    let mut rows: Vec<Vec<Option<Scalar>>> = vec![vec![None; n as usize]; n as usize];
    let mut fixed = BTreeSet::new();
    for i in 0..n {
        let row = &d.values[i as usize];
        if byz.contains(&i) {
            rows[i as usize] = row.iter().cloned().map(Some).collect();
            continue;
        }
        let mut points: BTreeMap<u32, Scalar> = BTreeMap::new();
        for &j in byz.iter().chain(seen.reveals.get(&i).unwrap_or(&empty)) {
            points.insert(j, row[j as usize].clone());
        }
        for (&j, v) in &points {
            rows[i as usize][j as usize] = Some(v.clone());
        }
        let mut pts: Vec<(Scalar, Scalar)> =
            points.iter().map(|(&j, v)| (x_of(j), v.clone())).collect();
        if reshare && let Some(s) = known.get(&i) {
            pts.push((zero(), s.clone()));
        }
        if pts.len() >= t {
            let pts = &pts[..t];
            for j in 0..n {
                let v = interpolate(pts, &x_of(j));
                if v != row[j as usize] {
                    return Err(DkgError(format!(
                        "dealer {i}'s polynomial, fixed from {t} points, misses player {j}"
                    )));
                }
                rows[i as usize][j as usize] = Some(v);
            }
            if reshare
                && interpolate(pts, &zero()) != d.previous.as_ref().expect("a reshare")[i as usize]
            {
                return Err(DkgError(format!(
                    "dealer {i}'s polynomial does not pass through its share"
                )));
            }
            fixed.insert(i);
        }
    }
    let mut shares = BTreeMap::new();
    let mut truth = Vec::with_capacity(n as usize);
    for j in 0..n {
        if let Some(s) = combine(
            &seen.selected,
            |i| rows[i as usize][j as usize].clone(),
            reshare,
        ) {
            shares.insert(j, s);
        }
        truth.push(
            combine(
                &seen.selected,
                |i| Some(d.values[i as usize][j as usize].clone()),
                reshare,
            )
            .expect("every true dealing"),
        );
    }
    for (j, s) in &shares {
        if *s != truth[*j as usize] {
            return Err(DkgError(format!("player {j}'s worked-out share is wrong")));
        }
    }
    Ok(Worked {
        fixed,
        shares,
        truth,
    })
}

/// Whether `points` (position, share) of a sharing under `public` give its
/// secret: at least `t` of them, interpolated at zero, against the key.
fn key_from(points: &BTreeMap<u32, Scalar>, t: u32, public: &G2) -> bool {
    if (points.len() as u32) < t {
        return false;
    }
    let pts: Vec<(Scalar, Scalar)> = points
        .iter()
        .take(t as usize)
        .map(|(&j, s)| (x_of(j), s.clone()))
        .collect();
    G2::generator() * &interpolate(&pts, &zero()) == *public
}

fn ids(s: &BTreeSet<u32>) -> Value {
    json!(s.iter().collect::<Vec<_>>())
}

/// One run of the harness.
#[derive(Clone, Copy, Debug)]
pub struct Run {
    pub n: u32,
    pub seed: u64,
    pub policy: Policy,
    /// One honest member's share, of the first round in which reveals were
    /// made, is given to the adversary after that round.
    pub leak: bool,
    /// Whether the adversary delays acknowledgements and logs at all.
    pub attack: bool,
    pub reshares: u32,
}

/// The refused attempts in a row after which a fresh key generation is asked
/// for (`decisions/0032`, item 3).
pub const REFUSALS_BEFORE_FRESH_KEY: u32 = 3;

/// The delays for one round: the selection, its targets, the known holders
/// that are fixed, and the dealers that reveal the targets.
fn plan(n: u32, f: u32, byz: &BTreeSet<u32>, known_honest: &[u32]) -> (Net, Value) {
    let honest: Vec<u32> = (0..n).filter(|p| !byz.contains(p)).collect();
    let k: Vec<u32> = known_honest.iter().copied().take(f as usize).collect();
    let x: Vec<u32> = honest
        .iter()
        .copied()
        .filter(|p| !k.contains(p))
        .take((f + 1) as usize - k.len())
        .collect();
    let targets: Vec<u32> = honest
        .iter()
        .copied()
        .filter(|p| !k.contains(p) && !x.contains(p))
        .collect();
    let selected: BTreeSet<u32> = byz.iter().chain(&k).chain(&x).copied().collect();
    let mut net = Net {
        late_logs: (0..n).filter(|p| !selected.contains(p)).collect(),
        ..Net::default()
    };
    for &i in &x {
        for &j in &targets {
            net.late_acks.insert((i, j));
        }
    }
    for &i in &k {
        for &j in x.iter().chain(&k) {
            if j != i {
                net.late_acks.insert((i, j));
            }
        }
    }
    let v = json!({
        "selected": ids(&selected),
        "fixing": k,
        "revealing": x,
        "targets": targets,
        "late_acks": net.late_acks.iter().map(|(a, b)| [a, b]).collect::<Vec<_>>(),
        "late_logs": ids(&net.late_logs),
    });
    (net, v)
}

fn seen_json(seen: &Seen) -> Value {
    json!({
        "selected": seen.selected,
        "reveals": seen.reveals.iter().map(|(i, r)| (i.to_string(), ids(r))).collect::<BTreeMap<_, _>>(),
        "listed_by_commonware": ids(&seen.listed),
        "fixable": ids(&seen.count.fixable),
        "hidden": seen.count.hidden,
        "marked": ids(&seen.count.marked),
    })
}

fn fresh_generation(
    rng: &mut rand_chacha::ChaCha20Rng,
    round: u64,
    members: &[commonware_cryptography::ed25519::PrivateKey],
    policy: Policy,
) -> Result<Committee, DkgError> {
    match dkg::round_with(rng, round, None, members, &Net::default(), policy)?.0 {
        End::Done(c) => Ok(c),
        End::Refused => Err(DkgError("a key generation in synchrony was refused".into())),
    }
}

/// Runs the harness once and reports every round.
pub fn run(cfg: Run) -> Result<Value, DkgError> {
    let n = cfg.n;
    let f = N3f1::max_faults(n);
    let t = N3f1::quorum(n);
    if n != 3 * f + 1 {
        return Err(DkgError(format!("the harness plays n = 3f + 1, not {n}")));
    }
    let byz: BTreeSet<u32> = (n - f..n).collect();
    let (keys, mut rng) = dkg::identities(n, cfg.seed);
    let mut round_no = 1u64;
    // The key is generated with every acknowledgement in time: the attack is
    // on reshares, as section 3 of `docs/spec/08-threats.md` describes it.
    let mut committee = fresh_generation(&mut rng, round_no, &keys, cfg.policy)?;
    let public = *committee.sharing().public();
    let own = |c: &Committee| -> BTreeMap<u32, Scalar> {
        byz.iter()
            .map(|&j| (j, scalar_of(&c.shares[j as usize])))
            .collect()
    };
    let mut known = own(&committee);
    let mut rounds =
        vec![json!({"round": round_no, "kind": "key generation", "reveals": 0, "refused": false})];
    let mut refused_in_row = 0u32;
    let mut leaked: Option<u32> = None;
    let mut first_share: Option<u32> = None;
    let mut first_key: Option<u32> = None;
    let mut refused_rounds = Vec::new();
    let mut fresh = 0u32;
    let (mut in_use, mut unmarked, mut unlisted, mut from_refused) = (0u32, 0u32, 0u32, 0u32);
    let mut would_be_key = false;
    for a in 1..=cfg.reshares {
        round_no += 1;
        let members = committee.members.clone();
        let known_honest: Vec<u32> = known.keys().copied().filter(|p| !byz.contains(p)).collect();
        let (net, planned) = if cfg.attack && (known_honest.len() as u32) <= f {
            let (net, v) = plan(n, f, &byz, &known_honest);
            (net, v)
        } else {
            (Net::default(), Value::Null)
        };
        let (end, m, seen, d) = dkg::round_with(
            &mut rng,
            round_no,
            Some(&committee),
            &members,
            &net,
            cfg.policy,
        )?;
        if !planned.is_null() && json!(seen.selected) != planned["selected"] {
            return Err(DkgError(format!(
                "round {round_no}: selected {:?}, not as planned",
                seen.selected
            )));
        }
        let w = work_out(&d, &seen, &byz, &known, true)?;
        let worked: BTreeSet<u32> = w
            .shares
            .keys()
            .copied()
            .filter(|p| !byz.contains(p))
            .collect();
        let mut row = json!({
            "round": round_no,
            "kind": "reshare",
            "reshare": a,
            "known_honest_before": known_honest,
            "planned": planned,
            "seen": seen_json(&seen),
            "reveals": m.reveals,
            "fixed_by_adversary": ids(&w.fixed),
            "worked_out": ids(&worked),
        });
        match end {
            End::Done(c) => {
                for (j, s) in w.truth.iter().enumerate() {
                    if *s != scalar_of(&c.shares[j]) {
                        return Err(DkgError(format!(
                            "round {round_no}: the share formula misses player {j}"
                        )));
                    }
                }
                let um: BTreeSet<u32> = worked.difference(&seen.count.marked).copied().collect();
                let ul: BTreeSet<u32> = worked.difference(&seen.listed).copied().collect();
                in_use += worked.len() as u32;
                unmarked += um.len() as u32;
                unlisted += ul.len() as u32;
                if !worked.is_empty() && first_share.is_none() {
                    first_share = Some(a);
                }
                row["refused"] = json!(false);
                row["worked_out_unmarked"] = ids(&um);
                row["worked_out_not_listed"] = ids(&ul);
                known = own(&c);
                for &j in &worked {
                    known.insert(j, w.shares[&j].clone());
                }
                committee = c;
                refused_in_row = 0;
            }
            End::Refused => {
                // The would-be shares share the key's constant term: try it.
                let points: BTreeMap<u32, Scalar> = w.shares.clone();
                let wk = key_from(&points, t, &public);
                would_be_key |= wk;
                from_refused += worked.len() as u32;
                refused_rounds.push(round_no);
                row["refused"] = json!(true);
                row["would_be_points"] = json!(points.len());
                row["would_be_key"] = json!(wk);
                refused_in_row += 1;
            }
        }
        if cfg.leak && leaked.is_none() && m.reveals > 0 {
            let p = (0..n)
                .find(|p| !byz.contains(p) && !known.contains_key(p))
                .expect("an honest share not known");
            known.insert(p, scalar_of(&committee.shares[p as usize]));
            leaked = Some(p);
            row["leaked"] = json!(p);
        }
        let key = key_from(&known, t, committee.sharing().public());
        if key && first_key.is_none() {
            first_key = Some(a);
        }
        row["known_honest_after"] = json!(
            known
                .keys()
                .filter(|p| !byz.contains(p))
                .collect::<Vec<_>>()
        );
        row["points_of_the_sharing_in_use"] = json!(known.len());
        row["key_learned"] = json!(key);
        rounds.push(row);
        if key {
            // A reshare keeps the key: once learned, it stays learned.
            break;
        }
        if refused_in_row == REFUSALS_BEFORE_FRESH_KEY {
            round_no += 1;
            fresh += 1;
            committee = fresh_generation(&mut rng, round_no, &members, cfg.policy)?;
            known = own(&committee);
            refused_in_row = 0;
            rounds.push(json!({"round": round_no, "kind": "fresh key generation", "reveals": 0, "refused": false}));
        }
    }
    Ok(json!({
        "n": n,
        "f": f,
        "quorum": t,
        "seed": cfg.seed,
        "count": match cfg.policy { Policy::Refuse => "on", Policy::Off => "off" },
        "leak": cfg.leak,
        "attack": cfg.attack,
        "byzantine": ids(&byz),
        "rounds": rounds,
        "summary": {
            "reshares": cfg.reshares,
            "reshares_run": rounds.iter().filter(|r| r["kind"] == json!("reshare")).count(),
            "first_reshare_with_an_honest_share_worked_out": first_share,
            "first_reshare_with_the_key": first_key,
            "key_learned": first_key.is_some(),
            "refused_rounds": refused_rounds,
            "fresh_key_generations": fresh,
            "honest_shares_worked_out_in_use": in_use,
            "of_which_not_marked": unmarked,
            "of_which_not_listed_by_commonware": unlisted,
            "honest_shares_worked_out_of_refused_rounds": from_refused,
            "key_from_a_refused_round": would_be_key,
            "leaked": leaked,
        },
    }))
}

/// Replays a committee history in synchrony, every acknowledgement in time,
/// with the count on: as Phase 5 ran it, plus the count.
pub fn synchrony_history(history: &str) -> Result<Value, DkgError> {
    let steps = dkg::parse_history(history)?;
    let mut prev: Option<Committee> = None;
    let mut rows = Vec::new();
    let mut refusals = 0u32;
    let mut reveals = 0u64;
    let mut marked = 0u32;
    for s in &steps {
        let (keys, mut rng) = dkg::identities(s.n, s.seed);
        let (end, m, seen, _) = dkg::round_with(
            &mut rng,
            s.round,
            prev.as_ref(),
            &keys,
            &Net::default(),
            Policy::Refuse,
        )?;
        reveals += m.reveals;
        marked += m.marked;
        rows.push(json!({"n": s.n, "round": s.round, "reveals": m.reveals, "marked": ids(&seen.count.marked), "refused": m.refused}));
        match end {
            End::Done(c) => prev = Some(c),
            End::Refused => {
                refusals += 1;
                break;
            }
        }
    }
    let replayed = dkg::replay(&steps)?;
    let same = prev
        .as_ref()
        .is_some_and(|c| c.output == replayed.last().expect("a committee").output);
    Ok(
        json!({"history": history, "rounds": rows, "reveals": reveals, "marked": marked, "refusals": refusals, "same_as_replay": same}),
    )
}

/// A committee of `n` generated and then reshared to itself `reshares` times
/// in synchrony, with the count on.
pub fn synchrony_self(n: u32, seed: u64, reshares: u32) -> Result<Value, DkgError> {
    let (keys, mut rng) = dkg::identities(n, seed);
    let mut c = fresh_generation(&mut rng, 1, &keys, Policy::Refuse)?;
    let mut rows = Vec::new();
    let (mut refusals, mut reveals, mut marked) = (0u32, 0u64, 0u32);
    for r in 0..reshares {
        let members = c.members.clone();
        let (end, m, seen, _) = dkg::round_with(
            &mut rng,
            2 + r as u64,
            Some(&c),
            &members,
            &Net::default(),
            Policy::Refuse,
        )?;
        reveals += m.reveals;
        marked += m.marked;
        rows.push(json!({"round": 2 + r as u64, "reveals": m.reveals, "marked": ids(&seen.count.marked), "refused": m.refused}));
        match end {
            End::Done(next) => c = next,
            End::Refused => refusals += 1,
        }
    }
    Ok(
        json!({"n": n, "seed": seed, "reshares": reshares, "rounds": rows, "reveals": reveals, "marked": marked, "refusals": refusals}),
    )
}

/// One member stays silent in a reshare: it acknowledges no dealing and its
/// log never arrives. Every other dealer reveals its dealing, which the count
/// marks, so the round is refused (`decisions/0032`, item 5). The retry
/// reshares to the committee without it, which the count lets through.
pub fn silent(n: u32, seed: u64) -> Result<Value, DkgError> {
    let (keys, mut rng) = dkg::identities(n, seed);
    let c = fresh_generation(&mut rng, 1, &keys, Policy::Refuse)?;
    let p = n - 1;
    let net = Net {
        late_acks: (0..n).filter(|&i| i != p).map(|i| (i, p)).collect(),
        late_logs: BTreeSet::from([p]),
    };
    let members = c.members.clone();
    let (end, m, seen, _) = dkg::round_with(&mut rng, 2, Some(&c), &members, &net, Policy::Refuse)?;
    let first = json!({
        "round": 2,
        "players": n,
        "reveals": m.reveals,
        "marked": ids(&seen.count.marked),
        "listed_by_commonware": ids(&seen.listed),
        "refused": matches!(end, End::Refused),
    });
    // The retry leaves the silent member out of the players. It is still a
    // dealer, since it held a share, and its log still does not arrive.
    let others: Vec<_> = members
        .iter()
        .enumerate()
        .filter(|(i, _)| *i as u32 != p)
        .map(|(_, k)| k.clone())
        .collect();
    let net = Net {
        late_logs: BTreeSet::from([p]),
        ..Net::default()
    };
    let (end, m, seen, _) = dkg::round_with(&mut rng, 3, Some(&c), &others, &net, Policy::Refuse)?;
    let (refused, same_key) = match &end {
        End::Done(next) => (false, next.sharing().public() == c.sharing().public()),
        End::Refused => (true, false),
    };
    let retry = json!({
        "round": 3,
        "players": n - 1,
        "reveals": m.reveals,
        "marked": ids(&seen.count.marked),
        "refused": refused,
        "same_key": same_key,
    });
    Ok(json!({"n": n, "seed": seed, "silent_member": p, "with_it": first, "without_it": retry}))
}
