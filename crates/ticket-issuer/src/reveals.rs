//! The reveal count of `decisions/0032` on the branch `plan`.
//!
//! A dealer reveals, in its signed log, the dealing of every player whose
//! acknowledgement did not reach it in time. Commonware lists a player in
//! `Output::revealed` once enough selected dealers revealed its dealing; this
//! count goes further and marks every new share that the public logs, the
//! dealings of up to $f_d$ Byzantine dealers, and the polynomials of dealers
//! whose previous share was marked could fix together. It assumes nothing
//! about who is Byzantine, so it can mark shares that no one knows. It does
//! not see a share leaked some other way.
//!
//! Every member computes it the same way from public data, after the round's
//! logs are fixed and before it finalizes.

use std::collections::{BTreeMap, BTreeSet};

/// The count for one round. Dealers and players are named by their position
/// in their sorted set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Count {
    /// The new committee's quorum $t$: each dealing has degree $t - 1$.
    pub quorum: u32,
    /// $f_d$, the faults the dealers' committee tolerates.
    pub dealer_faults: u32,
    /// $f_p$, the faults the players' committee tolerates.
    pub player_faults: u32,
    /// Selected dealers whose previous share was marked and whose public
    /// reveals, with the dealings to $f_p$ Byzantine players, fix their
    /// polynomial.
    pub fixable: BTreeSet<u32>,
    /// For each player, the number of selected dealers whose dealing to it is
    /// neither revealed nor fixable.
    pub hidden: Vec<u32>,
    /// Players whose new share could be known: those with at most $f_d$
    /// hidden dealings.
    pub marked: BTreeSet<u32>,
}

/// Counts the shares a round could expose.
///
/// - `selected`: the dealers `observe` selected;
/// - `reveals`: for each dealer, the players whose dealing its log revealed
///   (dealers not selected are ignored);
/// - `previous_marked`: the previous round's marked players, which are this
///   round's dealers, at the same positions; empty in a key generation;
/// - `players`: the number of players;
/// - `quorum`, `dealer_faults`, `player_faults`: $t$, $f_d$ and $f_p$.
pub fn count(
    selected: &[u32],
    reveals: &BTreeMap<u32, BTreeSet<u32>>,
    previous_marked: &BTreeSet<u32>,
    players: u32,
    quorum: u32,
    dealer_faults: u32,
    player_faults: u32,
) -> Count {
    let empty = BTreeSet::new();
    let revealed_by = |i: u32| reveals.get(&i).unwrap_or(&empty);
    // A dealer's polynomial has degree t - 1: t points fix it. A marked
    // previous share is its value at zero, the f_p Byzantine players hold
    // their dealings, and every revealed dealing is public. Byzantine players
    // the dealer also revealed are counted twice, which can only mark more.
    let fixable: BTreeSet<u32> = selected
        .iter()
        .copied()
        .filter(|i| {
            previous_marked.contains(i)
                && 1 + player_faults as u64 + revealed_by(*i).len() as u64 >= quorum as u64
        })
        .collect();
    let mut hidden = Vec::with_capacity(players as usize);
    let mut marked = BTreeSet::new();
    for j in 0..players {
        // The selected dealers whose dealing to j is neither public nor fixed.
        // Up to f_d of them could be Byzantine and hand theirs over.
        let h = selected
            .iter()
            .filter(|i| !fixable.contains(i) && !revealed_by(**i).contains(&j))
            .count() as u32;
        hidden.push(h);
        if h <= dealer_faults {
            marked.insert(j);
        }
    }
    Count {
        quorum,
        dealer_faults,
        player_faults,
        fixable,
        hidden,
        marked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(v: &[u32]) -> BTreeSet<u32> {
        v.iter().copied().collect()
    }

    #[test]
    fn nothing_revealed_marks_nothing() {
        // Four members, f = 1, t = 3: three selected dealers hide every
        // dealing, more than f.
        let c = count(&[0, 1, 2], &BTreeMap::new(), &set(&[]), 4, 3, 1, 1);
        assert!(c.marked.is_empty());
        assert_eq!(c.hidden, vec![3, 3, 3, 3]);
    }

    #[test]
    fn f_plus_one_reveals_mark_a_player() {
        // Dealers 0 and 1 reveal player 3; dealer 2 could be Byzantine.
        let r = BTreeMap::from([(0, set(&[3])), (1, set(&[3]))]);
        let c = count(&[0, 1, 2], &r, &set(&[]), 4, 3, 1, 1);
        assert_eq!(c.marked, set(&[3]));
    }

    #[test]
    fn one_reveal_marks_once_a_dealer_is_fixable() {
        // Dealer 1's previous share was marked and it revealed one dealing:
        // 1 + f_p + 1 = 3 = t fixes it. Dealer 0 reveals player 3, dealer 2
        // could be Byzantine, so 3 has one hidden dealing.
        let r = BTreeMap::from([(0, set(&[3])), (1, set(&[0]))]);
        let c = count(&[0, 1, 2], &r, &set(&[1]), 4, 3, 1, 1);
        assert_eq!(c.fixable, set(&[1]));
        assert_eq!(c.marked, set(&[3]));
        // Without the mark, Commonware's threshold of f + 1 reveals is not met
        // and the count agrees.
        let c = count(&[0, 1, 2], &r, &set(&[]), 4, 3, 1, 1);
        assert!(c.marked.is_empty());
    }

    #[test]
    fn a_marked_dealer_with_too_few_reveals_is_not_fixable() {
        let r = BTreeMap::from([(0, set(&[3]))]);
        let c = count(&[0, 1, 2], &r, &set(&[1]), 4, 3, 1, 1);
        assert!(c.fixable.is_empty());
        assert!(c.marked.is_empty());
    }
}
