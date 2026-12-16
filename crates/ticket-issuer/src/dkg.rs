//! A distributed key generation among simulated issuers, in one process, and
//! resharing the key to a new committee.
//!
//! This runs Commonware's Feldman-Desmedt protocol
//! (`commonware_cryptography::bls12381::dkg::feldman_desmedt`) as its module
//! documentation shows. In a key generation every issuer is both a dealer and
//! a player. In a reshare the old committee's members are the dealers, each
//! dealing its own share, and the new committee's members are the players:
//! the public key stays the same. The messages go directly between the
//! members, and each player ends with its share. The fault model is `N3f1`,
//! so the quorum is $n - f$ with $f = \lfloor (n - 1) / 3 \rfloor$, which is
//! $2f + 1$ when $n = 3f + 1$. Identities are Ed25519 keys drawn from a seeded
//! generator, so a run is reproducible.
//!
//! Every round counts its messages and their encoded sizes, and times each
//! member's part ([`RoundMetrics`]).

use commonware_codec::{Encode, EncodeSize};
use commonware_cryptography::{
    Signer,
    bls12381::{
        dkg::feldman_desmedt::{Dealer, Info, Logs, Output, Player, Reveal},
        primitives::sharing::Mode,
    },
    ed25519,
};
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TryCollect, ordered::Set};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::{collections::BTreeMap, time::Instant};
use ticket_core::{MinSig, Share, Sharing};

/// The namespace the key generation's transcript is bound to.
pub const NAMESPACE: &[u8] = b"ETH_BLIND_GAS_DKG_V1";

/// Why a key generation or a reshare failed.
#[derive(Debug, thiserror::Error)]
#[error("key generation failed: {0}")]
pub struct DkgError(pub String);

fn err(e: impl std::fmt::Debug) -> DkgError {
    DkgError(format!("{e:?}"))
}

/// The output of a round, as every player computes it.
pub type RoundOutput = Output<MinSig, ed25519::PublicKey>;

/// A committee behind one key: each member's identity and share, in the order
/// of the shares' indices, and the round's public output.
#[derive(Clone)]
pub struct Committee {
    pub output: RoundOutput,
    /// Each member's identity key, in index order.
    pub members: Vec<ed25519::PrivateKey>,
    /// Each member's share, in index order: `shares[i].index` is `i`.
    pub shares: Vec<Share>,
}

impl Committee {
    pub fn sharing(&self) -> &Sharing<MinSig> {
        self.output.public()
    }

    pub fn size(&self) -> usize {
        self.members.len()
    }

    /// The number of answers needed to combine one.
    pub fn quorum(&self) -> u32 {
        self.sharing().required()
    }
}

/// What a round sent and how long each part took.
///
/// Each dealer sends each player a public message (its commitment) and a
/// private one (the player's share of its dealing); each player that accepts
/// returns an acknowledgement; each dealer then publishes one signed log. A
/// round that broadcasts the public message sends one per dealer instead.
#[derive(Clone, Debug, Default)]
pub struct RoundMetrics {
    pub dealers: u32,
    pub players: u32,
    pub quorum: u32,
    pub public_messages: u64,
    pub public_bytes: u64,
    pub private_messages: u64,
    pub private_bytes: u64,
    pub acks: u64,
    pub ack_bytes: u64,
    pub logs: u64,
    pub log_bytes: u64,
    pub output_bytes: u64,
    /// Each dealer's own work: dealing, taking acknowledgements, signing its log.
    pub dealer_ms: Vec<f64>,
    /// Each player's own work: checking every dealing and acknowledging it,
    /// then combining the logs into its share.
    pub player_ms: Vec<f64>,
    /// Checking one dealer's signed log, which every player does once per
    /// dealer before combining.
    pub log_check_ms: Vec<f64>,
    /// The whole round in this one process, every member in turn.
    pub total_ms: f64,
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// `n` identity keys from the seeded generator, and the generator.
fn identities(n: u32, seed: u64) -> (Vec<ed25519::PrivateKey>, ChaCha20Rng) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let keys = (0..n)
        .map(|_| ed25519::PrivateKey::random(&mut rng))
        .collect();
    (keys, rng)
}

fn set_of(keys: &[ed25519::PrivateKey]) -> Result<Set<ed25519::PublicKey>, DkgError> {
    keys.iter()
        .map(|k| k.public_key())
        .try_collect()
        .map_err(err)
}

/// One round: a key generation when `previous` is `None`, else a reshare from
/// `previous` to the members `fresh`.
fn round(
    rng: &mut ChaCha20Rng,
    round: u64,
    previous: Option<&Committee>,
    fresh: &[ed25519::PrivateKey],
) -> Result<(Committee, RoundMetrics), DkgError> {
    let total = Instant::now();
    let dealer_keys: Vec<ed25519::PrivateKey> = match previous {
        Some(c) => c.members.clone(),
        None => fresh.to_vec(),
    };
    let dealers = set_of(&dealer_keys)?;
    let players = set_of(fresh)?;
    let info = Info::<MinSig, ed25519::PublicKey>::new::<N3f1>(
        NAMESPACE,
        round,
        previous.map(|c| c.output.clone()),
        Mode::NonZeroCounter,
        Reveal::V1,
        dealers.clone(),
        players.clone(),
    )
    .map_err(err)?;

    let mut m = RoundMetrics {
        dealers: dealers.len() as u32,
        players: players.len() as u32,
        ..Default::default()
    };
    let mut player_ms: BTreeMap<ed25519::PublicKey, f64> = BTreeMap::new();
    let mut ps = BTreeMap::new();
    for k in fresh {
        let t = Instant::now();
        let p = Player::<MinSig, ed25519::PrivateKey>::new(info.clone(), k.clone()).map_err(err)?;
        player_ms.insert(k.public_key(), ms(t));
        ps.insert(k.public_key(), p);
    }
    let mut logs = Logs::<MinSig, ed25519::PublicKey, N3f1>::new(info.clone());
    for (i, k) in dealer_keys.iter().enumerate() {
        let share = previous.map(|c| c.shares[i].clone());
        let t = Instant::now();
        let (mut dealer, pub_msg, priv_msgs) =
            Dealer::start::<N3f1>(&mut *rng, info.clone(), k.clone(), share).map_err(err)?;
        let mut dealer_ms = ms(t);
        let pub_bytes = pub_msg.encode_size() as u64;
        for (player_pk, priv_msg) in priv_msgs {
            m.public_messages += 1;
            m.public_bytes += pub_bytes;
            m.private_messages += 1;
            m.private_bytes += priv_msg.encode().len() as u64;
            let Some(player) = ps.get_mut(&player_pk) else {
                continue;
            };
            let t = Instant::now();
            let ack = player
                .dealer_message::<N3f1>(k.public_key(), pub_msg.clone(), priv_msg)
                .map_err(err)?;
            *player_ms.get_mut(&player_pk).expect("a player") += ms(t);
            if let Some(ack) = ack {
                m.acks += 1;
                m.ack_bytes += ack.encode().len() as u64;
                let t = Instant::now();
                dealer.receive_player_ack(player_pk, ack).map_err(err)?;
                dealer_ms += ms(t);
            }
        }
        let t = Instant::now();
        let signed = dealer.finalize::<N3f1>();
        dealer_ms += ms(t);
        m.dealer_ms.push(dealer_ms);
        m.logs += 1;
        m.log_bytes += signed.encode_size() as u64;
        let t = Instant::now();
        let checked = signed.check(&info);
        m.log_check_ms.push(ms(t));
        if let Some((dealer_pk, log)) = checked {
            logs.record(dealer_pk, log);
        }
    }

    let mut output: Option<RoundOutput> = None;
    let mut shares = Vec::new();
    for (pk, player) in ps {
        let t = Instant::now();
        let (out, share) = player
            .finalize::<N3f1>(&mut *rng, logs.clone(), &Sequential)
            .map_err(err)?;
        *player_ms.get_mut(&pk).expect("a player") += ms(t);
        match &output {
            None => output = Some(out),
            Some(o) if *o != out => {
                return Err(DkgError("players disagree on the output".into()));
            }
            Some(_) => {}
        }
        shares.push(share);
    }
    let output = output.expect("at least one player");
    shares.sort_by_key(|s| s.index);
    // Order the identities as the shares are: by their index in the player set.
    let mut members = fresh.to_vec();
    members.sort_by_key(|k| output.players().position(&k.public_key()));
    for (i, s) in shares.iter().enumerate() {
        if s.index.get() as usize != i {
            return Err(DkgError("share indices are not 0 to n - 1".into()));
        }
    }
    m.quorum = output.public().required();
    m.output_bytes = output.encode_size() as u64;
    m.player_ms = player_ms.into_values().collect();
    m.total_ms = ms(total);
    Ok((
        Committee {
            output,
            members,
            shares,
        },
        m,
    ))
}

/// A key generation among `n` new issuers.
pub fn generate(n: u32, round_: u64, seed: u64) -> Result<(Committee, RoundMetrics), DkgError> {
    let (keys, mut rng) = identities(n, seed);
    round(&mut rng, round_, None, &keys)
}

/// Reshares `previous`'s key to `n` new issuers, whose identities come from
/// `seed`. Every member of `previous` deals its share. The public key does not
/// change.
pub fn reshare(
    previous: &Committee,
    n: u32,
    round_: u64,
    seed: u64,
) -> Result<(Committee, RoundMetrics), DkgError> {
    let (keys, mut rng) = identities(n, seed);
    round(&mut rng, round_, Some(previous), &keys)
}

/// One step of a committee's history: `n` members, a round counter and a seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub n: u32,
    pub round: u64,
    pub seed: u64,
}

impl std::str::FromStr for Step {
    type Err = DkgError;

    /// `N:ROUND:SEED`.
    fn from_str(s: &str) -> Result<Self, DkgError> {
        let p: Vec<&str> = s.split(':').collect();
        if p.len() != 3 {
            return Err(DkgError(format!("a step is N:ROUND:SEED, not {s}")));
        }
        Ok(Step {
            n: p[0].parse().map_err(err)?,
            round: p[1].parse().map_err(err)?,
            seed: p[2].parse().map_err(err)?,
        })
    }
}

/// Parses `N:ROUND:SEED[/N:ROUND:SEED...]`: a key generation, then reshares.
pub fn parse_history(s: &str) -> Result<Vec<Step>, DkgError> {
    s.split('/').map(str::parse).collect()
}

/// Replays a committee's history: the key generation of its first step, then
/// a reshare for each later one. Returns every committee in turn. Each step is
/// deterministic, so no share is ever written to disk.
pub fn replay(history: &[Step]) -> Result<Vec<Committee>, DkgError> {
    let mut out: Vec<Committee> = Vec::new();
    for s in history {
        let c = match out.last() {
            None => generate(s.n, s.round, s.seed)?.0,
            Some(previous) => reshare(previous, s.n, s.round, s.seed)?.0,
        };
        out.push(c);
    }
    if out.is_empty() {
        return Err(DkgError("an empty history".into()));
    }
    Ok(out)
}

/// Runs a key generation among `n` issuers. Returns the public sharing and
/// each issuer's share, in the order of the issuers' indices.
pub fn run(n: u32, round_: u64, seed: u64) -> Result<(Sharing<MinSig>, Vec<Share>), DkgError> {
    let (c, _) = generate(n, round_, seed)?;
    Ok((c.sharing().clone(), c.shares))
}
