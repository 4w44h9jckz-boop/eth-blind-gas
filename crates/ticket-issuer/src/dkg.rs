//! A distributed key generation among simulated issuers, in one process.
//!
//! This runs Commonware's Feldman-Desmedt protocol
//! (`commonware_cryptography::bls12381::dkg::feldman_desmedt`) as its module
//! documentation shows: every issuer is both a dealer and a player, the
//! messages go directly between them, and each ends with its share. The
//! fault model is `N3f1`, so the quorum is $2f + 1$ of $n = 3f + 1$.
//! Identities are Ed25519 keys drawn from a seeded generator, so a run is
//! reproducible.

use commonware_cryptography::{
    Signer,
    bls12381::{
        dkg::feldman_desmedt::{Dealer, Info, Logs, Player, Reveal},
        primitives::sharing::Mode,
    },
    ed25519,
};
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TryCollect, ordered::Set};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use std::collections::BTreeMap;
use ticket_core::{MinSig, Share, Sharing};

/// The namespace the key generation's transcript is bound to.
pub const NAMESPACE: &[u8] = b"ETH_BLIND_GAS_DKG_V1";

/// Why a key generation failed.
#[derive(Debug, thiserror::Error)]
#[error("key generation failed: {0}")]
pub struct DkgError(pub String);

fn err(e: impl std::fmt::Debug) -> DkgError {
    DkgError(format!("{e:?}"))
}

/// Runs a key generation among `n` issuers. Returns the public sharing and
/// each issuer's share, in the order of the issuers' indices.
pub fn run(n: u32, round: u64, seed: u64) -> Result<(Sharing<MinSig>, Vec<Share>), DkgError> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let keys: Vec<ed25519::PrivateKey> = (0..n)
        .map(|_| ed25519::PrivateKey::random(&mut rng))
        .collect();
    let set: Set<ed25519::PublicKey> = keys
        .iter()
        .map(|k| k.public_key())
        .try_collect()
        .map_err(err)?;
    let info = Info::<MinSig, ed25519::PublicKey>::new::<N3f1>(
        NAMESPACE,
        round,
        None,
        Mode::NonZeroCounter,
        Reveal::V1,
        set.clone(),
        set,
    )
    .map_err(err)?;

    let mut players = BTreeMap::new();
    for k in &keys {
        players.insert(
            k.public_key(),
            Player::<MinSig, ed25519::PrivateKey>::new(info.clone(), k.clone()).map_err(err)?,
        );
    }
    let mut logs = Logs::<MinSig, ed25519::PublicKey, N3f1>::new(info.clone());
    for k in &keys {
        let (mut dealer, pub_msg, priv_msgs) =
            Dealer::start::<N3f1>(&mut rng, info.clone(), k.clone(), None).map_err(err)?;
        for (player_pk, priv_msg) in priv_msgs {
            let Some(player) = players.get_mut(&player_pk) else {
                continue;
            };
            if let Some(ack) = player
                .dealer_message::<N3f1>(k.public_key(), pub_msg.clone(), priv_msg)
                .map_err(err)?
            {
                dealer.receive_player_ack(player_pk, ack).map_err(err)?;
            }
        }
        if let Some((dealer_pk, log)) = dealer.finalize::<N3f1>().check(&info) {
            logs.record(dealer_pk, log);
        }
    }

    let mut public = None;
    let mut shares = Vec::new();
    for (_, player) in players {
        let (output, share) = player
            .finalize::<N3f1>(&mut rng, logs.clone(), &Sequential)
            .map_err(err)?;
        let sharing = output.public().clone();
        match &public {
            None => public = Some(sharing),
            Some(p) if *p != sharing => {
                return Err(DkgError("players disagree on the public key".into()));
            }
            Some(_) => {}
        }
        shares.push(share);
    }
    shares.sort_by_key(|s| s.index);
    Ok((public.expect("at least one player"), shares))
}
