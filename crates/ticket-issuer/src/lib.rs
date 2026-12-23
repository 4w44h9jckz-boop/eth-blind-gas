//! The issuer side of a blind gas ticket.
//!
//! - [`dkg`]: a key generation for one key among $n$ issuers, run with
//!   Commonware's Feldman-Desmedt protocol, so no one holds the secret whole,
//!   and resharing it to a new committee under the same public key
//!   (`docs/spec/03-issuance.md`, section 3);
//! - [`blame`]: partial answers signed by their members, checked before they
//!   are combined, with evidence against a member that answers wrongly;
//! - [`chain`]: what the daemon `ticket-issuerd` needs of a local node;
//! - [`Issuer`]: answers only the purchases recorded on chain, each once.
//!
//! A blinded request carries nothing that lets an issuer match it to another,
//! so an issuer that counts only its own answers cannot tell a quorum it
//! joined from one it did not. [`CountingIssuer`] is that rule, kept to show
//! the over-issuance it allows. [`Issuer`] answers a purchase by its
//! identifier in the record every issuer reads, so a buyer gets one ticket
//! per purchase, whoever answered (`docs/spec/03-issuance.md`, section 1).

pub mod blame;
pub mod chain;
pub mod dkg;
pub mod harness;
pub mod reveals;

use std::collections::{BTreeMap, BTreeSet};
use ticket_core::{G1, MinSig, PartialSignature, Share, bls, encoding::decode_g1};

/// A purchase as the issuer contract records it.
#[derive(Clone, Debug)]
pub struct Purchase {
    pub id: u64,
    pub chi: [u8; 32],
    pub buyer: [u8; 20],
    /// The blinded request, EIP-2537 encoded.
    pub request: [u8; 128],
}

/// The purchases recorded on chain: the one record every issuer reads.
#[derive(Clone, Debug, Default)]
pub struct PurchaseBook {
    purchases: BTreeMap<u64, Purchase>,
}

impl PurchaseBook {
    /// Records a purchase, as `buy` does, and returns its identifier.
    pub fn record(&mut self, chi: [u8; 32], buyer: [u8; 20], request: [u8; 128]) -> u64 {
        let id = self.purchases.len() as u64;
        self.purchases.insert(
            id,
            Purchase {
                id,
                chi,
                buyer,
                request,
            },
        );
        id
    }

    pub fn get(&self, id: u64) -> Option<&Purchase> {
        self.purchases.get(&id)
    }

    pub fn len(&self) -> usize {
        self.purchases.len()
    }

    pub fn is_empty(&self) -> bool {
        self.purchases.is_empty()
    }
}

/// Why an issuer refused to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IssueError {
    #[error("no such purchase recorded")]
    NotPurchased,
    #[error("the purchase is under another key")]
    WrongKey,
    #[error("already answered")]
    AlreadyAnswered,
    #[error("the recorded request is not a valid point")]
    BadRequest,
    #[error("the buyer has no paid request left with this issuer")]
    NothingPaid,
}

/// An issuer that answers from the record.
pub struct Issuer {
    pub chi: [u8; 32],
    pub share: Share,
    answered: BTreeSet<u64>,
}

impl Issuer {
    pub fn new(chi: [u8; 32], share: Share) -> Self {
        Self {
            chi,
            share,
            answered: BTreeSet::new(),
        }
    }

    /// Answers purchase `id`: the request answered is the one recorded, not
    /// one the buyer supplies.
    pub fn answer(
        &mut self,
        book: &PurchaseBook,
        id: u64,
    ) -> Result<PartialSignature<MinSig>, IssueError> {
        let purchase = book.get(id).ok_or(IssueError::NotPurchased)?;
        if purchase.chi != self.chi {
            return Err(IssueError::WrongKey);
        }
        if self.answered.contains(&id) {
            return Err(IssueError::AlreadyAnswered);
        }
        let request = decode_g1(&purchase.request).map_err(|_| IssueError::BadRequest)?;
        self.answered.insert(id);
        Ok(bls::answer(&self.share, &request))
    }
}

/// The rule the over-issuance comes from: each issuer answers as many
/// requests from a buyer as the buyer paid for, counting only its own
/// answers. Kept for the test that shows the over-issuance.
pub struct CountingIssuer {
    pub share: Share,
    answered: BTreeMap<[u8; 20], u64>,
}

impl CountingIssuer {
    pub fn new(share: Share) -> Self {
        Self {
            share,
            answered: BTreeMap::new(),
        }
    }

    /// Answers any request from `buyer` while this issuer has answered fewer
    /// than `paid` of that buyer's requests.
    pub fn answer(
        &mut self,
        buyer: [u8; 20],
        paid: u64,
        request: &G1,
    ) -> Result<PartialSignature<MinSig>, IssueError> {
        let n = self.answered.entry(buyer).or_insert(0);
        if *n >= paid {
            return Err(IssueError::NothingPaid);
        }
        *n += 1;
        Ok(bls::answer(&self.share, request))
    }
}
