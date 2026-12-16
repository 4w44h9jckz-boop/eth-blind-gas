//! A private read of account state, paid with a blind gas ticket's kind of
//! ticket under the same key (`docs/spec/09-reads.md`).
//!
//! A read ticket is a key-mode ticket of this repository's format whose
//! payer field names the read server:
//! $m = \mathtt{0x01} \Vert \chi \Vert S \Vert \mathtt{0x01} \Vert \kappa \Vert \rho$.
//! It is bought as every ticket is, with `buy(chi, req)`, which names no
//! route, and answered by the same committee. So the issuers and everyone
//! reading the chain see a purchase under $\chi$, the same for a gas ticket
//! and a read ticket.
//!
//! The reader sends the ticket, $\kappa$'s signature over the read, and a PIR
//! query. The server checks, before any work: the bytes, the mode, that
//! $\kappa$ is unspent with it, $\kappa$'s signature over its own address and
//! the query, and the ticket under its key with itself as the payer. Then it
//! marks $\kappa$ spent and answers. It keeps its own spent set: a read ticket
//! names one server, as a gas ticket names one payer.
//!
//! - [`pir`]: the PIR scheme;
//! - [`table`]: the account table;
//! - [`Server`]: the ticket check and the spent set;
//! - [`http`]: the server's and the client's few lines of HTTP.

pub mod http;
pub mod pir;
pub mod table;

use std::collections::BTreeSet;
use ticket_core::{
    G2, binding, bls,
    encoding::{G1_BYTES, decode_g1},
    keccak256,
    message::{MODE_KEY, Pay},
};

/// The tag of the hash $\kappa$ signs for a read.
pub const READ_TAG: &[u8] = b"ETH_BLIND_GAS_READ_V1";

/// What $\kappa$ signs: `keccak256(READ_TAG || server || keccak256(query))`.
pub fn read_digest(server: &[u8; 20], query: &[u8]) -> [u8; 32] {
    keccak256(&[READ_TAG, &server[..], &keccak256(query)[..]].concat())
}

/// Why the server refused a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("not a ticket's bytes")]
    Malformed,
    #[error("not a key-mode ticket")]
    NotKeyMode,
    #[error("a spent ticket")]
    Spent,
    #[error("kappa did not sign this read")]
    Binding,
    #[error("no ticket for this server")]
    NotForThisServer,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Malformed => "ErrReadMalformed",
            Refusal::NotKeyMode => "ErrReadNotKeyMode",
            Refusal::Spent => "ErrReadSpent",
            Refusal::Binding => "ErrReadBinding",
            Refusal::NotForThisServer => "ErrReadNotForThisServer",
        }
    }
}

/// A read server's ticket check and spent set.
pub struct Server {
    pub chi: [u8; 32],
    pub address: [u8; 20],
    pub pk: G2,
    spent: BTreeSet<[u8; 20]>,
}

impl Server {
    pub fn new(chi: [u8; 32], address: [u8; 20], pk: G2) -> Self {
        Self {
            chi,
            address,
            pk,
            spent: BTreeSet::new(),
        }
    }

    /// Checks a read and, if it is paid, marks its $\kappa$ spent. Returns
    /// $\kappa$.
    pub fn check(
        &mut self,
        pay: &[u8],
        signature: &[u8],
        query: &[u8],
    ) -> Result<[u8; 20], Refusal> {
        let pay = Pay::decode(pay, G1_BYTES).map_err(|_| Refusal::Malformed)?;
        if pay.mode != MODE_KEY {
            return Err(Refusal::NotKeyMode);
        }
        if self.spent.contains(&pay.kappa) {
            return Err(Refusal::Spent);
        }
        binding::check(&pay.kappa, &read_digest(&self.address, query), signature)
            .map_err(|_| Refusal::Binding)?;
        let m = pay
            .message(self.chi, self.address, None)
            .ok_or(Refusal::Malformed)?;
        let sigma = decode_g1(&pay.sigma).map_err(|_| Refusal::NotForThisServer)?;
        bls::verify(&self.pk, &m.encode(), &sigma).map_err(|_| Refusal::NotForThisServer)?;
        self.spent.insert(pay.kappa);
        Ok(pay.kappa)
    }

    pub fn spent(&self) -> usize {
        self.spent.len()
    }
}
