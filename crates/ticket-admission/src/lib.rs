//! The ERC-4337 admission profile (`docs/spec/07-admission.md`): what a
//! mempool node checks on a ticket before it simulates the operation that
//! carries it. This is the reference the profile's vectors are made with;
//! skandha's ERC-4337 mempool plays the same vectors (`skandha/`).
//!
//! The checks run in order of cost, the pairing check last:
//! A-1, A-9, A-3, A-8, A-6, A-5, A-4, A-7, then A-2. The first that fails
//! gives the verdict.

use ticket_core::binding;
use ticket_core::bls;
use ticket_core::encoding::{G1_BYTES, decode_g1, decode_g2};
use ticket_core::keccak256;
use ticket_core::message::{MODE_KEY, Pay, Slot};
use ticket_core::userop::{PAYMASTER_DATA_OFFSET, split_paymaster_signature};

/// The issuer contract's grace period $G$ (`docs/spec/01-ticket.md`).
pub const GRACE: u64 = 86_400;
/// ERC-7562's `MIN_UNSTAKE_DELAY`.
pub const MIN_UNSTAKE_DELAY: u64 = 86_400;
/// The route byte of the ERC-4337 payer (`docs/spec/07-admission.md`, A-1).
pub const ROUTE_4337: u8 = 0x01;

/// Why a node refuses a ticket before simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the operation's maximum cost is above the key's denomination")]
    TicketShape,
    #[error("the ticket does not verify under the payer's key")]
    TicketInvalid,
    #[error("kappa did not sign the operation")]
    TicketUnbound,
    #[error("outside the key's spending window")]
    TicketWindow,
    #[error("another operation under this ticket is pending")]
    TicketPending,
    #[error("the ticket is spent")]
    TicketSpent,
    #[error("the ticket already failed simulation once")]
    TicketUsed,
    #[error("the payer cannot cover one more pending operation")]
    PayerReserved,
    #[error("the payer is not staked")]
    PayerUnstaked,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::TicketShape => "ErrTicketShape",
            Self::TicketInvalid => "ErrTicketInvalid",
            Self::TicketUnbound => "ErrTicketUnbound",
            Self::TicketWindow => "ErrTicketWindow",
            Self::TicketPending => "ErrTicketPending",
            Self::TicketSpent => "ErrTicketSpent",
            Self::TicketUsed => "ErrTicketUsed",
            Self::PayerReserved => "ErrPayerReserved",
            Self::PayerUnstaked => "ErrPayerUnstaked",
        }
    }
}

/// What the node is configured with, and the chain's time.
#[derive(Clone, Debug)]
pub struct Chain {
    /// The issuer contract.
    pub issuer: [u8; 20],
    /// The issuer contract's init-code hash for ERC-4337 payers.
    pub init_code_hash: [u8; 32],
    /// The latest block's timestamp.
    pub now: u64,
    /// The chain's `MIN_STAKE_VALUE`, in wei.
    pub min_stake: u128,
}

/// The payer named by the operation, as the node reads it.
#[derive(Clone, Debug)]
pub struct Payer {
    pub address: [u8; 20],
    /// What the payer's `CHI()` returns; `None` if it has no such function.
    pub chi: Option<[u8; 32]>,
    pub deposit: u128,
    pub stake: u128,
    pub unstake_delay: u64,
    /// The kappas recorded as spent at the payer, of those the node asked
    /// about.
    pub spent: Vec<[u8; 20]>,
}

/// The key, from the issuer contract's `keyOf` and `pkOf`.
#[derive(Clone, Debug)]
pub struct Key {
    pub pk: Vec<u8>,
    pub start: u64,
    pub end: u64,
    pub denomination: u128,
    /// The breaker tripped or the key was declared compromised. Not a
    /// reason to refuse: the payer honours the key's tickets until it runs
    /// dry (`docs/spec/04-escrow-and-caps.md`, section 3), and A-7 refuses
    /// once it cannot cover one more.
    pub stopped: bool,
}

/// An operation the node holds as pending under a ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub payer: [u8; 20],
    pub kappa: [u8; 20],
    pub sender: [u8; 20],
    pub nonce: [u8; 32],
}

/// What the node itself remembers.
#[derive(Clone, Debug, Default)]
pub struct Node {
    pub pending: Vec<Pending>,
    /// (payer, kappa) pairs whose operation failed simulation after A-2.
    pub used: Vec<([u8; 20], [u8; 20])>,
}

/// The operation, as far as the profile reads it.
#[derive(Clone, Debug)]
pub struct Op {
    pub sender: [u8; 20],
    pub nonce: [u8; 32],
    pub paymaster_and_data: Vec<u8>,
    pub user_op_hash: [u8; 32],
    /// The operation's maximum cost as EntryPoint v0.9 computes it: the sum
    /// of `verificationGasLimit`, `callGasLimit`,
    /// `paymasterVerificationGasLimit`, `paymasterPostOpGasLimit` and
    /// `preVerificationGas`, times `maxFeePerGas`.
    pub max_cost: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The operation names no ticket payer: the profile does not apply.
    NotTicket,
    Refuse(Refusal),
    /// The ticket passed: simulate. On success the node holds the operation
    /// as pending under (payer, kappa); on failure it records the pair as
    /// used until the key's spending window ends.
    Simulate {
        payer: [u8; 20],
        kappa: [u8; 20],
    },
}

/// The address `CREATE2` gives a payer deployed by `issuer` for `chi`.
pub fn payer_address(issuer: &[u8; 20], chi: &[u8; 32], init_code_hash: &[u8; 32]) -> [u8; 20] {
    let mut salt_in = chi.to_vec();
    salt_in.push(ROUTE_4337);
    let salt = keccak256(&salt_in);
    let mut pre = vec![0xffu8];
    pre.extend_from_slice(issuer);
    pre.extend_from_slice(&salt);
    pre.extend_from_slice(init_code_hash);
    keccak256(&pre)[12..].try_into().unwrap()
}

/// The paymaster's address, if `paymasterAndData` names one.
pub fn paymaster(pmd: &[u8]) -> Option<[u8; 20]> {
    if pmd.len() < PAYMASTER_DATA_OFFSET {
        return None;
    }
    Some(pmd[..20].try_into().unwrap())
}

/// The ticket's `pay` bytes and the binding signature, from
/// `paymasterAndData`.
pub fn ticket_parts(pmd: &[u8]) -> Result<(Pay, Option<Vec<u8>>), Refusal> {
    let (signed, sig) = split_paymaster_signature(pmd).map_err(|_| Refusal::TicketUnbound)?;
    let pay = Pay::decode(&signed[PAYMASTER_DATA_OFFSET..], G1_BYTES)
        .map_err(|_| Refusal::TicketInvalid)?;
    Ok((pay, sig.map(|s| s.to_vec())))
}

/// The profile's verdict on `op`. `key` is the key the payer's chi names,
/// if the issuer contract has it.
pub fn admit(chain: &Chain, key: Option<&Key>, payer: &Payer, node: &Node, op: &Op) -> Verdict {
    // A-1: a ticket payer is at the address its chi gives.
    let Some(address) = paymaster(&op.paymaster_and_data) else {
        return Verdict::NotTicket;
    };
    if address != payer.address {
        return Verdict::NotTicket;
    }
    let Some(chi) = payer.chi else {
        return Verdict::NotTicket;
    };
    if payer_address(&chain.issuer, &chi, &chain.init_code_hash) != address {
        return Verdict::NotTicket;
    }
    let Some(key) = key else {
        return Verdict::NotTicket;
    };
    let (pay, sig) = match ticket_parts(&op.paymaster_and_data) {
        Ok(parts) => parts,
        Err(r) => return Verdict::Refuse(r),
    };

    // A-9: the shape the paymaster requires: a maximum cost of at most D.
    // Refused here, the operation is not simulated, so A-6 does not record
    // its ticket.
    if op.max_cost > key.denomination {
        return Verdict::Refuse(Refusal::TicketShape);
    }

    // A-3: inside the key's spending window.
    if chain.now < key.start || chain.now > key.end + GRACE {
        return Verdict::Refuse(Refusal::TicketWindow);
    }
    // A-8: the payer is staked.
    if payer.stake < chain.min_stake || payer.unstake_delay < MIN_UNSTAKE_DELAY {
        return Verdict::Refuse(Refusal::PayerUnstaked);
    }
    // A-6: one validation per ticket.
    if node.used.contains(&(address, pay.kappa)) {
        return Verdict::Refuse(Refusal::TicketUsed);
    }
    // A-5: not already spent, in key mode.
    if pay.mode == MODE_KEY && payer.spent.contains(&pay.kappa) {
        return Verdict::Refuse(Refusal::TicketSpent);
    }
    // A-4: one pending operation per ticket; the same sender and nonce may
    // replace its own.
    let replaces = |p: &Pending| p.sender == op.sender && p.nonce == op.nonce;
    if node
        .pending
        .iter()
        .any(|p| p.payer == address && p.kappa == pay.kappa && !replaces(p))
    {
        return Verdict::Refuse(Refusal::TicketPending);
    }
    // A-7: D reserved for each pending operation the payer pays for.
    let others = node
        .pending
        .iter()
        .filter(|p| p.payer == address && !replaces(p))
        .count() as u128;
    if (others + 1).saturating_mul(key.denomination) > payer.deposit {
        return Verdict::Refuse(Refusal::PayerReserved);
    }
    // A-2: the ticket verifies, then kappa signed the operation.
    let slot = Slot {
        sender: op.sender,
        nonce: op.nonce,
    };
    let Some(m) = pay.message(chi, address, Some(slot)) else {
        return Verdict::Refuse(Refusal::TicketInvalid);
    };
    let verified = match (decode_g2(&key.pk), decode_g1(&pay.sigma)) {
        (Ok(pk), Ok(sigma)) => bls::verify(&pk, &m.encode(), &sigma).is_ok(),
        _ => false,
    };
    if !verified {
        return Verdict::Refuse(Refusal::TicketInvalid);
    }
    let Some(sig) = sig else {
        return Verdict::Refuse(Refusal::TicketUnbound);
    };
    if binding::check(&pay.kappa, &op.user_op_hash, &sig).is_err() {
        return Verdict::Refuse(Refusal::TicketUnbound);
    }
    Verdict::Simulate {
        payer: address,
        kappa: pay.kappa,
    }
}
