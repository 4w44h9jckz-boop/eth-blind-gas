//! The key identifier $\chi$, the message a ticket signs, and the bytes a
//! transaction carries (`docs/spec/01-ticket.md`, sections 1, 2 and 5).

use crate::keccak256;

/// The message version.
pub const VERSION: u8 = 0x01;
/// Key mode: the payer's spent record holds $\kappa$.
pub const MODE_KEY: u8 = 0x01;
/// Slot mode: the protocol's nonce is the spent mark.
pub const MODE_SLOT: u8 = 0x02;
/// Bytes of $m$ in key mode.
pub const MESSAGE_KEY_BYTES: usize = 106;
/// Bytes of $m$ in slot mode.
pub const MESSAGE_SLOT_BYTES: usize = 158;

/// The terms a key is registered under. $\chi$ is their hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTerms {
    /// The chain id, as a 32-byte big-endian word.
    pub chain_id: [u8; 32],
    /// The issuer contract's address, $I$.
    pub issuer: [u8; 20],
    /// The scheme's entry in the list (`docs/spec/02-schemes.md`).
    pub scheme: u8,
    /// The public key in the scheme's encoding.
    pub pk: Vec<u8>,
    /// The start of the epoch window, Unix seconds.
    pub start: u64,
    /// The end of the epoch window, Unix seconds.
    pub end: u64,
    /// The denomination $D$ in wei, as a 32-byte big-endian word.
    pub denomination: [u8; 32],
    /// The fee $f$ in wei, as a 32-byte big-endian word.
    pub fee: [u8; 32],
}

impl KeyTerms {
    /// The bytes $\chi$ hashes: `chainId || I || scheme || keccak256(pk) ||
    /// start || end || D || f`, 165 bytes.
    pub fn preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(165);
        out.extend_from_slice(&self.chain_id);
        out.extend_from_slice(&self.issuer);
        out.push(self.scheme);
        out.extend_from_slice(&keccak256(&self.pk));
        out.extend_from_slice(&self.start.to_be_bytes());
        out.extend_from_slice(&self.end.to_be_bytes());
        out.extend_from_slice(&self.denomination);
        out.extend_from_slice(&self.fee);
        out
    }

    /// The key's identifier, $\chi$.
    pub fn chi(&self) -> [u8; 32] {
        keccak256(&self.preimage())
    }
}

/// The slot a slot-mode ticket names: a sender and its nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// The sender's address.
    pub sender: [u8; 20],
    /// The nonce, as a 32-byte word: ERC-4337's 192-bit key and 64-bit
    /// sequence, or the frames nonce.
    pub nonce: [u8; 32],
}

/// The message a ticket signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The key's identifier.
    pub chi: [u8; 32],
    /// The payer that may pay for it.
    pub payer: [u8; 20],
    /// The address of the one-time key.
    pub kappa: [u8; 20],
    /// The salt.
    pub rho: [u8; 32],
    /// The slot, in slot mode only. Its presence sets the mode.
    pub slot: Option<Slot>,
}

/// Why bytes were refused as a message or as `pay` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MessageError {
    #[error("wrong length")]
    Length,
    #[error("unknown version")]
    Version,
    #[error("unknown mode")]
    Mode,
}

impl MessageError {
    /// The name used for this error in `vectors/`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Length => "length",
            Self::Version => "version",
            Self::Mode => "mode",
        }
    }
}

impl Message {
    /// The mode byte.
    pub fn mode(&self) -> u8 {
        if self.slot.is_some() {
            MODE_SLOT
        } else {
            MODE_KEY
        }
    }

    /// `0x01 || chi || P || mode || kappa || rho [|| sender || nonce]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MESSAGE_SLOT_BYTES);
        out.push(VERSION);
        out.extend_from_slice(&self.chi);
        out.extend_from_slice(&self.payer);
        out.push(self.mode());
        out.extend_from_slice(&self.kappa);
        out.extend_from_slice(&self.rho);
        if let Some(slot) = &self.slot {
            out.extend_from_slice(&slot.sender);
            out.extend_from_slice(&slot.nonce);
        }
        out
    }

    /// Parses a message, refusing a wrong length, version or mode.
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        if bytes.len() != MESSAGE_KEY_BYTES && bytes.len() != MESSAGE_SLOT_BYTES {
            return Err(MessageError::Length);
        }
        if bytes[0] != VERSION {
            return Err(MessageError::Version);
        }
        let mode = bytes[53];
        let expected = match mode {
            MODE_KEY => MESSAGE_KEY_BYTES,
            MODE_SLOT => MESSAGE_SLOT_BYTES,
            _ => return Err(MessageError::Mode),
        };
        if bytes.len() != expected {
            return Err(MessageError::Length);
        }
        let slot = (mode == MODE_SLOT).then(|| Slot {
            sender: bytes[106..126].try_into().unwrap(),
            nonce: bytes[126..158].try_into().unwrap(),
        });
        Ok(Self {
            chi: bytes[1..33].try_into().unwrap(),
            payer: bytes[33..53].try_into().unwrap(),
            kappa: bytes[54..74].try_into().unwrap(),
            rho: bytes[74..106].try_into().unwrap(),
            slot,
        })
    }
}

/// The payer's data, `mode || kappa || rho || sigma`. The binding signature
/// is carried beside it (`docs/spec/01-ticket.md`, section 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pay {
    pub mode: u8,
    pub kappa: [u8; 20],
    pub rho: [u8; 32],
    /// The ticket in its scheme's encoding.
    pub sigma: Vec<u8>,
}

impl Pay {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(53 + self.sigma.len());
        out.push(self.mode);
        out.extend_from_slice(&self.kappa);
        out.extend_from_slice(&self.rho);
        out.extend_from_slice(&self.sigma);
        out
    }

    /// Parses `pay` bytes for a scheme whose tickets are `sig_bytes` long.
    pub fn decode(bytes: &[u8], sig_bytes: usize) -> Result<Self, MessageError> {
        if bytes.len() != 53 + sig_bytes {
            return Err(MessageError::Length);
        }
        if bytes[0] != MODE_KEY && bytes[0] != MODE_SLOT {
            return Err(MessageError::Mode);
        }
        Ok(Self {
            mode: bytes[0],
            kappa: bytes[1..21].try_into().unwrap(),
            rho: bytes[21..53].try_into().unwrap(),
            sigma: bytes[53..].to_vec(),
        })
    }

    /// Rebuilds $m$ as a payer does: from its own $\chi$ and address, the
    /// carried mode, $\kappa$ and $\rho$, and in slot mode the transaction's
    /// own sender and nonce. Refuses a slot-mode ticket without a slot.
    pub fn message(&self, chi: [u8; 32], payer: [u8; 20], slot: Option<Slot>) -> Option<Message> {
        let slot = match self.mode {
            MODE_KEY => None,
            MODE_SLOT => Some(slot?),
            _ => return None,
        };
        Some(Message {
            chi,
            payer,
            kappa: self.kappa,
            rho: self.rho,
            slot,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_and_round_trip() {
        let mut m = Message {
            chi: [1; 32],
            payer: [2; 20],
            kappa: [3; 20],
            rho: [4; 32],
            slot: None,
        };
        assert_eq!(m.encode().len(), MESSAGE_KEY_BYTES);
        assert_eq!(Message::decode(&m.encode()).unwrap(), m);
        m.slot = Some(Slot {
            sender: [5; 20],
            nonce: [6; 32],
        });
        assert_eq!(m.encode().len(), MESSAGE_SLOT_BYTES);
        assert_eq!(Message::decode(&m.encode()).unwrap(), m);
        let mut bad = m.encode();
        bad[53] = MODE_KEY;
        assert_eq!(Message::decode(&bad), Err(MessageError::Length));
        bad[53] = 7;
        assert_eq!(Message::decode(&bad), Err(MessageError::Mode));
        bad[0] = 2;
        assert_eq!(Message::decode(&bad), Err(MessageError::Version));
    }
}
