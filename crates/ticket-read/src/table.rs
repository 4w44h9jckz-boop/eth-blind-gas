//! The account table the server reads from: each account's balance and
//! nonce, in buckets placed by a salted hash of its address, one bucket per
//! column of the PIR database. A reader fetches its address's whole bucket.

use crate::pir::Db;
use ticket_core::keccak256;

/// An account record: address (20), balance (16, big-endian), nonce (8).
pub const RECORD: usize = 44;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub address: [u8; 20],
    pub balance: u128,
    pub nonce: u64,
}

impl Account {
    fn encode(&self) -> [u8; RECORD] {
        let mut out = [0u8; RECORD];
        out[..20].copy_from_slice(&self.address);
        out[20..36].copy_from_slice(&self.balance.to_be_bytes());
        out[36..].copy_from_slice(&self.nonce.to_be_bytes());
        out
    }

    fn decode(b: &[u8]) -> Self {
        Self {
            address: b[..20].try_into().expect("20 bytes"),
            balance: u128::from_be_bytes(b[20..36].try_into().expect("16 bytes")),
            nonce: u64::from_be_bytes(b[36..44].try_into().expect("8 bytes")),
        }
    }
}

/// Which bucket an address is in.
pub fn bucket(salt: &[u8; 32], address: &[u8; 20], cols: usize) -> usize {
    let h = keccak256(&[&salt[..], &address[..]].concat());
    (u64::from_be_bytes(h[..8].try_into().expect("8 bytes")) % cols as u64) as usize
}

/// The table's shape: buckets, records per bucket, and the salt.
#[derive(Clone, Debug)]
pub struct Layout {
    pub cols: usize,
    pub per_bucket: usize,
    pub salt: [u8; 32],
}

impl Layout {
    pub fn rows(&self) -> usize {
        self.per_bucket * RECORD
    }
}

/// Builds the database: tries salts in turn until no bucket overflows.
pub fn build(accounts: &[Account], cols: usize, per_bucket: usize) -> Option<(Layout, Db)> {
    for attempt in 0u64..1000 {
        let salt = keccak256(
            &[
                b"ETH_BLIND_GAS_READ_V1_SALT".as_slice(),
                &attempt.to_be_bytes(),
            ]
            .concat(),
        );
        let mut buckets: Vec<Vec<&Account>> = vec![Vec::new(); cols];
        for a in accounts {
            buckets[bucket(&salt, &a.address, cols)].push(a);
        }
        if buckets.iter().any(|b| b.len() > per_bucket) {
            continue;
        }
        let layout = Layout {
            cols,
            per_bucket,
            salt,
        };
        let rows = layout.rows();
        let mut data = vec![0u8; rows * cols];
        for (c, b) in buckets.iter().enumerate() {
            for (i, a) in b.iter().enumerate() {
                for (k, byte) in a.encode().iter().enumerate() {
                    data[(i * RECORD + k) * cols + c] = *byte;
                }
            }
        }
        return Some((layout, Db { rows, cols, data }));
    }
    None
}

/// Finds `address` in a bucket read back. An address not in the table has no
/// record, and reads as no balance and nonce zero.
pub fn find(bucket_bytes: &[u8], address: &[u8; 20]) -> Option<Account> {
    bucket_bytes
        .chunks(RECORD)
        .filter(|c| c.len() == RECORD)
        .map(Account::decode)
        .find(|a| a.address == *address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_account_is_in_its_bucket() {
        let accounts: Vec<Account> = (0..40u8)
            .map(|i| Account {
                address: [i + 1; 20],
                balance: i as u128 * 1_000_000_000_000,
                nonce: i as u64,
            })
            .collect();
        let (layout, db) = build(&accounts, 16, 8).unwrap();
        for a in &accounts {
            let col = db.column(bucket(&layout.salt, &a.address, layout.cols));
            assert_eq!(find(&col, &a.address).as_ref(), Some(a));
        }
        assert!(find(&db.column(0), &[0xee; 20]).is_none());
    }
}
