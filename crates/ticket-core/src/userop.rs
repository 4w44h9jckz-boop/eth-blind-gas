//! EntryPoint v0.9.0's `userOpHash`, and the `paymasterSignature` suffix that
//! it leaves out (`docs/spec/06-route-4337.md`, sections 1 and 2).
//!
//! This follows the reference EntryPoint at tag `v0.9.0`, commit
//! `b36a1ed52ae00da6f8a4c8d50181e2877e4fa410` of
//! eth-infinitism/account-abstraction: `UserOperationLib.encode`,
//! `paymasterDataKeccak` and `getPaymasterSignatureLength`,
//! `Eip7702Support._getEip7702InitCodeHashOverride`, and
//! `EntryPoint.getUserOpHash` under the EIP-712 domain `("ERC4337", "1")`.

use crate::keccak256;

/// `keccak("PaymasterSignature")[:8]`.
pub const PAYMASTER_SIG_MAGIC: [u8; 8] = [0x22, 0xe3, 0x25, 0xa2, 0x97, 0x43, 0x96, 0x56];
/// Where the paymaster's own data starts in `paymasterAndData`.
pub const PAYMASTER_DATA_OFFSET: usize = 52;
/// The suffix after a paymaster signature: its 2-byte length and the magic.
pub const PAYMASTER_SUFFIX_LEN: usize = 10;

/// A packed user operation, as EntryPoint v0.7 and later take it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedUserOperation {
    pub sender: [u8; 20],
    pub nonce: [u8; 32],
    pub init_code: Vec<u8>,
    pub call_data: Vec<u8>,
    pub account_gas_limits: [u8; 32],
    pub pre_verification_gas: [u8; 32],
    pub gas_fees: [u8; 32],
    pub paymaster_and_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Why a `userOpHash` could not be computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UserOpError {
    #[error("paymaster signature longer than the paymaster data")]
    PaymasterSignatureLength,
    #[error("EIP-7702 initCode without the sender's delegate")]
    MissingDelegate,
}

/// The length of a paymaster signature at the end of `paymasterAndData`, or
/// zero if there is none.
pub fn paymaster_signature_length(pmd: &[u8]) -> Result<usize, UserOpError> {
    let n = pmd.len();
    if n < PAYMASTER_DATA_OFFSET + PAYMASTER_SUFFIX_LEN {
        return Ok(0);
    }
    if pmd[n - 8..] != PAYMASTER_SIG_MAGIC {
        return Ok(0);
    }
    let len = u16::from_be_bytes([pmd[n - 10], pmd[n - 9]]) as usize;
    if len > n - (PAYMASTER_DATA_OFFSET + PAYMASTER_SUFFIX_LEN) {
        return Err(UserOpError::PaymasterSignatureLength);
    }
    Ok(len)
}

/// Splits `paymasterAndData` into the part `userOpHash` covers and the
/// paymaster signature, if any.
pub fn split_paymaster_signature(pmd: &[u8]) -> Result<(&[u8], Option<&[u8]>), UserOpError> {
    let len = paymaster_signature_length(pmd)?;
    if len == 0 {
        return Ok((pmd, None));
    }
    let end = pmd.len() - PAYMASTER_SUFFIX_LEN;
    Ok((&pmd[..end - len], Some(&pmd[end - len..end])))
}

/// Appends a paymaster signature: `signature || uint16(length) || magic`.
pub fn append_paymaster_signature(signed_part: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut out = signed_part.to_vec();
    out.extend_from_slice(signature);
    out.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    out.extend_from_slice(&PAYMASTER_SIG_MAGIC);
    out
}

/// `paymasterDataKeccak`: with a signature present, the hash covers the data
/// before it, followed by the magic.
pub fn paymaster_data_keccak(pmd: &[u8]) -> Result<[u8; 32], UserOpError> {
    let len = paymaster_signature_length(pmd)?;
    if len == 0 {
        return Ok(keccak256(pmd));
    }
    let mut data = pmd[..pmd.len() - (len + PAYMASTER_SUFFIX_LEN)].to_vec();
    data.extend_from_slice(&PAYMASTER_SIG_MAGIC);
    Ok(keccak256(&data))
}

/// Whether `initCode` marks an EIP-7702 operation: at least two bytes, and
/// its first 20 bytes, zero-padded, equal `0x7702` followed by zeros.
pub fn is_eip7702_init_code(init_code: &[u8]) -> bool {
    if init_code.len() < 2 {
        return false;
    }
    let mut start = [0u8; 20];
    let n = init_code.len().min(20);
    start[..n].copy_from_slice(&init_code[..n]);
    start[0] == 0x77 && start[1] == 0x02 && start[2..].iter().all(|b| *b == 0)
}

fn word_address(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

const PACKED_USEROP_TYPE: &[u8] = b"PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)";
const DOMAIN_TYPE: &[u8] =
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// The EIP-712 domain separator of an EntryPoint.
pub fn domain_separator(chain_id: &[u8; 32], entry_point: &[u8; 20]) -> [u8; 32] {
    let mut enc = Vec::with_capacity(160);
    enc.extend_from_slice(&keccak256(DOMAIN_TYPE));
    enc.extend_from_slice(&keccak256(b"ERC4337"));
    enc.extend_from_slice(&keccak256(b"1"));
    enc.extend_from_slice(chain_id);
    enc.extend_from_slice(&word_address(entry_point));
    keccak256(&enc)
}

/// The struct hash of an operation. `delegate` is the sender's EIP-7702
/// delegate, needed only when `initCode` carries the EIP-7702 marker.
pub fn struct_hash(
    op: &PackedUserOperation,
    delegate: Option<[u8; 20]>,
) -> Result<[u8; 32], UserOpError> {
    let init_code_hash = if is_eip7702_init_code(&op.init_code) {
        let d = delegate.ok_or(UserOpError::MissingDelegate)?;
        let mut pre = d.to_vec();
        if op.init_code.len() > 20 {
            pre.extend_from_slice(&op.init_code[20..]);
        }
        keccak256(&pre)
    } else {
        keccak256(&op.init_code)
    };
    let mut enc = Vec::with_capacity(288);
    enc.extend_from_slice(&keccak256(PACKED_USEROP_TYPE));
    enc.extend_from_slice(&word_address(&op.sender));
    enc.extend_from_slice(&op.nonce);
    enc.extend_from_slice(&init_code_hash);
    enc.extend_from_slice(&keccak256(&op.call_data));
    enc.extend_from_slice(&op.account_gas_limits);
    enc.extend_from_slice(&op.pre_verification_gas);
    enc.extend_from_slice(&op.gas_fees);
    enc.extend_from_slice(&paymaster_data_keccak(&op.paymaster_and_data)?);
    Ok(keccak256(&enc))
}

/// `getUserOpHash` on EntryPoint v0.9.0.
pub fn user_op_hash(
    op: &PackedUserOperation,
    entry_point: &[u8; 20],
    chain_id: &[u8; 32],
    delegate: Option<[u8; 20]>,
) -> Result<[u8; 32], UserOpError> {
    let mut pre = vec![0x19, 0x01];
    pre.extend_from_slice(&domain_separator(chain_id, entry_point));
    pre.extend_from_slice(&struct_hash(op, delegate)?);
    Ok(keccak256(&pre))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_is_keccak_prefix() {
        assert_eq!(keccak256(b"PaymasterSignature")[..8], PAYMASTER_SIG_MAGIC);
    }

    #[test]
    fn signature_suffix_is_left_out_of_the_hash() {
        let signed = vec![9u8; 52 + 181];
        let a = append_paymaster_signature(&signed, &[1u8; 65]);
        let b = append_paymaster_signature(&signed, &[2u8; 65]);
        assert_eq!(
            paymaster_data_keccak(&a).unwrap(),
            paymaster_data_keccak(&b).unwrap()
        );
        assert_ne!(paymaster_data_keccak(&a).unwrap(), keccak256(&signed));
        let (part, sig) = split_paymaster_signature(&a).unwrap();
        assert_eq!(part, &signed[..]);
        assert_eq!(sig.unwrap(), &[1u8; 65][..]);
    }

    #[test]
    fn eip7702_marker() {
        assert!(is_eip7702_init_code(&[0x77, 0x02]));
        let mut c = vec![0x77, 0x02];
        c.extend_from_slice(&[0u8; 18]);
        c.extend_from_slice(b"init");
        assert!(is_eip7702_init_code(&c));
        assert!(!is_eip7702_init_code(&[0x77, 0x02, 1]));
        assert!(!is_eip7702_init_code(&[0x77]));
    }
}
