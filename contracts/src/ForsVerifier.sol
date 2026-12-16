// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title The check of a scheme 0x05 ticket: one FORS instance, by hashing alone
/// @notice docs/spec/10-hash-ticket.md, sections 2 and 3, and
/// `crates/ticket-hash/src/fors.rs`, which this follows byte for byte. The
/// hashing is leanSPHINCS's (4w44h9jckz-boop/lean-sphincs at 164608f,
/// evm/sphincs.py): `th(pp, adrs, x) = keccak256(pp || adrs || x)[..18]` with
/// the 22-byte compressed address, at layer 0, tree 0, key pair 0.
///
/// pk is `k (1) || a (1) || q (4) || pp (18) || root (18)`, 42 bytes.
/// sigma is, for each of the k trees, the leaf then its a siblings bottom up,
/// 18 bytes each. Not audited: for the experiment only.
library ForsVerifier {
    uint256 internal constant N = 18;
    uint256 internal constant PK_BYTES = 42;
    /// The digest's domain tag, "ETH_BLIND_GAS_FORS_V1".
    bytes internal constant TAG = "ETH_BLIND_GAS_FORS_V1";
    /// FIPS 205's address types, as leanSPHINCS numbers them.
    uint256 internal constant FORS_TREE = 3;
    uint256 internal constant FORS_ROOTS = 4;

    /// The bytes of sigma for a key of k trees of height a.
    function sigmaBytes(uint256 k, uint256 a) internal pure returns (uint256) {
        return k * (a + 1) * N;
    }

    /// Whether sigma is a ticket on m under pk.
    function verify(bytes memory pk, bytes memory m, bytes calldata sigma) internal pure returns (bool ok) {
        if (pk.length != PK_BYTES) return false;
        uint256 k = uint8(pk[0]);
        uint256 a = uint8(pk[1]);
        if (k == 0 || k > 64 || a == 0 || a > 24) return false;
        if (sigma.length != sigmaBytes(k, a)) return false;

        // The digest: d_j = keccak256(TAG || keccak256(pk) || be32(j) || m),
        // as many words as k a bits need, then a zero word so that an index
        // read near the end stays in bounds.
        bytes32 pkHash = keccak256(pk);
        uint256 words = (k * a + 255) / 256;
        bytes memory digest = new bytes(32 * words + 32);
        for (uint256 j = 0; j < words; j++) {
            bytes32 d = keccak256(abi.encodePacked(TAG, pkHash, uint32(j), m));
            assembly ("memory-safe") {
                mstore(add(add(digest, 32), mul(j, 32)), d)
            }
        }

        // Scratch: `buf` holds pp || adrs || data for every node, and `roots`
        // holds pp || adrs(FORS_ROOTS) || the k roots. Both are allocated,
        // with 32 bytes of slack for the last unaligned store.
        bytes memory buf = new bytes(76 + 32);
        bytes memory roots = new bytes(40 + N * k + 32);
        assembly ("memory-safe") {
            let mask := not(sub(shl(112, 1), 1)) // the top 18 bytes of a word
            let pp := and(mload(add(pk, 38)), mask)
            let b := add(buf, 32)
            let r := add(roots, 32)
            // The first word of each buffer: pp, then the address's first 14
            // bytes, of which byte 9 is the type.
            mstore(b, or(pp, shl(32, FORS_TREE)))
            mstore(r, or(pp, shl(32, FORS_ROOTS)))
            mstore(add(r, 32), 0)
            let dg := add(digest, 32)
            let lowMask := sub(shl(a, 1), 1)
            let open := sigma.offset
            let out := add(r, 40)
            for { let bitAt := 0 } lt(bitAt, mul(k, a)) { bitAt := add(bitAt, a) } {
                // g is the leaf's position across all trees, (c << a) + i,
                // where i is the digest's next a bits, big-endian; g >> z is
                // the node's position at height z.
                let g :=
                    add(
                        shl(a, div(bitAt, a)),
                        and(shr(sub(256, add(and(bitAt, 7), a)), mload(add(dg, shr(3, bitAt)))), lowMask)
                    )
                mstore(add(b, 32), shl(192, g))
                calldatacopy(add(b, 40), open, N)
                let v := and(keccak256(b, 58), mask)
                for { let z := 1 } iszero(gt(z, a)) { z := add(z, 1) } {
                    open := add(open, N)
                    let side := and(g, 1)
                    g := shr(1, g)
                    mstore(add(b, 32), or(shl(224, z), shl(192, g)))
                    switch side
                    case 0 {
                        mstore(add(b, 40), v)
                        mstore(add(b, 58), calldataload(open))
                    }
                    default {
                        mstore(add(b, 40), calldataload(open))
                        mstore(add(b, 58), v)
                    }
                    v := and(keccak256(b, 76), mask)
                }
                open := add(open, N)
                mstore(out, v)
                out := add(out, N)
            }
            ok := eq(and(keccak256(r, add(40, mul(k, N))), mask), and(mload(add(pk, 56)), mask))
        }
    }
}
