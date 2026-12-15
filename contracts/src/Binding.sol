// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title The one-time key's binding signature
/// @notice 65 bytes `r || s || v` over a raw 32-byte hash, refused in the
/// order of docs/spec/01-ticket.md, section 5.
library Binding {
    uint8 internal constant OK = 0;
    uint8 internal constant LENGTH = 1;
    uint8 internal constant BAD_V = 2;
    uint8 internal constant BAD_SCALAR = 3;
    uint8 internal constant HIGH_S = 4;
    uint8 internal constant RECOVER = 5;
    uint8 internal constant WRONG_SIGNER = 6;

    /// secp256k1's group order n, and n / 2.
    uint256 private constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 private constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    function check(bytes32 hash, bytes calldata sig, address kappa) internal pure returns (uint8) {
        if (sig.length != 65) return LENGTH;
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v != 27 && v != 28) return BAD_V;
        if (uint256(r) == 0 || uint256(r) >= N || uint256(s) == 0 || uint256(s) >= N) return BAD_SCALAR;
        if (uint256(s) > HALF_N) return HIGH_S;
        address signer = ecrecover(hash, v, r, s);
        if (signer == address(0)) return RECOVER;
        if (signer != kappa) return WRONG_SIGNER;
        return OK;
    }
}
