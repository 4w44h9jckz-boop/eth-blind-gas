// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Threshold blind BLS on BLS12-381, checked with EIP-2537
/// @notice Scheme `0x01` of docs/spec/02-schemes.md: signatures in G1, keys in
/// G2. Hashing to G1 is RFC 9380's `BLS12381G1_XMD:SHA-256_SSWU_RO_` of the
/// framed message, on the SHA-256 and MODEXP precompiles and EIP-2537's map
/// and addition. Points use EIP-2537's encodings (docs/spec/01-ticket.md,
/// section 6).
/// @dev Every EIP-2537 call that can fail on a bad input is given a fixed gas
/// allowance at Prague's prices, so a failure costs what a success would, and
/// its return size is checked, so a chain without the precompiles refuses
/// instead of accepting.
library Bls12381 {
    /// Refusal codes, in the order a decoder checks them.
    uint8 internal constant OK = 0;
    uint8 internal constant LENGTH = 1;
    uint8 internal constant PADDING = 2;
    uint8 internal constant NOT_IN_FIELD = 3;
    uint8 internal constant INFINITY = 4;
    uint8 internal constant NOT_ON_CURVE = 5;
    uint8 internal constant NOT_IN_SUBGROUP = 6;

    address private constant SHA256 = address(0x02);
    address private constant MODEXP = address(0x05);
    address private constant G1ADD = address(0x0b);
    address private constant G1MSM = address(0x0c);
    address private constant G2ADD = address(0x0d);
    address private constant G2MSM = address(0x0e);
    address private constant PAIRING = address(0x0f);
    address private constant MAP_FP_TO_G1 = address(0x10);

    /// EIP-2537 prices (eips.ethereum.org/EIPS/eip-2537, read 2026-12-15).
    uint256 private constant G1ADD_GAS = 375;
    uint256 private constant G2ADD_GAS = 600;
    uint256 private constant G1MSM_GAS_PER_POINT = 12000;
    uint256 private constant G2MSM_GAS_PER_POINT = 22500;
    uint256 private constant MAP_FP_TO_G1_GAS = 5500;
    uint256 private constant PAIRING_GAS_PER_PAIR = 32600;
    uint256 private constant PAIRING_GAS_BASE = 37700;

    /// The base field's modulus p, as its high 16 bytes and its low 32.
    uint256 private constant P_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 private constant P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    /// The namespace framed into every hashed message, and the RFC 9380 tag.
    bytes internal constant NAMESPACE = "ETH_BLIND_GAS_TICKET_V1";
    bytes internal constant DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";
    /// The tag that seeds a batch's coefficients.
    bytes internal constant BATCH_TAG = "ETH_BLIND_GAS_BATCH_V1";

    /// The negated generator of G2, in EIP-2537's encoding.
    bytes internal constant NEG_G2 = hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        hex"0000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
        hex"000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa"
        hex"0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed";

    // ------------------------------------------------------------------
    // Decoding
    // ------------------------------------------------------------------

    /// The first refusal rule a G1 point breaks, short of the curve and
    /// subgroup checks: length, padding, field, infinity.
    function shapeG1(bytes memory pt) internal pure returns (uint8) {
        if (pt.length != 128) return LENGTH;
        return _shape(pt, 2);
    }

    /// The same for a G2 point.
    function shapeG2(bytes memory pt) internal pure returns (uint8) {
        if (pt.length != 256) return LENGTH;
        return _shape(pt, 4);
    }

    /// Every refusal rule for a G1 point, in order. The curve check is G1ADD,
    /// which checks the curve and not the subgroup; the subgroup check is a
    /// one-point G1MSM, which checks both.
    function checkG1(bytes memory pt) internal view returns (uint8) {
        uint8 code = shapeG1(pt);
        if (code != OK) return code;
        if (!_call(G1ADD, bytes.concat(pt, new bytes(128)), 128, G1ADD_GAS)) return NOT_ON_CURVE;
        if (!_call(G1MSM, bytes.concat(pt, bytes32(uint256(1))), 128, G1MSM_GAS_PER_POINT)) return NOT_IN_SUBGROUP;
        return OK;
    }

    /// Every refusal rule for a G2 point, in order.
    function checkG2(bytes memory pt) internal view returns (uint8) {
        uint8 code = shapeG2(pt);
        if (code != OK) return code;
        if (!_call(G2ADD, bytes.concat(pt, new bytes(256)), 256, G2ADD_GAS)) return NOT_ON_CURVE;
        if (!_call(G2MSM, bytes.concat(pt, bytes32(uint256(1))), 256, G2MSM_GAS_PER_POINT)) return NOT_IN_SUBGROUP;
        return OK;
    }

    /// Padding then field, coordinate by coordinate, then infinity, for
    /// `words` coordinates of 64 bytes.
    function _shape(bytes memory pt, uint256 words) private pure returns (uint8) {
        bool zero = true;
        for (uint256 i = 0; i < words; i++) {
            uint256 hi;
            uint256 lo;
            assembly ("memory-safe") {
                let at := add(add(pt, 32), mul(i, 64))
                hi := mload(at)
                lo := mload(add(at, 32))
            }
            if (hi >> 128 != 0) return PADDING;
            if (hi > P_HI || (hi == P_HI && lo >= P_LO)) return NOT_IN_FIELD;
            if (hi != 0 || lo != 0) zero = false;
        }
        return zero ? INFINITY : OK;
    }

    // ------------------------------------------------------------------
    // Hashing to G1
    // ------------------------------------------------------------------

    /// H(m): RFC 9380's hash to G1 of 0x17 || NAMESPACE || m under DST.
    function hashToG1(bytes memory m) internal view returns (bytes memory h) {
        bytes memory dstPrime = bytes.concat(DST, bytes1(uint8(DST.length)));
        // expand_message_xmd to 128 bytes: ell = 4 blocks of SHA-256.
        bytes32 b0 =
            sha256(bytes.concat(new bytes(64), bytes1(uint8(NAMESPACE.length)), NAMESPACE, m, hex"008000", dstPrime));
        bytes32 b1 = sha256(bytes.concat(b0, hex"01", dstPrime));
        bytes32 b2 = sha256(bytes.concat(b0 ^ b1, hex"02", dstPrime));
        bytes32 b3 = sha256(bytes.concat(b0 ^ b2, hex"03", dstPrime));
        bytes32 b4 = sha256(bytes.concat(b0 ^ b3, hex"04", dstPrime));
        bytes memory q0 = _mapToG1(_modP(b1, b2));
        bytes memory q1 = _mapToG1(_modP(b3, b4));
        h = new bytes(128);
        bool ok = _callInto(G1ADD, bytes.concat(q0, q1), h, G1ADD_GAS);
        require(ok, "Bls12381: G1ADD");
    }

    /// A 64-byte big-endian integer reduced modulo p on MODEXP, as a 64-byte
    /// field element.
    function _modP(bytes32 hi, bytes32 lo) private view returns (bytes memory fp) {
        bytes memory input = bytes.concat(
            bytes32(uint256(64)),
            bytes32(uint256(1)),
            bytes32(uint256(48)),
            hi,
            lo,
            hex"01",
            bytes16(uint128(P_HI)),
            bytes32(P_LO)
        );
        fp = new bytes(64);
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 0x05, add(input, 32), mload(input), add(fp, 48), 48)
            ok := and(ok, eq(returndatasize(), 48))
        }
        require(ok, "Bls12381: MODEXP");
    }

    function _mapToG1(bytes memory fp) private view returns (bytes memory q) {
        q = new bytes(128);
        require(_callInto(MAP_FP_TO_G1, fp, q, MAP_FP_TO_G1_GAS), "Bls12381: MAP_FP_TO_G1");
    }

    // ------------------------------------------------------------------
    // Verifying
    // ------------------------------------------------------------------

    /// Whether sigma is pk's signature on m. pk is trusted, checked when its
    /// key was registered. sigma is refused if it is malformed or at infinity;
    /// the pairing check refuses a point off the curve or outside G1.
    function verify(bytes memory pk, bytes memory m, bytes memory sigma) internal view returns (bool) {
        if (shapeG1(sigma) != OK) return false;
        return pairing2(sigma, NEG_G2, hashToG1(m), pk);
    }

    /// e(a1, a2) * e(b1, b2) == 1, false on any input the precompile refuses.
    function pairing2(bytes memory a1, bytes memory a2, bytes memory b1, bytes memory b2) internal view returns (bool) {
        bytes memory out = new bytes(32);
        bool ok = _callInto(PAIRING, bytes.concat(a1, a2, b1, b2), out, 2 * PAIRING_GAS_PER_PAIR + PAIRING_GAS_BASE);
        return ok && uint256(bytes32(out)) == 1;
    }

    /// Whether a blinded answer is correct: e(S, g2) == e(B, pk).
    function checkAnswer(bytes memory pk, bytes memory req, bytes memory resp) internal view returns (bool) {
        if (shapeG1(resp) != OK || shapeG1(req) != OK) return false;
        return pairing2(resp, NEG_G2, req, pk);
    }

    // ------------------------------------------------------------------
    // Batches
    // ------------------------------------------------------------------

    /// Coefficient i of a batch whose transcript hashes to seed: the first 16
    /// bytes of keccak256(seed || uint32(i)), with zero replaced by one.
    function coefficient(bytes32 seed, uint256 i) internal pure returns (uint256 c) {
        c = uint256(keccak256(abi.encodePacked(seed, uint32(i)))) >> 128;
        if (c == 0) c = 1;
    }

    /// Checks e(sum c_i L_i, -g2) * e(sum c_i R_i, pk) == 1 over the batch,
    /// then halves a failing range down to single items, reusing the
    /// coefficients. For tickets L is sigma and R is H(m); for answers L is S
    /// and R is B. Returns which items pass. Items already known bad (by
    /// `skip`) are left out of every sum and reported as failing.
    function batch(bytes memory pk, bytes32 seed, bytes[] memory lefts, bytes[] memory rights, bool[] memory skip)
        internal
        view
        returns (bool[] memory good)
    {
        uint256 k = lefts.length;
        require(rights.length == k && skip.length == k, "Bls12381: batch lengths");
        good = new bool[](k);
        uint256[] memory c = new uint256[](k);
        for (uint256 i = 0; i < k; i++) {
            c[i] = coefficient(seed, i);
        }
        _bisect(pk, c, lefts, rights, skip, good, 0, k);
    }

    function _bisect(
        bytes memory pk,
        uint256[] memory c,
        bytes[] memory lefts,
        bytes[] memory rights,
        bool[] memory skip,
        bool[] memory good,
        uint256 lo,
        uint256 hi
    ) private view {
        uint256 live;
        for (uint256 i = lo; i < hi; i++) {
            if (!skip[i]) live++;
        }
        if (live == 0) return;
        if (_weighted(pk, c, lefts, rights, skip, lo, hi, live)) {
            for (uint256 i = lo; i < hi; i++) {
                if (!skip[i]) good[i] = true;
            }
            return;
        }
        if (hi - lo == 1) return;
        uint256 mid = lo + (hi - lo) / 2;
        _bisect(pk, c, lefts, rights, skip, good, lo, mid);
        _bisect(pk, c, lefts, rights, skip, good, mid, hi);
    }

    function _weighted(
        bytes memory pk,
        uint256[] memory c,
        bytes[] memory lefts,
        bytes[] memory rights,
        bool[] memory skip,
        uint256 lo,
        uint256 hi,
        uint256 live
    ) private view returns (bool) {
        bytes memory inL = new bytes(live * 160);
        bytes memory inR = new bytes(live * 160);
        uint256 j;
        for (uint256 i = lo; i < hi; i++) {
            if (skip[i]) continue;
            _put(inL, j, lefts[i], c[i]);
            _put(inR, j, rights[i], c[i]);
            j++;
        }
        bytes memory sumL = new bytes(128);
        bytes memory sumR = new bytes(128);
        if (!_callInto(G1MSM, inL, sumL, live * G1MSM_GAS_PER_POINT)) return false;
        if (!_callInto(G1MSM, inR, sumR, live * G1MSM_GAS_PER_POINT)) return false;
        return pairing2(sumL, NEG_G2, sumR, pk);
    }

    /// Writes point || scalar as MSM pair j.
    function _put(bytes memory into, uint256 j, bytes memory pt, uint256 scalar) private pure {
        assembly ("memory-safe") {
            let dst := add(add(into, 32), mul(j, 160))
            let src := add(pt, 32)
            mstore(dst, mload(src))
            mstore(add(dst, 32), mload(add(src, 32)))
            mstore(add(dst, 64), mload(add(src, 64)))
            mstore(add(dst, 96), mload(add(src, 96)))
            mstore(add(dst, 128), scalar)
        }
    }

    // ------------------------------------------------------------------
    // Precompile calls
    // ------------------------------------------------------------------

    function _call(address pre, bytes memory input, uint256 outLen, uint256 gasLimit) private view returns (bool ok) {
        assembly ("memory-safe") {
            ok := staticcall(gasLimit, pre, add(input, 32), mload(input), 0, 0)
            ok := and(ok, eq(returndatasize(), outLen))
        }
    }

    function _callInto(address pre, bytes memory input, bytes memory out, uint256 gasLimit)
        private
        view
        returns (bool ok)
    {
        assembly ("memory-safe") {
            let outLen := mload(out)
            ok := staticcall(gasLimit, pre, add(input, 32), mload(input), add(out, 32), outLen)
            ok := and(ok, eq(returndatasize(), outLen))
        }
    }
}
