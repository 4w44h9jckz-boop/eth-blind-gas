// The frames ticket payer: docs/spec/05-route-frames.md, section 1.
//
// One per key. The issuer contract deploys it with CREATE2 and this object as
// the whole init code, so its address follows from the key's identifier chi
// alone. While it is constructed it reads the key's terms from the issuer and
// appends them to its runtime code:
//
//   runtime || PK (256, EIP-2537's G2) || chi (32) || D (32) || until (32)
//
// where until = end + G. A node recognises a payer by that layout and by the
// keccak256 of the runtime part (docs/spec/07-admission.md, A-1).
//
// Paying, in a VERIFY frame of scope PAYMENT whose data is the ticket's
//
//   pay = mode (1) || kappa (20) || rho (32) || sigma (128)            181 bytes
//
// it refuses unless:
//   1. mode is slot mode (0x02);
//   2. the transaction's MAX_FEE, the most it can cost, is at most D;
//   3. the transaction carries EIP-8141's expiry verifier frame with a
//      deadline at most `until`, so it cannot be included after end + G;
//   4. the transaction's last frame is this payer's post-op: DEFAULT mode,
//      no flags, no value, at least POSTOP_GAS of execution gas, one byte of
//      data naming this frame, and not batched with the frame before it;
//   5. sigma is a ticket on m under PK, where
//        m = 0x01 || chi || this address || mode || kappa || rho
//            || sender (20) || nonce (32)                           158 bytes
//      with the sender and the nonce read with TXPARAM, H(m) hashed to G1
//      under the tag ETH_BLIND_GAS_TICKET_V1 (docs/spec/02-schemes.md);
//   6. the transaction proves kappa's claim over its signature hash:
//      HASCLAIM(SECP256K1_VERIFIER, kappa, TXPARAM(SIG_HASH)) is 1;
// and then approves payment. It reads no storage and no balance, and calls
// only precompiles.
//
// Counting, in the post-op frame: it adds one to `redeemed`, the count the
// issuer's circuit breaker reads (docs/spec/04-escrow-and-caps.md, section 3).
// A VERIFY frame cannot write storage, so the count is kept in a frame of the
// execution body, which runs once the payer has approved; step 4 makes every
// transaction this payer pays for carry it. A post-op counts only when it is
// the last frame and the frame it names is this payer's successful VERIFY
// frame, so a transaction counts once, and only if this payer paid for it.
object "TicketPayerFrames" {
    code {
        // payerConfig() on the deployer, the issuer contract:
        // (entryPoint, chi, pk, denomination, validAfter, validUntil)
        mstore(0, shl(224, 0x4c3d1bb5))
        if iszero(staticcall(gas(), caller(), 0, 4, 0, 0)) { revert(0, 0) }
        if lt(returndatasize(), 480) { revert(0, 0) }
        returndatacopy(0, 64, 32)
        if iszero(eq(mload(0), 0xc0)) { revert(0, 0) }
        returndatacopy(0, 192, 32)
        if iszero(eq(mload(0), 256)) { revert(0, 0) }
        let size := datasize("runtime")
        datacopy(0, dataoffset("runtime"), size)
        returndatacopy(size, 224, 256)              // PK
        returndatacopy(add(size, 256), 32, 32)      // chi
        returndatacopy(add(size, 288), 96, 32)      // D
        returndatacopy(add(size, 320), 160, 32)     // until = end + G
        // redeemed is kept as one more than the count, so the post-op's write
        // is never from zero.
        sstore(0, 1)
        return(0, add(size, 352))
    }
    object "runtime" {
        code {
            // ENTRY_POINT calls in DEFAULT and VERIFY frames.
            if eq(caller(), 0xaa) {
                let me := txparam(0x0a)
                let mode := frameparam(0x02, me)
                if eq(mode, 1) { validate(me) }
                if iszero(mode) { postop(me) }
                fail()
            }
            switch shr(224, calldataload(0))
            case 0xe231bff0 {                       // redeemed()
                mstore(0, sub(sload(0), 1))
                return(0, 32)
            }
            case 0x427658f4 {                       // unspentKey(bytes)
                // Slot mode only: a slot ticket is spent when its slot's nonce
                // is consumed, which the EVM cannot read. So no ticket is shown
                // unspent here, and on this route only the count trips the
                // breaker.
                mstore(0, 0)
                return(0, 32)
            }
            default {
                // Value, from the issuer's topUp or anyone.
                if calldatasize() { fail() }
                stop()
            }

            function validate(me) {
                if iszero(eq(frameparam(0x06, me), 1)) { fail() }       // scope PAYMENT only
                if iszero(eq(calldatasize(), 181)) { fail() }
                if iszero(eq(shr(248, calldataload(0)), 0x02)) { fail() } // slot mode
                if gt(txparam(0x04), word(64)) { fail() }               // MAX_FEE <= D

                // 3. The expiry verifier frame, with a deadline at most until.
                let n := txparam(0x09)
                let found := 0
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    if eq(frameparam(0x02, i), 1) {
                        if eq(frameparam(0x00, i), expiryVerifier()) {
                            found := 1
                            if gt(shr(192, framedataload(0, i)), word(32)) { fail() }
                        }
                    }
                }
                if iszero(found) { fail() }

                // 4. The post-op, the last frame.
                let last := sub(n, 1)
                if iszero(gt(last, me)) { fail() }
                if frameparam(0x02, last) { fail() }                    // DEFAULT
                if iszero(eq(frameparam(0x00, last), address())) { fail() }
                if frameparam(0x03, last) { fail() }                    // no flags
                if lt(frameparam(0x01, last), postopGas()) { fail() }
                if frameparam(0x08, last) { fail() }                    // no value
                if iszero(eq(frameparam(0x04, last), 1)) { fail() }
                if iszero(eq(shr(248, framedataload(0, last)), me)) { fail() }
                if frameparam(0x07, sub(last, 1)) { fail() }            // not batched with it

                // 5. sigma is not at infinity; the pairing refuses it off the
                // curve, outside G1 or badly encoded.
                if iszero(or(or(calldataload(53), calldataload(85)), or(calldataload(117), calldataload(149)))) {
                    fail()
                }
                // msg' = Z_pad (64) || 0x17 || NAMESPACE (23) || m (158)
                //        || I2OSP(128, 2) || I2OSP(0, 1) || DST' (44), at 0x200.
                calldatacopy(0x200, calldatasize(), 64)
                mstore(0x240, shl(248, 23))
                mstore(0x241, NAMESPACE())
                mstore8(0x258, 1)
                codecopy(0x259, sub(codesize(), 96), 32)                // chi
                mstore(0x279, shl(96, address()))
                calldatacopy(0x28d, 0, 53)                              // mode, kappa, rho
                mstore(0x2c2, shl(96, txparam(0x02)))                   // sender
                mstore(0x2d6, txparam(0x01))                            // nonce
                mstore(0x2f6, shl(240, 0x0080))
                mstore8(0x2f8, 0)
                mstore(0x2f9, DST1())
                mstore(0x319, DST2())
                sha256(0x200, 0x125, 0x100)                             // b_0
                let b0 := mload(0x100)

                // b_i = H(strxor(b_0, b_{i-1}) || I2OSP(i, 1) || DST'), at 0x400.
                mstore(0x161, DST1())
                mstore(0x181, DST2())
                let prev := 0
                for { let i := 1 } lt(i, 5) { i := add(i, 1) } {
                    mstore(0x140, xor(b0, prev))
                    mstore8(0x160, i)
                    let out := add(0x400, shl(5, sub(i, 1)))
                    sha256(0x140, 77, out)
                    prev := mload(out)
                }

                // u_j = OS2IP(uniform[64j .. 64j + 64]) mod p; Q_j = map_to_curve(u_j).
                toField(0x400, 0x600)
                toField(0x440, 0x640)
                if iszero(staticcall(gas(), 0x10, 0x600, 64, 0x700, 128)) { fail() }
                if iszero(staticcall(gas(), 0x10, 0x640, 64, 0x780, 128)) { fail() }

                // e(sigma, -g2) e(Q_0 + Q_1, PK) = 1
                calldatacopy(0x900, 53, 128)
                datacopy(0x980, dataoffset("negG2"), 256)
                if iszero(staticcall(gas(), 0x0b, 0x700, 256, 0xa80, 128)) { fail() }
                codecopy(0xb00, sub(codesize(), 352), 256)
                if iszero(staticcall(gas(), 0x0f, 0x900, 0x300, 0x00, 0x20)) { fail() }
                if iszero(eq(mload(0x00), 1)) { fail() }

                // 6. The binding: kappa's claim over the signature hash.
                let kappa := shr(96, calldataload(1))
                if iszero(hasclaim(secp256k1Verifier(), kappa, txparam(0x08))) { fail() }

                approvePayment()
            }

            function postop(me) {
                if iszero(eq(me, sub(txparam(0x09), 1))) { fail() }
                if iszero(eq(calldatasize(), 1)) { fail() }
                let p := shr(248, calldataload(0))
                if iszero(lt(p, me)) { fail() }
                if iszero(eq(frameparam(0x02, p), 1)) { fail() }
                if iszero(eq(frameparam(0x00, p), address())) { fail() }
                if iszero(eq(frameparam(0x05, p), 1)) { fail() }
                sstore(0, add(sload(0), 1))
                // Redeemed(address indexed kappa, uint8 mode, address indexed sender)
                mstore(0, 2)
                log3(0, 32, 0x68d8302c3560d75948a98d5e72de63ed42970fbeeba749a3f5beec07d495a769,
                     shr(96, framedataload(1, p)), txparam(0x02))
                stop()
            }

            function sha256(from, len, to) {
                if iszero(staticcall(gas(), 0x02, from, len, to, 32)) { fail() }
            }

            // 64 bytes at `from`, reduced mod p by MODEXP (exponent 1), written
            // at `to` as EIP-2537's 64-byte field element.
            function toField(from, to) {
                mstore(0x500, 64)
                mstore(0x520, 1)
                mstore(0x540, 48)
                mstore(0x560, mload(from))
                mstore(0x580, mload(add(from, 32)))
                mstore8(0x5a0, 1)
                mstore(0x5a1, P1())
                mstore(0x5c1, P2())
                mstore(to, 0)
                if iszero(staticcall(gas(), 0x05, 0x500, 209, add(to, 16), 48)) { fail() }
            }

            // A word of the terms after the runtime: 64 for D, 32 for until.
            function word(fromEnd) -> v {
                codecopy(0, sub(codesize(), fromEnd), 32)
                v := mload(0)
            }
            function fail() { revert(0, 0) }
            // The execution gas the post-op is required to have. It used 14,726
            // on the local chain (results/phase-4/direct.json).
            function postopGas() -> v { v := 30000 }
            // EIP-8141's EXPIRY_VERIFIER.
            function expiryVerifier() -> v { v := 0x81413f0cF12e9b6a49B1D0439E081c577D57FfFf }
            // EIP-8141's SECP256K1_VERIFIER, a provisional devnet assignment.
            function secp256k1Verifier() -> v { v := 0x81a1 } // @verifier
            // "ETH_BLIND_GAS_TICKET_V1", left-aligned.
            function NAMESPACE() -> v { v := 0x4554485f424c494e445f4741535f5449434b45545f5631000000000000000000 }
            // "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_" || I2OSP(43, 1), left-aligned.
            function DST1() -> v { v := 0x424c535f5349475f424c53313233383147315f584d443a5348412d3235365f53 }
            function DST2() -> v { v := 0x5357555f524f5f504f505f2b0000000000000000000000000000000000000000 }
            // The base field's modulus p, 48 bytes, left-aligned over two words.
            function P1() -> v { v := 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624 }
            function P2() -> v { v := 0x1eabfffeb153ffffb9feffffffffaaab00000000000000000000000000000000 }
            // APPROVE(offset 0, length 0, scope PAYMENT)
            function approvePayment() { verbatim_3i_0o(hex"aa", 0, 0, 1) }
            function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
            function framedataload(offset, frame) -> v { v := verbatim_2i_1o(hex"b1", offset, frame) }
            function frameparam(param, frame) -> v { v := verbatim_2i_1o(hex"b3", frame, param) }
            function hasclaim(verifier, key, msg) -> v { v := verbatim_3i_1o(hex"b4", verifier, key, msg) }
        }
        // -g2, the negated generator of G2, in EIP-2537's encoding.
        data "negG2" hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed"
    }
}
