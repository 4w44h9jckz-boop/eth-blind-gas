// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Base} from "./utils/Base.sol";
import {Harness} from "./utils/Harness.sol";

/// The measurements of Phase 2. Run by contracts/measure.py with
/// `forge test --match-contract MeasureTest --isolate`, so every call from the
/// test is its own transaction and starts with cold accounts and storage.
/// Each test writes its numbers under target/phase-2/, from which
/// measure.py writes results/phase-2/.
contract MeasureTest is Base {
    bytes32 constant USER_OP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes32 constant CREDITED = keccak256("Credited(address,uint256,uint256,uint256)");
    string constant OUT = "../target/phase-2/";

    Harness h;

    function setUp() public override {
        super.setUp();
        h = new Harness();
    }

    function test_gas_checks() public {
        Ticket memory k = keyTicket(0);
        (address s,) = account("gas, slot ticket");
        ep.getNonce(s, 0);
        Ticket memory sl = slotTicket(1, s, 0);
        string memory o = "checks";
        vm.serializeUint(o, "hash_to_g1_key_mode_message_106_bytes", h.hashToG1Gas(k.m));
        vm.serializeUint(o, "hash_to_g1_slot_mode_message_158_bytes", h.hashToG1Gas(sl.m));
        vm.serializeUint(o, "verify_key_mode", h.verifyGas(pk, k.m, k.sigma));
        vm.serializeUint(o, "verify_slot_mode", h.verifyGas(pk, sl.m, sl.sigma));
        vm.serializeUint(o, "check_answer", h.checkAnswerGas(pk, k.req, k.resp));
        vm.serializeUint(o, "check_request_g1_subgroup", h.checkG1Gas(k.req));
        vm.serializeUint(o, "check_key_g2_subgroup", h.checkG2Gas(pk));
        bytes32 hash = keccak256("a userOpHash");
        string memory out =
            vm.serializeUint(o, "binding_ecrecover", h.bindingGas(hash, bind(k.kappaSecret, hash), k.kappa));
        vm.writeJson(out, string.concat(OUT, "checks.json"));
    }

    /// The weighted batch check of answers, and the issuer's whole answer
    /// call, for batches of 1 to 32, all good and with one bad answer.
    function test_gas_batches() public {
        uint256 max = 32;
        bytes[] memory reqs = new bytes[](max);
        bytes[] memory resps = new bytes[](max);
        uint256[] memory ids = new uint256[](max);
        for (uint256 i = 0; i < max; i++) {
            Ticket memory t = request(address(pm), 1, uint64(i), address(0), 0);
            buy(t);
            (ids[i], reqs[i], resps[i]) = (t.id, t.req, respond(t.req, QUORUM));
        }
        uint256[6] memory sizes = [uint256(1), 2, 4, 8, 16, 32];
        string memory rows;
        for (uint256 j = 0; j < sizes.length; j++) {
            uint256 k = sizes[j];
            (bytes[] memory r, bytes[] memory a, uint256[] memory id) = _take(reqs, resps, ids, k);
            (uint256 checkGood, uint256 passed) = h.batchAnswersGas(pk, r, a);
            assertEq(passed, k);
            // One bad answer, the last: found by halving.
            bytes[] memory bad = _copy(a);
            bad[k - 1] = a[0];
            if (k == 1) bad[0] = r[0];
            (uint256 checkBad, uint256 passedBad) = h.batchAnswersGas(pk, r, bad);
            assertEq(passedBad, k - 1);
            uint256 snap = vm.snapshotState();
            uint256 g = gasleft();
            assertEq(issuer.answer(chi, id, r, a), k);
            uint256 answerGas = g - gasleft();
            vm.revertToState(snap);
            string memory row = string.concat("k", vm.toString(k));
            vm.serializeUint(row, "batch_size", k);
            vm.serializeUint(row, "weighted_check_all_good", checkGood);
            vm.serializeUint(row, "weighted_check_one_bad", checkBad);
            vm.serializeUint(row, "answer_call_execution_gas", answerGas);
            row = vm.serializeUint(row, "answer_call_execution_gas_per_ticket", answerGas / k);
            rows = vm.serializeString("batches", vm.toString(k), row);
        }
        vm.writeJson(rows, string.concat(OUT, "batches.json"));
    }

    struct Trial {
        bool ok;
        bool credited;
        uint256 actualGasCost;
        uint256 actualGas;
        uint256 c;
        uint256 p;
        uint256 credit;
    }

    /// One operation carrying `t` with the given paymaster gas limits.
    function opWith(Ticket memory t, address s, uint256 sk, uint128 pmVgl, uint128 pmPogl)
        internal
        view
        returns (PackedUserOperation[] memory ops)
    {
        PackedUserOperation memory op;
        op.sender = s;
        op.nonce = t.mode == 2 ? t.nonce : ep.getNonce(s, 0);
        op.callData = noop(s);
        op.accountGasLimits = bytes32((uint256(VGL) << 128) | CGL);
        op.preVerificationGas = PVG;
        op.gasFees = bytes32((uint256(PRIORITY) << 128) | MAX_FEE);
        op.paymasterAndData = paymasterAndData(t.payer, t.pay, new bytes(65), pmVgl, pmPogl);
        bytes32 hash = ep.getUserOpHash(op);
        bytes memory binding = sign(uint256(t.kappaSecret), hash);
        op.paymasterAndData = paymasterAndData(t.payer, t.pay, binding, pmVgl, pmPogl);
        op.signature = sign(sk, hash);
        ops = new PackedUserOperation[](1);
        ops[0] = op;
    }

    /// Runs the operation, reads what it logged, and undoes it.
    function trial(Ticket memory t, address s, uint256 sk, uint128 pmVgl, uint128 pmPogl)
        internal
        returns (Trial memory r)
    {
        uint256 snap = vm.snapshotState();
        PackedUserOperation[] memory ops = opWith(t, s, sk, pmVgl, pmPogl);
        vm.recordLogs();
        vm.prank(bundler, bundler);
        try ep.handleOps(ops, beneficiary) {
            r.ok = true;
        } catch {}
        _read(r, vm.getRecordedLogs());
        vm.revertToState(snap);
    }

    function _read(Trial memory r, Vm.Log[] memory logs) internal pure {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == USER_OP_EVENT) {
                (,, r.actualGasCost, r.actualGas) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            } else if (logs[i].topics[0] == CREDITED) {
                r.credited = true;
                (r.credit, r.c, r.p) = abi.decode(logs[i].data, (uint256, uint256, uint256));
            }
        }
    }

    /// The least paymasterVerificationGasLimit that validates, with the given
    /// postOp limit. It moves by tens of gas with the operation's other
    /// fields, so the search is made on the operation as it will be sent.
    function leastValidation(Ticket memory t, address s, uint256 sk, uint128 pmPogl) internal returns (uint256 lo) {
        lo = 50_000;
        uint256 hi = 400_000;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (trial(t, s, sk, uint128(mid), pmPogl).ok) hi = mid;
            else lo = mid + 1;
        }
    }

    /// The least paymasterPostOpGasLimit with which postOp completes.
    function leastPostOp(Ticket memory t, address s, uint256 sk) internal returns (uint256 lo) {
        lo = 10_000;
        uint256 hi = 200_000;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (trial(t, s, sk, PM_VGL, uint128(mid)).credited) hi = mid;
            else lo = mid + 1;
        }
    }

    function test_gas_paymaster() public {
        (address s, uint256 sk) = account("gas, paymaster");
        ep.getNonce(s, 0);
        Ticket memory key = keyTicket(0);
        Ticket memory slot = slotTicket(1, s, ep.getNonce(s, 0));
        issuer.topUp(address(pm));

        string memory o = "paymaster";
        uint256 pKey = leastPostOp(key, s, sk);
        uint256 pSlot = leastPostOp(slot, s, sk);
        uint256 vKey = leastValidation(key, s, sk, uint128(pKey));
        uint256 vSlot = leastValidation(slot, s, sk, uint128(pSlot));
        vm.serializeUint(o, "validation_least_limit_key_mode", vKey);
        vm.serializeUint(o, "validation_least_limit_slot_mode", vSlot);
        vm.serializeUint(o, "max_verification_gas_erc7562", 500_000);
        vm.serializeUint(o, "postop_least_limit_key_mode_first_credit", pKey);
        vm.serializeUint(o, "postop_least_limit_slot_mode_first_credit", pSlot);
        Trial memory whole = trial(key, s, sk, uint128(vKey), uint128(pKey));
        assertTrue(whole.ok && whole.credited);
        vm.serializeUint(o, "operation_actual_gas_key_mode_tight_limits", whole.actualGas);
        Trial memory wholeSlot = trial(slot, s, sk, uint128(vSlot), uint128(pSlot));
        assertTrue(wholeSlot.ok && wholeSlot.credited);
        string memory out = vm.serializeUint(o, "operation_actual_gas_slot_mode_tight_limits", wholeSlot.actualGas);
        vm.writeJson(out, string.concat(OUT, "paymaster.json"));
    }

    /// h: (final cost - c) / p - g, the EntryPoint's gas after postOp's own
    /// limit that is still charged to the operation, over postOp limits from
    /// the least that completes to 60,000 above it. It is largest when the
    /// limit is tight, since unused postOp gas above 40,000 is charged at
    /// 10% instead.
    function test_gas_postOpOverhead() public {
        (address s, uint256 sk) = account("gas, overhead");
        ep.getNonce(s, 0);
        Ticket memory key = keyTicket(0);
        // A second ticket, so that the payer's deposit, which also caps the
        // credit, does not bind and the bound itself is what is checked.
        keyTicket(1);
        issuer.topUp(address(pm));
        uint256 least = leastPostOp(key, s, sk);
        int256 maxH = type(int256).min;
        uint256 atLimit;
        uint256 n;
        bool boundHolds = true;
        for (uint256 g = least; g <= least + 60_000; g += 1_000) {
            Trial memory r = trial(key, s, sk, PM_VGL, uint128(g));
            assertTrue(r.ok && r.credited);
            int256 obs = int256((r.actualGasCost - r.c) / r.p) - int256(g);
            if (obs > maxH) (maxH, atLimit) = (obs, g);
            if (r.actualGasCost > r.c + (g + pm.POSTOP_OVERHEAD()) * r.p) boundHolds = false;
            // What the payer gave up: the final cost and the credit.
            if (r.actualGasCost + r.credit > D) boundHolds = false;
            assertEq(r.credit, D - (r.c + (g + pm.POSTOP_OVERHEAD()) * r.p), "credit");
            n++;
        }
        string memory o = "overhead";
        vm.serializeUint(o, "postop_least_limit", least);
        vm.serializeUint(o, "limits_tried", n);
        vm.serializeInt(o, "h_observed_max", maxH);
        vm.serializeUint(o, "h_observed_max_at_limit", atLimit);
        vm.serializeUint(o, "h_in_contract", pm.POSTOP_OVERHEAD());
        string memory out = vm.serializeBool(o, "bound_holds_with_h_in_contract", boundHolds);
        vm.writeJson(out, string.concat(OUT, "postop-overhead.json"));
        assertTrue(boundHolds, "final cost within c + (g + h) * p, and each ticket draws at most D");
    }

    /// A ticket the committee signed without a purchase.
    function minted(uint64 index) internal returns (Ticket memory t) {
        t = request(address(pm), 1, index, address(0), 0);
        t.resp = respond(t.req, QUORUM);
        finish(t);
    }

    /// How much forged tickets take before the count-based breaker trips,
    /// for keys with 8 and 16 tickets bought and K = 4 (docs/spec/08-threats.md,
    /// t colluding issuers). Each forged ticket is spent from a fresh account
    /// with the default limits; the forger spends until the payer cannot
    /// cover one more, and calls topUp once a block.
    function test_measure_forgery8() public {
        vm.writeJson(_forgery(8, 0), string.concat(OUT, "forgery-8.json"));
    }

    function test_measure_forgery16() public {
        vm.writeJson(_forgery(16, 1), string.concat(OUT, "forgery-16.json"));
    }

    function _forgery(uint256 bought, uint256 run) internal returns (string memory row) {
        for (uint256 i = 0; i < bought; i++) {
            keyTicket(uint64(i));
        }
        uint256 forged;
        uint256 refills;
        bool tripped;
        uint256 potAtTrip;
        // A block counter of our own: under --isolate, block.number read here
        // does not follow vm.roll.
        uint256 bn = block.number;
        while (!tripped && refills < 40) {
            vm.roll(++bn);
            (,,,,,, uint256 potBefore,,) = issuer.keyOf(chi);
            issuer.topUp(address(pm));
            (,,,,,,,, tripped) = issuer.keyOf(chi);
            if (tripped) {
                potAtTrip = potBefore;
                break;
            }
            refills++;
            while (ep.balanceOf(address(pm)) >= maxCost(defaultGas())) {
                Ticket memory f = minted(uint64(10_000 * (run + 1) + forged));
                (address s, uint256 sk) = account(string.concat("forger ", vm.toString(run), " ", vm.toString(forged)));
                (PackedUserOperation memory op,) = makeOp(s, sk, f, noop(s), defaultGas());
                handle(op);
                forged++;
            }
        }
        (,,,,,, uint256 pot, uint256 issued,) = issuer.keyOf(chi);
        string memory o = string.concat("forgery", vm.toString(bought));
        vm.serializeUint(o, "tickets_bought", bought);
        vm.serializeUint(o, "cap_k", K);
        vm.serializeUint(o, "denomination_wei", D);
        vm.serializeUint(o, "forged_tickets_spent_before_trip", forged);
        vm.serializeUint(o, "refills_before_trip", refills);
        vm.serializeBool(o, "count_breaker_tripped", tripped);
        vm.serializeUint(o, "pot_wei_when_tripped", potAtTrip);
        vm.serializeUint(o, "issued", issued);
        vm.serializeUint(o, "redeemed_at_trip", pm.redeemed());
        vm.serializeUint(o, "value_drawn_wei", bought * D - pot - ep.balanceOf(address(pm)));
        row = vm.serializeUint(o, "k_times_d_wei", K * D);
    }

    /// The evidence-based trip's own gas, with two unspent tickets.
    function test_measure_proveForgery() public {
        Ticket memory h0 = keyTicket(0);
        Ticket memory h1 = keyTicket(1);
        issuer.topUp(address(pm));
        Ticket memory f = minted(500);
        (address s, uint256 sk) = account("forger");
        (PackedUserOperation memory op,) = makeOp(s, sk, f, noop(s), defaultGas());
        handle(op);
        bytes[] memory pays = new bytes[](2);
        (pays[0], pays[1]) = h0.kappa < h1.kappa ? (h0.pay, h1.pay) : (h1.pay, h0.pay);
        uint256 g = gasleft();
        issuer.proveForgery(address(pm), pays);
        uint256 used = g - gasleft();
        string memory out = vm.serializeUint("prove", "prove_forgery_two_tickets_execution_gas", used);
        vm.writeJson(out, string.concat(OUT, "prove-forgery.json"));
    }

    function _take(bytes[] memory r, bytes[] memory a, uint256[] memory id, uint256 k)
        internal
        pure
        returns (bytes[] memory r2, bytes[] memory a2, uint256[] memory id2)
    {
        r2 = new bytes[](k);
        a2 = new bytes[](k);
        id2 = new uint256[](k);
        for (uint256 i = 0; i < k; i++) {
            (r2[i], a2[i], id2[i]) = (r[i], a[i], id[i]);
        }
    }

    function _copy(bytes[] memory a) internal pure returns (bytes[] memory b) {
        b = new bytes[](a.length);
        for (uint256 i = 0; i < a.length; i++) {
            b[i] = a[i];
        }
    }
}
