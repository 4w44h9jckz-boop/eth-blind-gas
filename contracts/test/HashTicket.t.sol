// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Simple7702Account} from "account-abstraction/accounts/Simple7702Account.sol";
import {HashTicketPaymaster} from "../src/HashTicketPaymaster.sol";
import {HashHost, ForsCheck} from "./utils/HashHost.sol";

/// Scheme 0x05 at the contracts: the check against vectors/fors.json, and a
/// ticket fetched by a private retrieval (`target/release/ticket-hash
/// issue`, through FFI) spent through HashTicketPaymaster and EntryPoint
/// v0.9.0.
abstract contract HashBase is Test {
    string internal constant TOOL = "../target/release/ticket-hash";
    bytes8 internal constant MAGIC = 0x22e325a297439656;
    uint256 internal constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint256 internal constant ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 internal constant D = 0.01 ether;
    uint256 internal constant F = 0.0001 ether;
    uint128 internal constant VGL = 100_000;
    uint128 internal constant CGL = 100_000;
    uint128 internal constant PM_POGL = 80_000;
    uint256 internal constant PVG = 50_000;
    uint128 internal constant PRIORITY = 1 gwei;
    uint128 internal constant MAX_FEE = 10 gwei;
    /// Enough paymaster verification gas for every set measured: the least
    /// is searched for in HashMeasureTest.
    uint128 internal constant PM_VGL = 450_000;

    EntryPoint internal ep;
    HashHost internal host;
    Simple7702Account internal delegate;
    ForsCheck internal check;
    address internal bundler = makeAddr("bundler");
    address payable internal beneficiary = payable(makeAddr("beneficiary"));
    uint64 internal start;
    uint64 internal end;

    struct HashTicket {
        HashTicketPaymaster pm;
        uint8 mode;
        address kappa;
        uint256 kappaKey;
        bytes32 rho;
        bytes m;
        bytes sigma;
        bytes pay;
        uint256 up;
        uint256 down;
    }

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        vm.fee(1 gwei);
        start = uint64(block.timestamp);
        end = start + 30 days;
        ep = new EntryPoint();
        host = new HashHost(ep);
        delegate = new Simple7702Account(ep);
        check = new ForsCheck();
    }

    function tool(string[] memory args) internal returns (bytes memory) {
        string[] memory cmd = new string[](args.length + 1);
        cmd[0] = TOOL;
        for (uint256 i = 0; i < args.length; i++) {
            cmd[i + 1] = args[i];
        }
        return vm.ffi(cmd);
    }

    function key(string memory set, bytes32 seed) internal returns (bytes memory pk) {
        string[] memory a = new string[](3);
        (a[0], a[1], a[2]) = ("key", set, vm.toString(seed));
        pk = abi.decode(tool(a), (bytes));
    }

    /// The payer for a set's key, with 2 ether of deposit and 1 of stake.
    function payer(string memory set, bytes32 seed) internal returns (HashTicketPaymaster pm) {
        (pm,) = host.deploy{value: 3 ether}(key(set, seed), start, end, D, F, 1 ether);
    }

    /// A key-mode ticket at `pm`, its leaves fetched by retrieval `r`.
    function hashTicket(HashTicketPaymaster pm, string memory set, bytes32 seed, string memory r, string memory who)
        internal
        returns (HashTicket memory t)
    {
        t.pm = pm;
        t.mode = 1;
        (t.kappa, t.kappaKey) = makeAddrAndKey(string.concat("kappa ", who));
        t.rho = keccak256(abi.encode("rho", who));
        t.m = pm.message(1, t.kappa, t.rho, address(0), 0);
        string[] memory a = new string[](5);
        (a[0], a[1], a[2], a[3], a[4]) = ("issue", set, vm.toString(seed), r, vm.toString(t.m));
        (t.sigma, t.up, t.down) = abi.decode(tool(a), (bytes, uint256, uint256));
        t.pay = abi.encodePacked(t.mode, t.kappa, t.rho, t.sigma);
    }

    /// The same ticket, opened by the issuer itself rather than fetched:
    /// what the measurements use, since sigma is the same either way.
    function signedTicket(HashTicketPaymaster pm, string memory set, bytes32 seed, string memory who)
        internal
        returns (HashTicket memory t)
    {
        t.pm = pm;
        t.mode = 1;
        (t.kappa, t.kappaKey) = makeAddrAndKey(string.concat("kappa ", who));
        t.rho = keccak256(abi.encode("rho", who));
        t.m = pm.message(1, t.kappa, t.rho, address(0), 0);
        string[] memory a = new string[](4);
        (a[0], a[1], a[2], a[3]) = ("sign", set, vm.toString(seed), vm.toString(t.m));
        (, t.sigma) = abi.decode(tool(a), (bytes, bytes));
        t.pay = abi.encodePacked(t.mode, t.kappa, t.rho, t.sigma);
    }

    function account(string memory name) internal returns (address sender, uint256 sk) {
        (sender, sk) = makeAddrAndKey(name);
        vm.signAndAttachDelegation(address(delegate), sk);
    }

    /// A low-s signature, as Binding requires.
    function bind(uint256 sk, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sk, hash);
        if (uint256(s) > HALF_N) {
            s = bytes32(ORDER - uint256(s));
            v = v == 27 ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
    }

    function pmd(HashTicket memory t, bytes memory sig, uint128 pmVgl) internal pure returns (bytes memory) {
        return abi.encodePacked(address(t.pm), pmVgl, PM_POGL, t.pay, sig, uint16(sig.length), MAGIC);
    }

    function op(HashTicket memory t, address s, uint256 sk, uint128 pmVgl)
        internal
        view
        returns (PackedUserOperation[] memory ops)
    {
        PackedUserOperation memory o;
        o.sender = s;
        o.nonce = ep.getNonce(s, 0);
        o.callData = abi.encodeWithSignature("execute(address,uint256,bytes)", s, 0, "");
        o.accountGasLimits = bytes32((uint256(VGL) << 128) | CGL);
        o.preVerificationGas = PVG;
        o.gasFees = bytes32((uint256(PRIORITY) << 128) | MAX_FEE);
        o.paymasterAndData = pmd(t, new bytes(65), pmVgl);
        bytes32 hash = ep.getUserOpHash(o);
        o.paymasterAndData = pmd(t, bind(t.kappaKey, hash), pmVgl);
        o.signature = bind(sk, hash);
        ops = new PackedUserOperation[](1);
        ops[0] = o;
    }
}

contract HashTicketTest is HashBase {
    string constant SET = "q8-k32-a12";
    bytes32 constant SEED = keccak256("eth-blind-gas: phase 7 test key");

    function test_vectors() public view {
        string memory json = vm.readFile("../vectors/fors.json");
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".vectors[", vm.toString(n), "]"))) n++;
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(json, string.concat(at, ".pk"));
            bytes memory m = vm.parseJsonBytes(json, string.concat(at, ".m"));
            bytes memory sigma = vm.parseJsonBytes(json, string.concat(at, ".sigma"));
            bool valid = vm.parseJsonBool(json, string.concat(at, ".valid"));
            assertEq(check.verify(pk, m, sigma), valid, at);
        }
    }

    function test_refuses_malformed() public view {
        string memory json = vm.readFile("../vectors/fors.json");
        bytes memory pk = vm.parseJsonBytes(json, ".vectors[0].pk");
        bytes memory m = vm.parseJsonBytes(json, ".vectors[0].m");
        bytes memory sigma = vm.parseJsonBytes(json, ".vectors[0].sigma");
        assertTrue(check.verify(pk, m, sigma));
        // sigma one byte short, one byte long; pk short; a shape out of range.
        bytes memory short = new bytes(sigma.length - 1);
        for (uint256 i = 0; i < short.length; i++) {
            short[i] = sigma[i];
        }
        assertFalse(check.verify(pk, m, short));
        assertFalse(check.verify(pk, m, bytes.concat(sigma, hex"00")));
        bytes memory pkShort = new bytes(41);
        assertFalse(check.verify(pkShort, m, sigma));
        bytes memory pkBad = bytes.concat(pk);
        pkBad[1] = bytes1(uint8(25));
        assertFalse(check.verify(pkBad, m, sigma));
    }

    /// A ticket fetched by R2 is spent from a fresh EIP-7702 account with no
    /// ether; a second spend of the same one-time key is refused.
    function test_spend_r2_ticket() public {
        HashTicketPaymaster pm = payer(SET, SEED);
        assertEq(pm.pk(), key(SET, SEED));
        assertEq(pm.PAY_LENGTH(), 53 + 32 * 13 * 18);
        HashTicket memory t = hashTicket(pm, SET, SEED, "r2", "spend");
        assertEq(pm.unspentKey(t.pay), t.kappa);
        (address s, uint256 sk) = account("hash spender");
        assertEq(s.balance, 0);
        PackedUserOperation[] memory ops = op(t, s, sk, PM_VGL);
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
        assertTrue(pm.spent(t.kappa));
        assertEq(pm.redeemed(), 1);
        assertGt(ep.balanceOf(s), 0);
        assertEq(pm.unspentKey(t.pay), address(0));

        (address s2, uint256 sk2) = account("hash spender 2");
        PackedUserOperation[] memory again = op(t, s2, sk2, PM_VGL);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA33 reverted",
                abi.encodeWithSelector(HashTicketPaymaster.TicketSpent.selector, t.kappa)
            )
        );
        vm.prank(bundler, bundler);
        ep.handleOps(again, beneficiary);
    }

    /// The same sigma under another payer of the same key, or for another
    /// one-time key, does not verify: m names both.
    function test_refuses_sigma_on_another_message() public {
        HashTicketPaymaster pm = payer(SET, SEED);
        HashTicket memory t = signedTicket(pm, SET, SEED, "moved");
        assertEq(pm.unspentKey(t.pay), t.kappa);
        (address other,) = makeAddrAndKey("another kappa");
        bytes memory moved = abi.encodePacked(t.mode, other, t.rho, t.sigma);
        assertEq(pm.unspentKey(moved), address(0));
        (address s, uint256 sk) = account("hash spender, moved");
        t.pay = moved;
        t.kappa = other;
        PackedUserOperation[] memory ops = op(t, s, sk, PM_VGL);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA33 reverted",
                abi.encodeWithSelector(HashTicketPaymaster.TicketInvalid.selector)
            )
        );
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
    }
}

/// Phase 7's gas for each parameter set: the check alone, the least
/// paymasterVerificationGasLimit that validates, and the whole operation.
/// Run by contracts/measure7.py with `--isolate`; writes
/// target/phase-7/gas.json.
/// The measurement of one set: the check's gas, the least paymaster
/// verification gas limit that passes in key mode, and the operation's gas.
abstract contract HashMeasureBase is HashBase {
    bytes32 constant USER_OP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");
    bytes32 constant SEED = keccak256("eth-blind-gas: phase 7 gas key");

    function trial(HashTicket memory t, address s, uint256 sk, uint128 pmVgl)
        internal
        returns (bool ok, uint256 actualGas)
    {
        uint256 snap = vm.snapshotState();
        PackedUserOperation[] memory ops = op(t, s, sk, pmVgl);
        vm.recordLogs();
        vm.prank(bundler, bundler);
        try ep.handleOps(ops, beneficiary) {
            ok = true;
        } catch {}
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == USER_OP_EVENT) {
                (,,, actualGas) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            }
        }
        vm.revertToState(snap);
    }

    function least(HashTicket memory t, address s, uint256 sk) internal returns (uint256 lo) {
        lo = 20_000;
        // Above about 670,000 the cost bound passes D and the payer refuses.
        uint256 hi = 600_000;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            (bool ok,) = trial(t, s, sk, uint128(mid));
            if (ok) hi = mid;
            else lo = mid + 1;
        }
    }

    function zeros(bytes memory b) internal pure returns (uint256 z) {
        for (uint256 i = 0; i < b.length; i++) {
            if (b[i] == 0) z++;
        }
    }

    function row(string memory set) internal returns (string memory) {
        HashTicketPaymaster pm = payer(set, SEED);
        HashTicket memory t = signedTicket(pm, set, SEED, set);
        (bool ok, uint256 checkGas) = check.verifyGas(pm.pk(), t.m, t.sigma);
        assertTrue(ok, set);
        (address s, uint256 sk) = account(string.concat("measure ", set));
        uint256 lo = least(t, s, sk);
        (bool whole, uint256 actualGas) = trial(t, s, sk, uint128(lo));
        assertTrue(whole, set);
        bytes memory data = pmd(t, new bytes(65), uint128(lo));
        string memory o = set;
        vm.serializeUint(o, "sigma_bytes", t.sigma.length);
        vm.serializeUint(o, "pay_bytes", t.pay.length);
        vm.serializeUint(o, "paymaster_and_data_bytes", data.length);
        vm.serializeUint(o, "paymaster_and_data_zero_bytes", zeros(data));
        vm.serializeUint(o, "check_execution_gas", checkGas);
        vm.serializeUint(o, "validation_least_limit_key_mode", lo);
        return vm.serializeUint(o, "operation_actual_gas_tight_limit", actualGas);
    }
}

/// Phase 7's six sets.
contract HashMeasureTest is HashMeasureBase {
    function test_gas_sets() public {
        string[6] memory sets = ["q8-k32-a12", "q8-k16-a16", "q10-k32-a14", "q10-k16-a18", "q12-k32-a16", "q12-k16-a20"];
        string memory all;
        for (uint256 i = 0; i < sets.length; i++) {
            all = vm.serializeString("sets", sets[i], row(sets[i]));
        }
        vm.writeJson(all, "../target/phase-7/gas.json");
    }
}

/// Phase 8's three sets with k = 31, for Sylvanite's batch suite.
contract HashK31MeasureTest is HashMeasureBase {
    function test_gas_sets_k31() public {
        string[3] memory sets = ["q8-k31-a13", "q10-k31-a15", "q12-k31-a17"];
        string memory all;
        for (uint256 i = 0; i < sets.length; i++) {
            all = vm.serializeString("sets", sets[i], row(sets[i]));
        }
        vm.writeJson(all, "../target/phase-8/gas.json");
    }
}
