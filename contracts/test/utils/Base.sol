// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {Tool} from "./Tool.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Simple7702Account} from "account-abstraction/accounts/Simple7702Account.sol";
import {TicketIssuer} from "../../src/TicketIssuer.sol";
import {TicketPaymaster} from "../../src/TicketPaymaster.sol";

/// A fresh EntryPoint v0.9.0, an issuer, one key from a three-of-four
/// committee and its ERC-4337 payer. The committee and the wallet are
/// `target/release/ticket-tool`, called through FFI (Tool).
abstract contract Base is Test, Tool {
    uint256 internal constant D = 0.01 ether;
    uint256 internal constant F = 0.0001 ether;
    uint256 internal constant BURN = 0.05 ether;
    uint256 internal constant BOND = 1 ether;
    uint64 internal constant EXPIRY = 50;
    uint256 internal constant K = 4;
    uint256 internal constant STAKE = 1 ether;
    bytes8 internal constant MAGIC = 0x22e325a297439656;

    uint128 internal constant VGL = 100_000;
    uint128 internal constant CGL = 100_000;
    uint128 internal constant PM_VGL = 300_000;
    uint128 internal constant PM_POGL = 80_000;
    uint256 internal constant PVG = 50_000;
    uint128 internal constant PRIORITY = 1 gwei;
    uint128 internal constant MAX_FEE = 10 gwei;

    EntryPoint internal ep;
    TicketIssuer internal issuer;
    TicketPaymaster internal pm;
    Simple7702Account internal delegate;
    bytes internal pk;
    uint64 internal start;
    uint64 internal end;
    address internal bundler = makeAddr("bundler");
    address payable internal beneficiary = payable(makeAddr("beneficiary"));
    address internal buyer = makeAddr("buyer");
    address internal registrant = makeAddr("registrant");

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        vm.fee(1 gwei);
        start = uint64(block.timestamp);
        end = start + 30 days;
        ep = new EntryPoint();
        issuer = new TicketIssuer(ep, type(TicketPaymaster).creationCode, "", K, K);
        pk = keygen();
        vm.deal(registrant, 100 ether);
        vm.prank(registrant);
        chi = issuer.register{value: BOND}(1, pk, start, end, D, F, EXPIRY, BURN);
        pm = TicketPaymaster(payable(issuer.deployPayer{value: STAKE}(chi, issuer.ROUTE_4337())));
        delegate = new Simple7702Account(ep);
        vm.deal(buyer, 100 ether);
    }

    // ------------------------------------------------------------------
    // Buying
    // ------------------------------------------------------------------

    function buy(Ticket memory t) internal {
        vm.prank(buyer);
        t.id = issuer.buy{value: D + F}(chi, t.req);
    }

    function settle(Ticket memory t) internal {
        t.resp = respond(t.req, QUORUM);
        uint256[] memory ids = new uint256[](1);
        bytes[] memory reqs = new bytes[](1);
        bytes[] memory resps = new bytes[](1);
        (ids[0], reqs[0], resps[0]) = (t.id, t.req, t.resp);
        assertEq(issuer.answer(chi, ids, reqs, resps), 1);
        finish(t);
    }

    /// A key-mode ticket at the ERC-4337 payer, bought and settled.
    function keyTicket(uint64 index) internal returns (Ticket memory t) {
        t = request(address(pm), 1, index, address(0), 0);
        buy(t);
        settle(t);
    }

    /// A slot-mode ticket for (sender, nonce), bought and settled.
    function slotTicket(uint64 index, address sender, uint256 nonce) internal returns (Ticket memory t) {
        t = request(address(pm), 2, index, sender, nonce);
        buy(t);
        settle(t);
    }

    // ------------------------------------------------------------------
    // Accounts and operations
    // ------------------------------------------------------------------

    /// A plain account turned into the reference EIP-7702 account.
    function account(string memory name) internal returns (address sender, uint256 key) {
        (sender, key) = makeAddrAndKey(name);
        vm.signAndAttachDelegation(address(delegate), key);
    }

    function paymasterAndData(address payer, bytes memory pay, bytes memory sig, uint128 pmVgl, uint128 pmPogl)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(payer, pmVgl, pmPogl, pay, sig, uint16(sig.length), MAGIC);
    }

    struct Gas {
        uint128 vgl;
        uint128 cgl;
        uint128 pmVgl;
        uint128 pmPogl;
        uint256 pvg;
        uint128 priority;
        uint128 maxFee;
    }

    function defaultGas() internal pure returns (Gas memory) {
        return Gas(VGL, CGL, PM_VGL, PM_POGL, PVG, PRIORITY, MAX_FEE);
    }

    /// An operation from `sender` carrying ticket `t`, signed by kappa and by
    /// the account. kappa signs the userOpHash computed with a placeholder
    /// signature in place: neither its bytes nor its length enter the hash.
    function makeOp(address sender, uint256 senderKey, Ticket memory t, bytes memory callData, Gas memory g)
        internal
        returns (PackedUserOperation memory op, bytes32 hash)
    {
        op.sender = sender;
        op.nonce = t.mode == 2 ? t.nonce : ep.getNonce(sender, 0);
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(g.vgl) << 128) | g.cgl);
        op.preVerificationGas = g.pvg;
        op.gasFees = bytes32((uint256(g.priority) << 128) | g.maxFee);
        op.paymasterAndData = paymasterAndData(t.payer, t.pay, new bytes(65), g.pmVgl, g.pmPogl);
        hash = ep.getUserOpHash(op);
        op.paymasterAndData = paymasterAndData(t.payer, t.pay, bind(t.kappaSecret, hash), g.pmVgl, g.pmPogl);
        assertEq(ep.getUserOpHash(op), hash);
        op.signature = sign(senderKey, hash);
    }

    function sign(uint256 key, bytes32 hash) internal pure returns (bytes memory sig) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        sig = abi.encodePacked(r, s, v);
    }

    function handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
    }

    /// handleOps, expecting it to revert with `reason`.
    function handleRevert(PackedUserOperation memory op, bytes memory reason) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.expectRevert(reason);
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
    }

    function failedOpWithRevert(string memory aa, bytes memory inner) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, aa, inner);
    }

    function failedOp(string memory aa) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, aa);
    }

    /// A call that moves nothing: the account calls itself with no data.
    function noop(address sender) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("execute(address,uint256,bytes)", sender, 0, "");
    }

    function maxCost(Gas memory g) internal pure returns (uint256) {
        return (uint256(g.vgl) + g.cgl + g.pmVgl + g.pmPogl + g.pvg) * g.maxFee;
    }
}
