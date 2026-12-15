// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Vm} from "forge-std/Test.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {Base} from "./utils/Base.sol";
import {TicketPaymaster} from "../src/TicketPaymaster.sol";

/// A key's life on the ERC-4337 route: register, deploy the payer, buy,
/// answer, refill, spend in both modes, and the credit of what is left of D.
contract LifecycleTest is Base {
    bytes32 constant USER_OP_EVENT =
        keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)");

    function test_payerAddressFollowsFromChi() public view {
        assertEq(address(pm), issuer.payerAddress(chi, issuer.ROUTE_4337()));
        assertEq(pm.CHI(), chi);
        assertEq(pm.DENOMINATION(), D);
        assertEq(pm.VALID_AFTER(), start - 1);
        assertEq(pm.VALID_UNTIL(), end + issuer.GRACE());
        assertEq(pm.pk(), pk);
        assertEq(pm.owner(), address(issuer));
        IEntryPoint.DepositInfo memory info = ep.getDepositInfo(address(pm));
        assertTrue(info.staked);
        assertEq(info.stake, STAKE);
        assertEq(info.unstakeDelaySec, issuer.UNSTAKE_DELAY());
    }

    function test_keyMode() public {
        Ticket memory t = keyTicket(0);
        (,,,,, uint256 bond, uint256 pot, uint256 issued,) = issuer.keyOf(chi);
        assertEq(bond, BOND);
        assertEq(pot, D);
        assertEq(issued, 1);
        assertEq(issuer.feesOf(chi), F);
        assertEq(issuer.topUp(address(pm)), D);
        assertEq(ep.balanceOf(address(pm)), D);

        (address sender, uint256 key) = account("stealth, key mode");
        (PackedUserOperation memory op, bytes32 hash) = makeOp(sender, key, t, noop(sender), defaultGas());
        vm.recordLogs();
        handle(op);
        (bool success, uint256 actualGasCost) = userOpResult(hash);
        assertTrue(success);
        assertTrue(pm.spent(t.kappa));
        assertEq(pm.redeemed(), 1);
        uint256 drawn = D - ep.balanceOf(address(pm));
        assertLe(drawn, D, "a ticket draws at most D");
        assertGt(ep.balanceOf(sender), 0, "the sender is credited");
        assertEq(drawn, actualGasCost + ep.balanceOf(sender));
        assertEq(sender.balance, 0, "the sender never held ether");
    }

    function test_slotMode() public {
        (address sender, uint256 key) = account("stealth, slot mode");
        uint256 nonce = ep.getNonce(sender, 0);
        Ticket memory t = slotTicket(0, sender, nonce);
        issuer.topUp(address(pm));
        (PackedUserOperation memory op, bytes32 hash) = makeOp(sender, key, t, noop(sender), defaultGas());
        vm.recordLogs();
        handle(op);
        (bool success,) = userOpResult(hash);
        assertTrue(success);
        assertFalse(pm.spent(t.kappa), "slot mode records no kappa");
        assertEq(pm.redeemed(), 1);
        assertEq(ep.getNonce(sender, 0), nonce + 1);
    }

    /// With a postOp limit close to what postOp uses, the EntryPoint's own gas
    /// after postOp is what h must cover: the ticket still draws at most D.
    function test_tightPostOpLimitDrawsAtMostD() public {
        Ticket memory t = keyTicket(0);
        keyTicket(1); // so that the deposit does not cap the credit
        issuer.topUp(address(pm));
        (address sender, uint256 key) = account("stealth, tight postOp limit");
        Gas memory g = defaultGas();
        g.pmPogl = 45_500;
        (PackedUserOperation memory op, bytes32 hash) = makeOp(sender, key, t, noop(sender), g);
        uint256 before = ep.balanceOf(address(pm));
        vm.recordLogs();
        handle(op);
        (bool success,) = userOpResult(hash);
        assertTrue(success);
        assertGt(ep.balanceOf(sender), 0, "postOp completed and credited");
        assertLe(before - ep.balanceOf(address(pm)), D);
    }

    /// The credit pays the account's next operation, with no ticket.
    function test_creditPaysTheNextOperation() public {
        Ticket memory t = keyTicket(0);
        issuer.topUp(address(pm));
        (address sender, uint256 key) = account("stealth, second operation");
        (PackedUserOperation memory op,) = makeOp(sender, key, t, noop(sender), defaultGas());
        handle(op);
        uint256 credit = ep.balanceOf(sender);

        PackedUserOperation memory next;
        next.sender = sender;
        next.nonce = ep.getNonce(sender, 0);
        next.callData = noop(sender);
        next.accountGasLimits = bytes32((uint256(VGL) << 128) | CGL);
        next.preVerificationGas = PVG;
        next.gasFees = bytes32((uint256(PRIORITY) << 128) | MAX_FEE);
        bytes32 hash = ep.getUserOpHash(next);
        next.signature = sign(key, hash);
        vm.recordLogs();
        handle(next);
        (bool success, uint256 cost) = userOpResult(hash);
        assertTrue(success);
        assertEq(ep.balanceOf(sender), credit - cost);
    }

    /// The operation's call reverts: the ticket is still spent, and the credit
    /// is still made.
    function test_revertingCallStillSpendsAndCredits() public {
        Ticket memory t = keyTicket(0);
        issuer.topUp(address(pm));
        (address sender, uint256 key) = account("stealth, reverting call");
        bytes memory bad = abi.encodeWithSignature(
            "execute(address,uint256,bytes)", address(issuer), 0, abi.encodeWithSignature("doesNotExist()")
        );
        (PackedUserOperation memory op, bytes32 hash) = makeOp(sender, key, t, bad, defaultGas());
        vm.recordLogs();
        handle(op);
        (bool success,) = userOpResult(hash);
        assertFalse(success);
        assertTrue(pm.spent(t.kappa));
        assertGt(ep.balanceOf(sender), 0);
    }

    /// An EIP-7702 operation that names its delegate with the 0x7702 marker,
    /// so the userOpHash, and kappa's binding, cover the delegate.
    function test_eip7702Marker() public {
        Ticket memory t = keyTicket(0);
        issuer.topUp(address(pm));
        (address sender, uint256 key) = account("stealth, marker");
        PackedUserOperation memory op;
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.initCode = hex"7702";
        op.callData = noop(sender);
        op.accountGasLimits = bytes32((uint256(VGL) << 128) | CGL);
        op.preVerificationGas = PVG;
        op.gasFees = bytes32((uint256(PRIORITY) << 128) | MAX_FEE);
        op.paymasterAndData = paymasterAndData(address(pm), t.pay, new bytes(65), PM_VGL, PM_POGL);
        bytes32 hash = ep.getUserOpHash(op);
        op.paymasterAndData = paymasterAndData(address(pm), t.pay, bind(t.kappaSecret, hash), PM_VGL, PM_POGL);
        op.signature = sign(key, hash);
        vm.recordLogs();
        handle(op);
        (bool success,) = userOpResult(hash);
        assertTrue(success);
    }

    function userOpResult(bytes32 hash) internal returns (bool success, uint256 actualGasCost) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == USER_OP_EVENT && logs[i].topics[1] == hash) {
                (, success, actualGasCost,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                return (success, actualGasCost);
            }
        }
        revert("no UserOperationEvent");
    }
}
