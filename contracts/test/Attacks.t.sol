// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {Base} from "./utils/Base.sol";
import {TicketIssuer} from "../src/TicketIssuer.sol";
import {TicketPaymaster} from "../src/TicketPaymaster.sol";
import {Bls12381} from "../src/Bls12381.sol";
import {Binding} from "../src/Binding.sol";

/// Each attack of docs/spec/08-threats.md that applies to the contracts,
/// refused for its stated reason.
contract AttacksTest is Base {
    // ------------------------------------------------------------------
    // Spending: forged, copied, doubled, misdirected
    // ------------------------------------------------------------------

    function funded() internal returns (Ticket memory t) {
        t = keyTicket(0);
        issuer.topUp(address(pm));
    }

    /// A ticket that is not the key's signature on its message.
    function test_forgedTicket() public {
        Ticket memory t = funded();
        (address sender, uint256 key) = account("forger");
        // The blinded request in place of the ticket.
        t.pay = abi.encodePacked(t.mode, t.kappa, t.rho, t.req);
        (PackedUserOperation memory op,) = makeOp(sender, key, t, noop(sender), defaultGas());
        handleRevert(
            op, failedOpWithRevert("AA33 reverted", abi.encodeWithSelector(TicketPaymaster.TicketInvalid.selector))
        );
    }

    /// Someone who sees a pending operation copies its ticket and kappa's
    /// signature onto an operation of its own: another sender, other call
    /// data, a higher priority fee. kappa did not sign it.
    function test_copiedTicket() public {
        Ticket memory t = funded();
        (address victim, uint256 victimKey) = account("victim");
        (PackedUserOperation memory original,) = makeOp(victim, victimKey, t, noop(victim), defaultGas());
        bytes memory carried = original.paymasterAndData;

        (address thief, uint256 thiefKey) = account("thief");
        PackedUserOperation memory copy = clone(original);
        copy.sender = thief;
        copy.nonce = ep.getNonce(thief, 0);
        copy.callData = noop(thief);
        copy.paymasterAndData = carried;
        copy.signature = sign(thiefKey, ep.getUserOpHash(copy));
        handleRevert(copy, failedOp("AA34 signature error"));

        // The victim's own operation with a higher priority fee: the account
        // re-signs, kappa's signature is carried unchanged.
        PackedUserOperation memory bumped = clone(original);
        bumped.gasFees = bytes32((uint256(PRIORITY + 1) << 128) | MAX_FEE);
        bumped.signature = sign(victimKey, ep.getUserOpHash(bumped));
        handleRevert(bumped, failedOp("AA34 signature error"));

        // The original still goes through.
        handle(original);
        assertTrue(pm.spent(t.kappa));
    }

    function clone(PackedUserOperation memory o) internal pure returns (PackedUserOperation memory c) {
        c = PackedUserOperation(
            o.sender,
            o.nonce,
            o.initCode,
            o.callData,
            o.accountGasLimits,
            o.preVerificationGas,
            o.gasFees,
            o.paymasterAndData,
            o.signature
        );
    }

    /// The holder of a key-mode ticket spends it twice, from two senders.
    function test_doubleSpendKeyMode() public {
        Ticket memory t = keyTicket(0);
        Ticket memory spare = keyTicket(1);
        spare;
        issuer.topUp(address(pm));
        (address a, uint256 ak) = account("first sender");
        (address b2, uint256 bk) = account("second sender");
        (PackedUserOperation memory first,) = makeOp(a, ak, t, noop(a), defaultGas());
        (PackedUserOperation memory second,) = makeOp(b2, bk, t, noop(b2), defaultGas());

        // Both in one bundle: the second fails validation.
        PackedUserOperation[] memory both = new PackedUserOperation[](2);
        (both[0], both[1]) = (first, second);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                1,
                "AA33 reverted",
                abi.encodeWithSelector(TicketPaymaster.TicketSpent.selector, t.kappa)
            )
        );
        vm.prank(bundler, bundler);
        ep.handleOps(both, beneficiary);

        // One after the other.
        handle(first);
        handleRevert(
            second,
            failedOpWithRevert("AA33 reverted", abi.encodeWithSelector(TicketPaymaster.TicketSpent.selector, t.kappa))
        );
        assertEq(pm.redeemed(), 1);
    }

    /// A slot-mode ticket is consumed with its slot: a second operation at
    /// that nonce is refused by the EntryPoint, and another sender cannot use
    /// it at all.
    function test_slotModeOnce() public {
        (address sender, uint256 key) = account("slot sender");
        uint256 nonce = ep.getNonce(sender, 0);
        Ticket memory t = slotTicket(0, sender, nonce);
        Ticket memory more = keyTicket(1);
        more;
        issuer.topUp(address(pm));

        (address other, uint256 otherKey) = account("another sender");
        Ticket memory moved = t;
        moved.nonce = ep.getNonce(other, 0);
        (PackedUserOperation memory elsewhere,) = makeOp(other, otherKey, moved, noop(other), defaultGas());
        handleRevert(
            elsewhere,
            failedOpWithRevert("AA33 reverted", abi.encodeWithSelector(TicketPaymaster.TicketInvalid.selector))
        );

        (PackedUserOperation memory op,) = makeOp(sender, key, t, noop(sender), defaultGas());
        handle(op);
        (PackedUserOperation memory again,) = makeOp(sender, key, t, noop(sender), defaultGas());
        handleRevert(again, failedOp("AA25 invalid account nonce"));
    }

    /// A ticket names its payer: the same ticket at another key's payer, or
    /// at another payer of the same key, does not verify.
    function test_otherPayer() public {
        Ticket memory t = funded();
        // A second key, from another registrant, with its own payer.
        address other = makeAddr("other registrant");
        vm.deal(other, 10 ether);
        vm.prank(other);
        bytes32 chi2 = issuer.register{value: BOND}(1, pk, start, end + 1, D, F, EXPIRY, BURN);
        TicketPaymaster pm2 = TicketPaymaster(payable(issuer.deployPayer{value: STAKE}(chi2, 1)));
        vm.deal(address(this), 1 ether);
        ep.depositTo{value: 1 ether}(address(pm2));
        (address sender, uint256 key) = account("misdirected");
        t.payer = address(pm2);
        (PackedUserOperation memory op,) = makeOp(sender, key, t, noop(sender), defaultGas());
        handleRevert(
            op, failedOpWithRevert("AA33 reverted", abi.encodeWithSelector(TicketPaymaster.TicketInvalid.selector))
        );
    }

    /// An operation that could cost more than D.
    function test_costAboveDenomination() public {
        Ticket memory t = funded();
        (address sender, uint256 key) = account("expensive");
        Gas memory g = defaultGas();
        g.cgl = 500_000; // (100k + 500k + 300k + 80k + 50k) * 10 gwei > D
        uint256 cost = maxCost(g);
        assertGt(cost, D);
        vm.deal(address(this), 1 ether);
        ep.depositTo{value: 1 ether}(address(pm));
        (PackedUserOperation memory op,) = makeOp(sender, key, t, noop(sender), g);
        handleRevert(
            op,
            failedOpWithRevert(
                "AA33 reverted", abi.encodeWithSelector(TicketPaymaster.CostAboveDenomination.selector, cost, D)
            )
        );
    }

    /// Outside the key's spending window, start to end + G.
    function test_spendingWindow() public {
        Ticket memory t = funded();
        (address sender, uint256 key) = account("late");
        (PackedUserOperation memory op,) = makeOp(sender, key, t, noop(sender), defaultGas());
        vm.warp(uint256(end) + issuer.GRACE() + 1);
        handleRevert(op, failedOp("AA32 paymaster expired or not due"));
        vm.warp(uint256(end) + issuer.GRACE());
        handle(op);
    }

    /// kappa's signature malformed: refused with its code.
    function test_malformedBinding() public {
        Ticket memory t = funded();
        (address sender, uint256 key) = account("malformed");
        (PackedUserOperation memory op, bytes32 hash) = makeOp(sender, key, t, noop(sender), defaultGas());
        bytes memory sig = bind(t.kappaSecret, hash);
        // The high-s twin of a valid signature: s' = n - s, v flipped.
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        bytes32 r;
        bytes32 s;
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
        }
        uint8 v = uint8(sig[64]) == 27 ? 28 : 27;
        op.paymasterAndData =
            paymasterAndData(address(pm), t.pay, abi.encodePacked(r, bytes32(n - uint256(s)), v), PM_VGL, PM_POGL);
        op.signature = sign(key, ep.getUserOpHash(op));
        handleRevert(
            op,
            failedOpWithRevert(
                "AA33 reverted", abi.encodeWithSelector(TicketPaymaster.TicketUnbound.selector, Binding.HIGH_S)
            )
        );
    }

    // ------------------------------------------------------------------
    // Buying: more tickets than paid, money moved without an answer
    // ------------------------------------------------------------------

    function one(uint256 id, bytes memory req, bytes memory resp)
        internal
        pure
        returns (uint256[] memory ids, bytes[] memory reqs, bytes[] memory resps)
    {
        ids = new uint256[](1);
        reqs = new bytes[](1);
        resps = new bytes[](1);
        (ids[0], reqs[0], resps[0]) = (id, req, resp);
    }

    /// One purchase settles once, whoever answers and however often.
    function test_answerTwice() public {
        Ticket memory t = request(address(pm), 1, 0, address(0), 0);
        buy(t);
        bytes memory resp = respond(t.req, "0,1,2");
        (uint256[] memory ids, bytes[] memory reqs, bytes[] memory resps) = one(t.id, t.req, resp);
        assertEq(issuer.answer(chi, ids, reqs, resps), 1);
        // Another quorum's answer to the same request.
        resps[0] = respond(t.req, "1,2,3");
        assertEq(resps[0], resp, "every quorum gives the same answer");
        assertEq(issuer.answer(chi, ids, reqs, resps), 0);
        (,,,,,, uint256 pot, uint256 issued,) = issuer.keyOf(chi);
        assertEq(pot, D);
        assertEq(issued, 1);
    }

    /// A wrong answer moves no money: the request stays open, and once B
    /// blocks pass the buyer gets back exactly D + f and the bond loses b.
    function test_wrongAnswerThenExpiry() public {
        Ticket memory t = request(address(pm), 1, 0, address(0), 0);
        buy(t);
        Ticket memory other = request(address(pm), 1, 1, address(0), 0);
        bytes[3] memory wrong = [partialAnswer(0, t.req), respond(other.req, QUORUM), t.req];
        for (uint256 i = 0; i < 3; i++) {
            (uint256[] memory ids, bytes[] memory reqs, bytes[] memory resps) = one(t.id, t.req, wrong[i]);
            vm.expectEmit(address(issuer));
            emit TicketIssuer.AnswerRefused(t.id, chi);
            assertEq(issuer.answer(chi, ids, reqs, resps), 0);
        }
        (,,,,, uint256 bond, uint256 pot, uint256 issued,) = issuer.keyOf(chi);
        assertEq(pot, 0);
        assertEq(issued, 0);

        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.TooEarly.selector, t.id, block.number + EXPIRY));
        issuer.expire(t.id);
        vm.roll(block.number + EXPIRY + 1);
        uint256 before = buyer.balance;
        uint256 burnedBefore = address(0).balance;
        issuer.expire(t.id);
        assertEq(buyer.balance, before + D + F);
        assertEq(address(0).balance, burnedBefore + BURN);
        (,,,,, uint256 bondAfter,,,) = issuer.keyOf(chi);
        assertEq(bondAfter, bond - BURN);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.NotOpen.selector, t.id));
        issuer.expire(t.id);
    }

    /// A key whose bond is spent sells no more.
    function test_unbondedKeySellsNothing() public {
        uint256 rounds = BOND / BURN;
        for (uint256 i = 0; i < rounds; i++) {
            vm.prank(buyer);
            uint256 id = issuer.buy{value: D + F}(chi, request(address(pm), 1, uint64(i), address(0), 0).req);
            vm.roll(block.number + EXPIRY + 1);
            issuer.expire(id);
        }
        bytes memory req = request(address(pm), 1, 99, address(0), 0).req;
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.KeyUnbonded.selector, chi));
        issuer.buy{value: D + F}(chi, req);
    }

    /// A batch with bad answers in it: the good ones settle, found by halving.
    function test_mixedBatch() public {
        uint256 k = 6;
        uint256[] memory ids = new uint256[](k);
        bytes[] memory reqs = new bytes[](k);
        bytes[] memory resps = new bytes[](k);
        for (uint256 i = 0; i < k; i++) {
            Ticket memory t = request(address(pm), 1, uint64(i), address(0), 0);
            buy(t);
            (ids[i], reqs[i], resps[i]) = (t.id, t.req, respond(t.req, QUORUM));
        }
        // Swap two answers, which an unweighted sum would accept, and put the
        // point at infinity in a third.
        (resps[1], resps[4]) = (resps[4], resps[1]);
        resps[5] = new bytes(128);
        assertEq(issuer.answer(chi, ids, reqs, resps), 3);
        (,,,,,, uint256 pot, uint256 issued,) = issuer.keyOf(chi);
        assertEq(pot, 3 * D);
        assertEq(issued, 3);
        (,,, uint8 s1,) = issuer.requests(ids[1]);
        (,,, uint8 s0,) = issuer.requests(ids[0]);
        assertEq(s1, 1, "still open");
        assertEq(s0, 2, "answered");
    }

    function test_buyRefusals() public {
        Ticket memory t = request(address(pm), 1, 0, address(0), 0);
        vm.startPrank(buyer);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.WrongPayment.selector, D, D + F));
        issuer.buy{value: D}(chi, t.req);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.BadRequest.selector, Bls12381.INFINITY));
        issuer.buy{value: D + F}(chi, new bytes(128));
        string memory j = vm.readFile("../vectors/points.json");
        bytes memory outside = vm.parseJsonBytes(j, ".g1[9].bytes");
        assertEq(vm.parseJsonString(j, ".g1[9].error"), "not_in_subgroup");
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.BadRequest.selector, Bls12381.NOT_IN_SUBGROUP));
        issuer.buy{value: D + F}(chi, outside);
        vm.warp(uint256(end) + 1);
        vm.expectRevert(TicketIssuer.OutsideWindow.selector);
        issuer.buy{value: D + F}(chi, t.req);
        vm.stopPrank();
    }

    function test_registerRefusals() public {
        string memory j = vm.readFile("../vectors/tickets.json");
        address r = makeAddr("another registrant");
        vm.deal(r, 10 ether);
        vm.startPrank(r);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.BadKey.selector, Bls12381.INFINITY));
        issuer.register{value: BOND}(1, new bytes(256), start, end, D, F, EXPIRY, BURN);
        bytes memory outside = vm.parseJsonBytes(j, ".verify_refuse[8].pk");
        assertEq(vm.parseJsonString(j, ".verify_refuse[8].error"), "not_in_subgroup");
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.BadKey.selector, Bls12381.NOT_IN_SUBGROUP));
        issuer.register{value: BOND}(1, outside, start, end, D, F, EXPIRY, BURN);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.UnknownScheme.selector, 2));
        issuer.register{value: BOND}(2, pk, start, end, D, F, EXPIRY, BURN);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.BondTooSmall.selector, BURN - 1, BURN));
        issuer.register{value: BURN - 1}(1, pk, start, end, D, F, EXPIRY, BURN);
        vm.stopPrank();
        // The registrant of the key already registered: an overlapping window
        // under the same scheme and D splits the crowd.
        vm.prank(registrant);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.Overlap.selector, chi));
        issuer.register{value: BOND}(1, pk, end - 1, end + 10 days, D, F, EXPIRY, BURN);
        // A window that only touches it is allowed.
        vm.prank(registrant);
        issuer.register{value: BOND}(1, pk, end, end + 10 days, D, F, EXPIRY, BURN);
    }

    // ------------------------------------------------------------------
    // Escrow: caps, refills, the breaker
    // ------------------------------------------------------------------

    function test_refillCapsAndCadence() public {
        for (uint256 i = 0; i < 6; i++) {
            keyTicket(uint64(i));
        }
        assertEq(issuer.topUp(address(pm)), K * D);
        assertEq(ep.balanceOf(address(pm)), K * D);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.OncePerBlock.selector, address(pm)));
        issuer.topUp(address(pm));
        vm.roll(block.number + 1);
        assertEq(issuer.topUp(address(pm)), 0, "already at K * D");
        (,,,,,, uint256 pot,,) = issuer.keyOf(chi);
        assertEq(pot, 2 * D);
        vm.warp(uint256(end) + issuer.GRACE() + 1);
        vm.roll(block.number + 1);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.TopUpClosed.selector, address(pm)));
        issuer.topUp(address(pm));
    }

    function test_onlyTheRegistrant() public {
        vm.expectRevert(TicketIssuer.NotRegistrant.selector);
        issuer.withdrawFees(chi);
        vm.expectRevert(TicketIssuer.NotRegistrant.selector);
        issuer.declareCompromised(chi);
        keyTicket(0);
        uint256 before = registrant.balance;
        vm.prank(registrant);
        issuer.withdrawFees(chi);
        assertEq(registrant.balance, before + F);
        // The pot is never withdrawn: there is no call for it.
        vm.prank(registrant);
        issuer.declareCompromised(chi);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.KeyStopped.selector, chi));
        issuer.topUp(address(pm));
    }

    /// A ticket the committee signed without a purchase: what the issuers, or
    /// whoever holds their key, can mint for themselves.
    function minted(uint64 index) internal returns (Ticket memory t) {
        t = request(address(pm), 1, index, address(0), 0);
        t.resp = respond(t.req, QUORUM);
        finish(t);
    }

    /// The breaker as first specified trips when the payers have redeemed
    /// more than the key issued. On this route each forged ticket draws close
    /// to D, the credit included, and the pot holds D per issued ticket. So
    /// forged spends drain the pot, K * D per refill, and the count passes
    /// what was issued only once the pot is gone: the honest holders' spends
    /// are refused by the EntryPoint for want of deposit before they are
    /// counted. The loss is the pot, not K * D.
    function test_forgeryDrainsThePotBeforeTheCountTrips() public {
        uint256 bought = 8;
        Ticket[] memory honest = new Ticket[](bought);
        for (uint256 i = 0; i < bought; i++) {
            honest[i] = keyTicket(uint64(i));
        }
        uint256 forged;
        bool tripped;
        for (uint64 round = 0; round < 8 && !tripped; round++) {
            vm.roll(block.number + 1);
            (,,,,,, uint256 potBefore,,) = issuer.keyOf(chi);
            issuer.topUp(address(pm));
            (,,,,,,,, tripped) = issuer.keyOf(chi);
            if (tripped) {
                assertEq(potBefore, 0, "the count trips only once the pot is gone");
                break;
            }
            // Spend forged tickets until the payer cannot cover another.
            while (ep.balanceOf(address(pm)) >= maxCost(defaultGas())) {
                Ticket memory f = minted(uint64(1000 + forged));
                (address s, uint256 sk) = account(string.concat("forger ", vm.toString(forged)));
                (PackedUserOperation memory op,) = makeOp(s, sk, f, noop(s), defaultGas());
                handle(op);
                forged++;
            }
        }
        assertTrue(tripped);
        assertGe(forged, bought, "the forger spent as many tickets as were bought");
        assertGt(bought * D, K * D);

        // An honest holder's spend is refused before the payer counts it.
        (address h0, uint256 hk) = account("honest holder");
        (PackedUserOperation memory hop,) = makeOp(h0, hk, honest[0], noop(h0), defaultGas());
        handleRevert(hop, failedOp("AA31 paymaster deposit too low"));
        emit log_named_uint("forged tickets spent", forged);
        emit log_named_uint("tickets bought", bought);
        emit log_named_uint("redeemed at the trip", pm.redeemed());
    }

    /// The evidence-based trip: an honest holder shows tickets that verify
    /// and are unspent, more than issued less redeemed. The breaker trips,
    /// the bond burns, and no further purchase or refill goes through.
    function test_forgeryProvenByUnspentTickets() public {
        Ticket memory h0 = keyTicket(0);
        Ticket memory h1 = keyTicket(1);
        issuer.topUp(address(pm));
        Ticket memory f = minted(500);
        (address s, uint256 sk) = account("forger");
        (PackedUserOperation memory op,) = makeOp(s, sk, f, noop(s), defaultGas());
        handle(op);
        assertEq(pm.redeemed(), 1);

        // Two unspent tickets and one redemption: three tickets for two
        // issued. One unspent ticket is not enough evidence.
        bytes[] memory pays = new bytes[](1);
        pays[0] = h0.pay;
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.NoForgery.selector, 1, 1, 2));
        issuer.proveForgery(address(pm), pays);
        pays = new bytes[](2);
        (pays[0], pays[1]) = h0.kappa < h1.kappa ? (h0.pay, h1.pay) : (h1.pay, h0.pay);
        bytes[] memory twice = new bytes[](2);
        (twice[0], twice[1]) = (pays[0], pays[0]);
        vm.expectRevert(TicketIssuer.NotDistinct.selector);
        issuer.proveForgery(address(pm), twice);
        bytes[] memory spentOne = new bytes[](2);
        (spentOne[0], spentOne[1]) = (pays[0], f.pay);
        vm.expectRevert();
        issuer.proveForgery(address(pm), spentOne);

        uint256 burnedBefore = address(0).balance;
        issuer.proveForgery(address(pm), pays);
        assertEq(address(0).balance, burnedBefore + BOND);
        (,,,,, uint256 bond,,, bool stopped) = issuer.keyOf(chi);
        assertTrue(stopped);
        assertEq(bond, 0);
        vm.roll(block.number + 1);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.KeyStopped.selector, chi));
        issuer.topUp(address(pm));
        bytes memory req = request(address(pm), 1, 7, address(0), 0).req;
        vm.prank(buyer);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.KeyStopped.selector, chi));
        issuer.buy{value: D + F}(chi, req);
    }

    /// The count-based breaker still trips where redemptions outnumber
    /// issuance, as when value reaches the payer from outside the pot.
    function test_countTripsWhenRedemptionsOutnumberIssuance() public {
        keyTicket(0);
        issuer.topUp(address(pm));
        vm.deal(address(this), 1 ether);
        ep.depositTo{value: 1 ether}(address(pm));
        for (uint64 i = 0; i < 2; i++) {
            Ticket memory f = minted(600 + i);
            (address s, uint256 sk) = account(string.concat("forger ", vm.toString(i)));
            (PackedUserOperation memory op,) = makeOp(s, sk, f, noop(s), defaultGas());
            handle(op);
        }
        vm.roll(block.number + 1);
        uint256 burnedBefore = address(0).balance;
        vm.expectEmit(address(issuer));
        emit TicketIssuer.Tripped(chi, 2, 1, BOND);
        assertEq(issuer.topUp(address(pm)), 0);
        assertEq(address(0).balance, burnedBefore + BOND, "the count's trip burns the bond");
        vm.roll(block.number + 1);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.KeyStopped.selector, chi));
        issuer.topUp(address(pm));
    }

    /// The bond returns to the registrant only after end + G and the hold,
    /// and only once no request is open; a tripped key's bond is gone.
    function test_bondReturnsAfterTheHold() public {
        keyTicket(0);
        Ticket memory open = request(address(pm), 1, 1, address(0), 0);
        buy(open);
        assertEq(issuer.openOf(chi), 1);
        uint256 until = end + issuer.GRACE() + issuer.BOND_HOLD();

        vm.prank(registrant);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.BondHeld.selector, until));
        issuer.withdrawBond(chi);
        vm.warp(until + 1);
        vm.prank(buyer);
        vm.expectRevert(TicketIssuer.NotRegistrant.selector);
        issuer.withdrawBond(chi);
        vm.prank(registrant);
        vm.expectRevert(abi.encodeWithSelector(TicketIssuer.RequestsOpen.selector, 1));
        issuer.withdrawBond(chi);

        vm.roll(block.number + EXPIRY + 1);
        issuer.expire(open.id);
        assertEq(issuer.openOf(chi), 0);
        uint256 before = registrant.balance;
        vm.expectEmit(address(issuer));
        emit TicketIssuer.BondWithdrawn(chi, BOND - BURN);
        vm.prank(registrant);
        issuer.withdrawBond(chi);
        assertEq(registrant.balance, before + BOND - BURN);
        (,,,,, uint256 bond,,,) = issuer.keyOf(chi);
        assertEq(bond, 0);
    }

    /// Declaring the key compromised does not save the bond from a forgery
    /// shown later.
    function test_compromiseDoesNotShieldAForgery() public {
        Ticket memory h = keyTicket(0);
        issuer.topUp(address(pm));
        Ticket memory f = minted(700);
        (address s, uint256 sk) = account("forger after compromise");
        (PackedUserOperation memory op,) = makeOp(s, sk, f, noop(s), defaultGas());
        handle(op);
        vm.prank(registrant);
        issuer.declareCompromised(chi);
        bytes[] memory pays = new bytes[](1);
        pays[0] = h.pay;
        uint256 burnedBefore = address(0).balance;
        issuer.proveForgery(address(pm), pays);
        assertEq(address(0).balance, burnedBefore + BOND);
        vm.warp(end + issuer.GRACE() + issuer.BOND_HOLD() + 1);
        uint256 before = registrant.balance;
        vm.prank(registrant);
        issuer.withdrawBond(chi);
        assertEq(registrant.balance, before, "nothing is left to return");
    }
}
