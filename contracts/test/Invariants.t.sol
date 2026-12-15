// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Base} from "./utils/Base.sol";
import {TicketIssuer} from "../src/TicketIssuer.sol";
import {TicketPaymaster} from "../src/TicketPaymaster.sol";

/// Random sequences of purchases, right and wrong answers, expiries, refills
/// and spends, over a pool of tickets the wallet and the committee made in
/// advance.
contract Handler is Test {
    EntryPoint public ep;
    TicketIssuer public issuer;
    TicketPaymaster public pm;
    bytes32 public chi;
    uint256 public immutable D;
    uint256 public immutable F;
    uint256 public immutable K;
    address public sender;
    uint256 public senderKey;
    address public buyer = makeAddr("invariant buyer");
    address public bundler = makeAddr("invariant bundler");

    Base.Ticket[] internal pool;
    uint256[] public openIds;
    mapping(uint256 => uint256) public ticketOf; // request id -> pool index
    mapping(uint256 => bool) public settledTicket; // pool index -> answered
    mapping(uint256 => bool) public spentTicket; // pool index -> spent

    // Ghosts.
    uint256 public openValue;
    uint256 public correctAnswers;
    uint256 public toppedUp;
    uint256 public maxAfterTopUp;
    uint256 public spends;
    uint256 public calls;

    constructor(
        EntryPoint ep_,
        TicketIssuer issuer_,
        TicketPaymaster pm_,
        bytes32 chi_,
        uint256 d,
        uint256 f,
        uint256 k
    ) {
        (ep, issuer, pm, chi, D, F, K) = (ep_, issuer_, pm_, chi_, d, f, k);
        vm.deal(buyer, 1000 ether);
    }

    function setSender(address s, uint256 key) external {
        (sender, senderKey) = (s, key);
    }

    function add(Base.Ticket memory t) external {
        pool.push(t);
    }

    function poolSize() external view returns (uint256) {
        return pool.length;
    }

    function buy(uint256 seed) external {
        calls++;
        uint256 i = seed % pool.length;
        vm.prank(buyer);
        uint256 id = issuer.buy{value: D + F}(chi, pool[i].req);
        ticketOf[id] = i;
        openIds.push(id);
        openValue += D + F;
    }

    /// Three answers in four are right.
    function answer(uint256 seed) external {
        calls++;
        bool right = seed % 4 != 0;
        seed /= 4;
        if (openIds.length == 0) return;
        uint256 slot = seed % openIds.length;
        uint256 id = openIds[slot];
        uint256 i = ticketOf[id];
        uint256[] memory ids = new uint256[](1);
        bytes[] memory reqs = new bytes[](1);
        bytes[] memory resps = new bytes[](1);
        // A wrong answer: another ticket's answer.
        (ids[0], reqs[0], resps[0]) = (id, pool[i].req, right ? pool[i].resp : pool[(i + 1) % pool.length].resp);
        uint256 settled = issuer.answer(chi, ids, reqs, resps);
        if (settled == 1) {
            correctAnswers++;
            openValue -= D + F;
            settledTicket[i] = true;
            _drop(slot);
        }
    }

    function expire(uint256 seed) external {
        calls++;
        if (openIds.length == 0) return;
        uint256 slot = seed % openIds.length;
        vm.roll(block.number + 51);
        issuer.expire(openIds[slot]);
        openValue -= D + F;
        _drop(slot);
    }

    function topUp() external {
        calls++;
        vm.roll(block.number + 1);
        uint256 amount = issuer.topUp(address(pm));
        toppedUp += amount;
        if (amount > 0) {
            uint256 held = ep.balanceOf(address(pm));
            if (held > maxAfterTopUp) maxAfterTopUp = held;
        }
    }

    function spend(uint256 seed) external {
        calls++;
        uint256 i = seed % pool.length;
        uint256 tries;
        while ((!settledTicket[i] || spentTicket[i]) && tries < pool.length) {
            i = (i + 1) % pool.length;
            tries++;
        }
        if (tries == pool.length) return;
        Base.Ticket memory t = pool[i];
        PackedUserOperation memory op;
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.callData = abi.encodeWithSignature("execute(address,uint256,bytes)", sender, 0, "");
        op.accountGasLimits = bytes32((uint256(100_000) << 128) | 100_000);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 10 gwei);
        op.paymasterAndData = _pmd(t.pay, new bytes(65));
        bytes32 hash = ep.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(uint256(t.kappaSecret), hash);
        op.paymasterAndData = _pmd(t.pay, abi.encodePacked(r, s, v));
        (v, r, s) = vm.sign(senderKey, hash);
        op.signature = abi.encodePacked(r, s, v);
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        try ep.handleOps(ops, payable(bundler)) {
            spentTicket[i] = true;
            spends++;
        } catch {}
    }

    function _pmd(bytes memory pay, bytes memory sig) internal view returns (bytes memory) {
        return abi.encodePacked(
            address(pm), uint128(300_000), uint128(80_000), pay, sig, uint16(65), bytes8(0x22e325a297439656)
        );
    }

    function _drop(uint256 slot) internal {
        openIds[slot] = openIds[openIds.length - 1];
        openIds.pop();
    }
}

contract InvariantsTest is Base {
    Handler handler;
    uint256 constant POOL = 6;

    function setUp() public override {
        super.setUp();
        handler = new Handler(ep, issuer, pm, chi, D, F, K);
        for (uint64 i = 0; i < POOL; i++) {
            Ticket memory t = request(address(pm), 1, i, address(0), 0);
            t.resp = respond(t.req, QUORUM);
            finish(t);
            handler.add(t);
        }
        (address s, uint256 key) = account("invariant sender");
        ep.getNonce(s, 0); // the delegation attaches on this call
        handler.setSender(s, key);
        targetContract(address(handler));
        bytes4[] memory selectors = new bytes4[](5);
        selectors[0] = Handler.buy.selector;
        selectors[1] = Handler.answer.selector;
        selectors[2] = Handler.expire.selector;
        selectors[3] = Handler.topUp.selector;
        selectors[4] = Handler.spend.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
    }

    function key() internal view returns (uint256 bond, uint256 pot, uint256 issued) {
        (,,,,, bond, pot, issued,) = issuer.keyOf(chi);
    }

    /// Solvency (docs/spec/04-escrow-and-caps.md, section 1): the pot and
    /// the payer's deposit cover every ticket issued and not redeemed.
    function invariant_solvency() public view {
        (, uint256 pot, uint256 issued) = key();
        uint256 redeemed = issuer.redeemedOf(chi);
        assertLe(redeemed, issued, "no forgery in this run");
        assertGe(pot + ep.balanceOf(address(pm)), (issued - redeemed) * D);
    }

    /// Every wei the issuer holds is accounted for: pots, fees, bonds, open
    /// purchases and refunds owed.
    function invariant_accounting() public view {
        (uint256 bond, uint256 pot,) = key();
        assertEq(address(issuer).balance, pot + issuer.feesOf(chi) + bond + handler.openValue());
        assertEq(issuer.openOf(chi) * (D + F), handler.openValue());
    }

    /// Money moves to the pot only against a correct answer.
    function invariant_fairExchange() public view {
        (, uint256 pot, uint256 issued) = key();
        assertEq(issued, handler.correctAnswers());
        assertEq(pot + handler.toppedUp(), issued * D);
    }

    /// A refill leaves the payer at most K * D.
    function invariant_cap() public view {
        assertLe(handler.maxAfterTopUp(), K * D);
    }

    /// The handler's paths work, so the runs above exercise them.
    function test_handlerPaths() public {
        handler.buy(0);
        handler.buy(1);
        handler.answer(0); // seed 0: a wrong answer
        assertEq(handler.correctAnswers(), 0);
        handler.answer(1);
        handler.topUp();
        handler.spend(1);
        handler.spend(0);
        handler.expire(0);
        assertEq(handler.correctAnswers(), 1);
        assertEq(handler.spends(), 1);
        assertEq(handler.openValue(), 0);
    }

    /// One spend per ticket.
    function invariant_oneSpend() public view {
        assertEq(pm.redeemed(), handler.spends());
    }
}
