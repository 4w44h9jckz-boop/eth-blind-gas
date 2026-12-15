// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Simple7702Account} from "account-abstraction/accounts/Simple7702Account.sol";
import {TicketIssuer} from "../src/TicketIssuer.sol";
import {TicketPaymaster} from "../src/TicketPaymaster.sol";
import {Tool} from "../test/utils/Tool.sol";

/// A key's whole life on a local Prague chain (anvil --hardfork prague),
/// against a freshly deployed EntryPoint v0.9.0: register, deploy the payer,
/// buy, answer in batches of 1 to 16, refill, and spend a key-mode and a
/// slot-mode ticket from fresh EIP-7702 accounts that hold no ether, then
/// spend the credit. One request is left open for Expire to refund.
///
/// Every transaction is sent with anvil's first development key. Local chains
/// only: this repository never broadcasts to a public network.
contract Lifecycle is Script, Tool {
    uint256 internal constant DEV_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    uint256 internal constant D = 0.01 ether;
    uint256 internal constant F = 0.0001 ether;
    uint256 internal constant BURN = 0.05 ether;
    uint256 internal constant BOND = 1 ether;
    uint64 internal constant EXPIRY = 5;
    uint256 internal constant K = 4;
    uint256 internal constant STAKE = 1 ether;
    bytes8 internal constant MAGIC = 0x22e325a297439656;
    string internal constant STATE = "../target/phase-2/anvil-state.json";

    EntryPoint internal ep;
    TicketIssuer internal issuer;
    TicketPaymaster internal pm;
    Simple7702Account internal delegate;

    function run() external {
        require(block.chainid == 31337, "local chains only");
        address dev = vm.addr(DEV_KEY);
        vm.startBroadcast(DEV_KEY);
        ep = new EntryPoint();
        issuer = new TicketIssuer(ep, type(TicketPaymaster).creationCode, "", K, K);
        delegate = new Simple7702Account(ep);
        bytes memory pk = keygen();
        uint64 start = uint64(block.timestamp);
        chi = issuer.register{value: BOND}(1, pk, start, start + 30 days, D, F, EXPIRY, BURN);
        pm = TicketPaymaster(payable(issuer.deployPayer{value: STAKE}(chi, 1)));

        // Two fresh accounts with no ether: the stealth addresses.
        uint256 aKey = uint256(keccak256("eth-blind-gas: stealth account, key mode")) >> 8;
        uint256 bKey = uint256(keccak256("eth-blind-gas: stealth account, slot mode")) >> 8;
        address a = vm.addr(aKey);
        address b = vm.addr(bKey);

        // 31 key-mode tickets answered in batches of 1, 2, 4, 8 and 16, and
        // one slot-mode ticket for b's first nonce.
        Ticket[] memory keyed = new Ticket[](31);
        for (uint256 i = 0; i < 31; i++) {
            keyed[i] = request(address(pm), 1, uint64(i), address(0), 0);
            keyed[i].id = issuer.buy{value: D + F}(chi, keyed[i].req);
        }
        uint256 next;
        for (uint256 size = 1; size <= 16; size *= 2) {
            uint256[] memory ids = new uint256[](size);
            bytes[] memory reqs = new bytes[](size);
            bytes[] memory resps = new bytes[](size);
            for (uint256 j = 0; j < size; j++) {
                Ticket memory t = keyed[next + j];
                t.resp = respond(t.req, QUORUM);
                (ids[j], reqs[j], resps[j]) = (t.id, t.req, t.resp);
            }
            require(issuer.answer(chi, ids, reqs, resps) == size, "answer");
            next += size;
        }
        Ticket memory slot = request(address(pm), 2, 0, b, 0);
        slot.id = issuer.buy{value: D + F}(chi, slot.req);
        slot.resp = respond(slot.req, QUORUM);
        _answerOne(slot);
        issuer.topUp(address(pm));

        // A request left open, for Expire.
        Ticket memory open = request(address(pm), 1, 99, address(0), 0);
        uint256 openId = issuer.buy{value: D + F}(chi, open.req);

        // a spends a key-mode ticket. Its EIP-7702 authorization rides in the
        // same transaction as the bundle.
        finish(keyed[0]);
        PackedUserOperation memory opA = _op(a, aKey, keyed[0], 0);
        vm.signAndAttachDelegation(address(delegate), aKey);
        _handle(opA, dev);

        // b spends the slot-mode ticket.
        finish(slot);
        PackedUserOperation memory opB = _op(b, bKey, slot, 0);
        vm.signAndAttachDelegation(address(delegate), bKey);
        _handle(opB, dev);

        // a's next operation is paid from its credit, with no ticket.
        PackedUserOperation memory opA2 = _op(a, aKey, keyed[0], 1);
        opA2.paymasterAndData = "";
        opA2.signature = _sig(aKey, ep.getUserOpHash(opA2));
        _handle(opA2, dev);
        vm.stopBroadcast();

        string memory o = "state";
        vm.serializeAddress(o, "entry_point", address(ep));
        vm.serializeAddress(o, "issuer", address(issuer));
        vm.serializeAddress(o, "paymaster", address(pm));
        vm.serializeAddress(o, "account_key_mode", a);
        vm.serializeAddress(o, "account_slot_mode", b);
        vm.serializeBytes32(o, "chi", chi);
        vm.serializeUint(o, "bond_held_until", uint256(start) + 30 days + issuer.GRACE() + issuer.BOND_HOLD());
        string memory out = vm.serializeUint(o, "open_request", openId);
        vm.writeJson(out, STATE);
    }

    function _answerOne(Ticket memory t) internal {
        uint256[] memory ids = new uint256[](1);
        bytes[] memory reqs = new bytes[](1);
        bytes[] memory resps = new bytes[](1);
        (ids[0], reqs[0], resps[0]) = (t.id, t.req, t.resp);
        require(issuer.answer(chi, ids, reqs, resps) == 1, "answer");
    }

    function _op(address sender, uint256 key, Ticket memory t, uint256 nonce)
        internal
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = nonce;
        op.callData = abi.encodeWithSignature("execute(address,uint256,bytes)", sender, 0, "");
        op.accountGasLimits = bytes32((uint256(100_000) << 128) | 100_000);
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 10 gwei);
        op.paymasterAndData = _pmd(t, new bytes(65));
        bytes32 hash = ep.getUserOpHash(op);
        op.paymasterAndData = _pmd(t, bind(t.kappaSecret, hash));
        op.signature = _sig(key, hash);
    }

    function _pmd(Ticket memory t, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(t.payer, uint128(300_000), uint128(80_000), t.pay, sig, uint16(sig.length), MAGIC);
    }

    function _sig(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        return abi.encodePacked(r, s, v);
    }

    function _handle(PackedUserOperation memory op, address bundler) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        ep.handleOps(ops, payable(bundler));
    }
}

/// After B blocks: refunds the request Lifecycle left open, and withdraws the
/// key's fees.
contract Expire is Script {
    uint256 internal constant DEV_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    function run() external {
        require(block.chainid == 31337, "local chains only");
        string memory s = vm.readFile("../target/phase-2/anvil-state.json");
        TicketIssuer issuer = TicketIssuer(payable(vm.parseJsonAddress(s, ".issuer")));
        vm.startBroadcast(DEV_KEY);
        issuer.expire(vm.parseJsonUint(s, ".open_request"));
        issuer.withdrawFees(vm.parseJsonBytes32(s, ".chi"));
        vm.stopBroadcast();
    }
}

/// After the bond's hold: the registrant takes the bond back.
contract Close is Script {
    uint256 internal constant DEV_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    function run() external {
        require(block.chainid == 31337, "local chains only");
        string memory s = vm.readFile("../target/phase-2/anvil-state.json");
        TicketIssuer issuer = TicketIssuer(payable(vm.parseJsonAddress(s, ".issuer")));
        vm.startBroadcast(DEV_KEY);
        issuer.withdrawBond(vm.parseJsonBytes32(s, ".chi"));
        vm.stopBroadcast();
    }
}
