// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Simple7702Account} from "account-abstraction/accounts/Simple7702Account.sol";
import {TicketIssuer} from "../src/TicketIssuer.sol";
import {TicketPaymaster} from "../src/TicketPaymaster.sol";
import {DemoToken} from "./Phase3.s.sol";
import {Tool} from "../test/utils/Tool.sol";

/// Phase 5's chains, before any ticket is bought: committee/run.py buys, the
/// issuer daemon answers, and the tickets are spent from here (Spend4337) or
/// as frame transactions.
///
/// Both chains register the same public key, the committee's, from the
/// environment as PK: its key generation and every reshare after it keep it.
/// Local chains only: the senders' keys are derived from fixed labels, and
/// the transactions are sent with well-known development keys.
abstract contract Phase5 is Script {
    uint256 internal constant DEV_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    /// Registers the small key, whose bond is one burn: the issuer contract
    /// refuses one registrant two keys with overlapping windows.
    uint256 internal constant DEV_KEY_2 = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
    uint256 internal constant D = 0.01 ether;
    uint256 internal constant F = 0.0001 ether;
    uint256 internal constant BURN = 0.05 ether;
    uint256 internal constant BOND = 1 ether;
    /// B, short for a local run: 20 blocks. The specification proposes 300.
    uint64 internal constant EXPIRY = 20;
    uint256 internal constant K = 4;
    uint256 internal constant SENDERS = 12;

    function senderKey(string memory route, uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked("eth-blind-gas phase 5: ", route, " sender ", vm.toString(i)))) >> 8;
    }

    function writeSenders(string memory o, string memory route) internal returns (string memory) {
        string memory ss = "";
        for (uint256 i = 0; i < SENDERS; i++) {
            string memory s = string.concat(route, vm.toString(i));
            vm.serializeAddress(s, "address", vm.addr(senderKey(route, i)));
            ss = vm.serializeString(
                string.concat(route, "senders"), vm.toString(i), vm.serializeUint(s, "key", senderKey(route, i))
            );
        }
        return vm.serializeString(o, "senders", ss);
    }
}

/// anvil (Prague): EntryPoint v0.9.0, the issuer contract with the ERC-4337
/// payer's template, the committee's key with its staked payer, a second key
/// under the same public key whose bond is one burn, the EIP-7702 delegate,
/// and a token for the senders.
contract Anvil is Phase5 {
    uint256 internal constant STAKE = 1 ether;
    string internal constant OUT = "../target/phase-5/anvil.json";

    function run() external {
        require(block.chainid == 31337, "local chains only");
        bytes memory pk = vm.envBytes("PK");
        vm.startBroadcast(DEV_KEY);
        EntryPoint ep = new EntryPoint();
        TicketIssuer issuer = new TicketIssuer(ep, type(TicketPaymaster).creationCode, "", K, K);
        Simple7702Account delegate = new Simple7702Account(ep);
        DemoToken token = new DemoToken();
        uint64 start = uint64(block.timestamp);
        uint64 end = start + 30 days;
        bytes32 chi = issuer.register{value: BOND}(1, pk, start, end, D, F, EXPIRY, BURN);
        address payer = issuer.deployPayer{value: STAKE}(chi, 1);
        for (uint256 i = 0; i < SENDERS; i++) {
            token.mint(vm.addr(senderKey("4337", i)), 100 ether);
        }
        vm.stopBroadcast();
        // The same public key under other terms: a window a day shorter, so
        // another chi.
        vm.startBroadcast(DEV_KEY_2);
        bytes32 small = issuer.register{value: BURN}(1, pk, start, end - 1 days, D, F, EXPIRY, BURN);
        vm.stopBroadcast();

        string memory o = "anvil";
        vm.serializeAddress(o, "entry_point", address(ep));
        vm.serializeAddress(o, "issuer", address(issuer));
        vm.serializeAddress(o, "payer", payer);
        vm.serializeAddress(o, "delegate", address(delegate));
        vm.serializeAddress(o, "token", address(token));
        vm.serializeBytes32(o, "chi", chi);
        vm.serializeBytes32(o, "chi_small", small);
        vm.serializeBytes(o, "pk", pk);
        vm.serializeUint(o, "denomination", D);
        vm.serializeUint(o, "fee", F);
        vm.serializeUint(o, "expiry", EXPIRY);
        vm.serializeUint(o, "burn", BURN);
        vm.serializeUint(o, "bond", BOND);
        vm.serializeUint(o, "window_start", start);
        vm.serializeUint(o, "window_end", end);
        vm.serializeUint(o, "until", end + issuer.GRACE());
        vm.writeJson(writeSenders(o, "4337"), OUT);
    }
}

/// The local EIP-8141 chain: the issuer contract with the frames payer's
/// template (FRAMES_INITCODE, as vectors/frames-payer.json gives it for the
/// chain's profile), the committee's key with its frames payer, and a token
/// for the senders.
contract Frames is Phase5 {
    string internal constant OUT = "../target/phase-5/frames.json";

    function run() external {
        require(block.chainid == vm.envUint("CHAIN_ID"), "the chain the runner started");
        bytes memory pk = vm.envBytes("PK");
        bytes memory initcode = vm.envBytes("FRAMES_INITCODE");
        vm.startBroadcast(DEV_KEY);
        TicketIssuer issuer = new TicketIssuer(IEntryPoint(address(0)), "", initcode, K, K);
        DemoToken token = new DemoToken();
        uint64 start = uint64(block.timestamp);
        uint64 end = start + 30 days;
        bytes32 chi = issuer.register{value: BOND}(1, pk, start, end, D, F, EXPIRY, BURN);
        address payer = issuer.deployPayer(chi, 2);
        for (uint256 i = 0; i < SENDERS; i++) {
            token.mint(vm.addr(senderKey("frames", i)), 100 ether);
        }
        vm.stopBroadcast();

        string memory o = "frames";
        vm.serializeAddress(o, "issuer", address(issuer));
        vm.serializeAddress(o, "payer", payer);
        vm.serializeAddress(o, "token", address(token));
        vm.serializeBytes32(o, "chi", chi);
        vm.serializeBytes(o, "pk", pk);
        vm.serializeUint(o, "denomination", D);
        vm.serializeUint(o, "fee", F);
        vm.serializeUint(o, "window_start", start);
        vm.serializeUint(o, "window_end", end);
        vm.serializeUint(o, "until", end + issuer.GRACE());
        vm.writeJson(writeSenders(o, "frames"), OUT);
    }
}

/// Spends ERC-4337 tickets on anvil: one operation per entry of
/// target/phase-5/spend-4337.json, each from a fresh EIP-7702 account that
/// holds no ether, its authorization in the same transaction as the bundle.
/// Each operation sends the account's token to the recipient.
contract Spend4337 is Script, Tool {
    uint256 internal constant DEV_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    bytes8 internal constant MAGIC = 0x22e325a297439656;
    string internal constant IN = "../target/phase-5/spend-4337.json";

    function run() external {
        require(block.chainid == 31337, "local chains only");
        string memory s = vm.readFile(IN);
        EntryPoint ep = EntryPoint(payable(vm.parseJsonAddress(s, ".entry_point")));
        address delegate = vm.parseJsonAddress(s, ".delegate");
        address token = vm.parseJsonAddress(s, ".token");
        address recipient = vm.parseJsonAddress(s, ".recipient");
        uint256 n = vm.parseJsonUint(s, ".count");
        vm.startBroadcast(DEV_KEY);
        for (uint256 i = 0; i < n; i++) {
            string memory p = string.concat(".spends[", vm.toString(i), "]");
            uint256 key = vm.parseJsonUint(s, string.concat(p, ".sender_key"));
            address sender = vm.addr(key);
            PackedUserOperation memory op;
            op.sender = sender;
            op.nonce = vm.parseJsonUint(s, string.concat(p, ".nonce"));
            op.callData = abi.encodeWithSignature(
                "execute(address,uint256,bytes)",
                token,
                0,
                abi.encodeWithSignature("transfer(address,uint256)", recipient, 1 ether)
            );
            op.accountGasLimits = bytes32((uint256(100_000) << 128) | 100_000);
            op.preVerificationGas = 50_000;
            op.gasFees = bytes32((uint256(1 gwei) << 128) | 10 gwei);
            address payer = vm.parseJsonAddress(s, string.concat(p, ".payer"));
            bytes memory pay = vm.parseJsonBytes(s, string.concat(p, ".pay"));
            bytes32 kappaSecret = vm.parseJsonBytes32(s, string.concat(p, ".kappa_secret"));
            op.paymasterAndData = _pmd(payer, pay, new bytes(65));
            bytes32 hash = ep.getUserOpHash(op);
            op.paymasterAndData = _pmd(payer, pay, bind(kappaSecret, hash));
            (uint8 v, bytes32 r, bytes32 sg) = vm.sign(key, hash);
            op.signature = abi.encodePacked(r, sg, v);
            if (sender.code.length == 0) vm.signAndAttachDelegation(delegate, key);
            PackedUserOperation[] memory ops = new PackedUserOperation[](1);
            ops[0] = op;
            ep.handleOps(ops, payable(vm.addr(DEV_KEY)));
        }
        vm.stopBroadcast();
    }

    function _pmd(address payer, bytes memory pay, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encodePacked(payer, uint128(300_000), uint128(80_000), pay, sig, uint16(sig.length), MAGIC);
    }
}
