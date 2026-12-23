// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Simple7702Account} from "account-abstraction/accounts/Simple7702Account.sol";
import {HashTicketPaymaster} from "../src/HashTicketPaymaster.sol";
import {HashHost} from "../test/utils/HashHost.sol";

/// Phase 7 on a local Prague chain (anvil --hardfork prague): a scheme 0x05
/// key's payer is deployed beside a fresh EntryPoint v0.9.0, one ticket is
/// fetched by a private retrieval (`target/release/ticket-hash issue`,
/// through FFI) and spent from a fresh EIP-7702 account that holds no ether.
/// The retrieval is PHASE7_RETRIEVAL: r4 by default, whose oblivious PRF is
/// run by the driver ext/r4 (ext/setup.sh builds it), or r1, r2, or r4s
/// (Phase 8: Sylvanite's PRF, run by ext/r4s). The set is PHASE7_SET,
/// q8-k32-a12 by default, and the state is written to PHASE7_STATE.
/// contracts/measure7.py and measure8.py then read the payer's spent record
/// and the account's credit.
///
/// Every transaction is sent with anvil's first development key. Local chains
/// only: this repository never broadcasts to a public network.
contract Phase7 is Script {
    uint256 internal constant DEV_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    string internal constant TOOL = "../target/release/ticket-hash";
    string internal constant SET = "q8-k32-a12";
    string internal constant STATE = "../target/phase-7/anvil-state.json";
    uint256 internal constant D = 0.01 ether;
    uint256 internal constant F = 0.0001 ether;
    bytes8 internal constant MAGIC = 0x22e325a297439656;
    uint256 internal constant HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint256 internal constant ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    EntryPoint internal ep;
    HashTicketPaymaster internal pm;

    function tool(string[] memory args) internal returns (bytes memory) {
        string[] memory cmd = new string[](args.length + 1);
        cmd[0] = TOOL;
        for (uint256 i = 0; i < args.length; i++) {
            cmd[i + 1] = args[i];
        }
        return vm.ffi(cmd);
    }

    function run() external {
        require(block.chainid == 31337, "local chains only");
        string memory retrieval = vm.envOr("PHASE7_RETRIEVAL", string("r4"));
        string memory set = vm.envOr("PHASE7_SET", SET);
        bytes32 seed = keccak256("eth-blind-gas: phase 7 anvil key");
        string[] memory a = new string[](3);
        (a[0], a[1], a[2]) = ("key", set, vm.toString(seed));
        bytes memory pk = abi.decode(tool(a), (bytes));

        vm.startBroadcast(DEV_KEY);
        ep = new EntryPoint();
        Simple7702Account delegate = new Simple7702Account(ep);
        HashHost host = new HashHost(ep);
        uint64 start = uint64(block.timestamp);
        bytes32 chi;
        (pm, chi) = host.deploy{value: 3 ether}(pk, start, start + 30 days, D, F, 1 ether);

        // The wallet: a one-time key kappa and rho, the message, and the
        // ticket's leaves fetched off chain by the retrieval.
        uint256 kappaKey = uint256(keccak256("eth-blind-gas: phase 7 kappa")) >> 8;
        address kappa = vm.addr(kappaKey);
        bytes32 rho = keccak256("eth-blind-gas: phase 7 rho");
        bytes memory m = pm.message(1, kappa, rho, address(0), 0);
        string[] memory b = new string[](5);
        (b[0], b[1], b[2], b[3], b[4]) = ("issue", set, vm.toString(seed), retrieval, vm.toString(m));
        (bytes memory sigma, uint256 up, uint256 down) = abi.decode(tool(b), (bytes, uint256, uint256));
        bytes memory pay = abi.encodePacked(uint8(1), kappa, rho, sigma);

        // A fresh account with no ether spends it; its EIP-7702
        // authorization rides in the bundle's transaction.
        uint256 aKey = uint256(keccak256("eth-blind-gas: phase 7 stealth account")) >> 8;
        address acct = vm.addr(aKey);
        PackedUserOperation memory o = _op(acct, aKey, pay, kappaKey);
        vm.signAndAttachDelegation(address(delegate), aKey);
        _handle(o, vm.addr(DEV_KEY));
        vm.stopBroadcast();

        string memory s = "state";
        vm.serializeAddress(s, "entry_point", address(ep));
        vm.serializeAddress(s, "paymaster", address(pm));
        vm.serializeAddress(s, "account", acct);
        vm.serializeAddress(s, "kappa", kappa);
        vm.serializeBytes32(s, "chi", chi);
        vm.serializeBytes(s, "pk", pk);
        vm.serializeBytes(s, "pay", pay);
        vm.serializeString(s, "set", set);
        vm.serializeString(s, "retrieval", retrieval);
        vm.serializeUint(s, "retrieval_up_bytes", up);
        string memory out = vm.serializeUint(s, "retrieval_down_bytes", down);
        vm.writeJson(out, vm.envOr("PHASE7_STATE", STATE));
    }

    function _op(address sender, uint256 key, bytes memory pay, uint256 kappaKey)
        internal
        view
        returns (PackedUserOperation memory o)
    {
        o.sender = sender;
        o.nonce = 0;
        o.callData = abi.encodeWithSignature("execute(address,uint256,bytes)", sender, 0, "");
        o.accountGasLimits = bytes32((uint256(100_000) << 128) | 100_000);
        o.preVerificationGas = 50_000;
        o.gasFees = bytes32((uint256(1 gwei) << 128) | 10 gwei);
        o.paymasterAndData = _pmd(pay, new bytes(65));
        bytes32 hash = ep.getUserOpHash(o);
        o.paymasterAndData = _pmd(pay, _sig(kappaKey, hash));
        o.signature = _sig(key, hash);
    }

    function _pmd(bytes memory pay, bytes memory sig) internal view returns (bytes memory) {
        return abi.encodePacked(address(pm), uint128(300_000), uint128(80_000), pay, sig, uint16(sig.length), MAGIC);
    }

    /// A low-s signature, as Binding requires.
    function _sig(uint256 key, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, hash);
        if (uint256(s) > HALF_N) {
            s = bytes32(ORDER - uint256(s));
            v = v == 27 ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
    }

    function _handle(PackedUserOperation memory o, address bundler) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = o;
        ep.handleOps(ops, payable(bundler));
    }
}
