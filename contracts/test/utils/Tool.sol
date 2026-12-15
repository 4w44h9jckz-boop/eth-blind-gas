// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {CommonBase} from "forge-std/Base.sol";

/// The wallet and the issuer committee, as `target/release/ticket-tool`
/// called through Foundry's FFI. Shared by the tests and the scripts.
abstract contract Tool is CommonBase {
    string internal constant TOOL = "../target/release/ticket-tool";
    // The committee: Commonware's key generation for (n, round, seed).
    string internal constant N = "4";
    string internal constant ROUND = "0";
    // The committee's seed; Phase 4 sets another for its second issuer set.
    string internal committeeSeed = "7";
    string internal constant QUORUM = "0,1,2";

    bytes32 internal chi;
    bytes32 internal walletSeed = keccak256("a wallet's seed, for tests");

    struct Ticket {
        uint8 mode;
        uint64 index;
        address payer;
        address sender;
        uint256 nonce;
        bytes32 kappaSecret;
        address kappa;
        bytes32 rho;
        bytes req;
        bytes m;
        uint256 id;
        bytes resp;
        bytes sigma;
        bytes pay;
    }

    // ------------------------------------------------------------------
    // The committee and the wallet, through FFI
    // ------------------------------------------------------------------

    function tool(string[] memory args) internal returns (bytes memory) {
        string[] memory cmd = new string[](args.length + 1);
        cmd[0] = TOOL;
        for (uint256 i = 0; i < args.length; i++) {
            cmd[i + 1] = args[i];
        }
        return vm.ffi(cmd);
    }

    function keygen() internal returns (bytes memory key) {
        string[] memory a = new string[](4);
        (a[0], a[1], a[2], a[3]) = ("keygen", N, ROUND, committeeSeed);
        (key,) = abi.decode(tool(a), (bytes, uint256));
    }

    function slotArgs(Ticket memory t) internal pure returns (string memory sender, string memory nonce) {
        if (t.mode == 1) return ("0x", "0x");
        return (vm.toString(t.sender), vm.toString(bytes32(t.nonce)));
    }

    /// The wallet's request for a ticket at `payer`.
    function request(address payer, uint8 mode, uint64 index, address sender, uint256 nonce)
        internal
        returns (Ticket memory t)
    {
        (t.mode, t.index, t.payer, t.sender, t.nonce) = (mode, index, payer, sender, nonce);
        (string memory s, string memory n) = slotArgs(t);
        string[] memory a = new string[](8);
        (a[0], a[1], a[2], a[3]) = ("request", vm.toString(walletSeed), vm.toString(chi), vm.toString(payer));
        (a[4], a[5], a[6], a[7]) = (vm.toString(mode), vm.toString(index), s, n);
        (t.kappaSecret, t.kappa, t.rho, t.req, t.m) = abi.decode(tool(a), (bytes32, address, bytes32, bytes, bytes));
    }

    /// The committee's combined answer to a blinded request.
    function respond(bytes memory req, string memory quorum) internal returns (bytes memory resp) {
        string[] memory a = new string[](6);
        (a[0], a[1], a[2], a[3], a[4], a[5]) = ("answer", N, ROUND, committeeSeed, quorum, vm.toString(req));
        resp = abi.decode(tool(a), (bytes));
    }

    /// One issuer's partial answer.
    function partialAnswer(uint256 index, bytes memory req) internal returns (bytes memory p) {
        string[] memory a = new string[](6);
        (a[0], a[1], a[2], a[3], a[4], a[5]) =
        ("partial", N, ROUND, committeeSeed, vm.toString(index), vm.toString(req));
        (p,) = abi.decode(tool(a), (bytes, bytes));
    }

    /// The wallet unblinds the answer and checks it.
    function finish(Ticket memory t) internal {
        (string memory s, string memory n) = slotArgs(t);
        string[] memory a = new string[](12);
        (a[0], a[1], a[2], a[3], a[4]) = ("finish", N, ROUND, committeeSeed, vm.toString(walletSeed));
        (a[5], a[6], a[7], a[8]) = (vm.toString(chi), vm.toString(t.payer), vm.toString(t.mode), vm.toString(t.index));
        (a[9], a[10], a[11]) = (s, n, vm.toString(t.resp));
        (t.sigma, t.pay) = abi.decode(tool(a), (bytes, bytes));
    }

    function bind(bytes32 kappaSecret, bytes32 hash) internal returns (bytes memory sig) {
        string[] memory a = new string[](3);
        (a[0], a[1], a[2]) = ("bind", vm.toString(kappaSecret), vm.toString(hash));
        sig = abi.decode(tool(a), (bytes));
    }
}
