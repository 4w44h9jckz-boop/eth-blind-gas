// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {Simple7702Account} from "account-abstraction/accounts/Simple7702Account.sol";
import {TicketIssuer} from "../src/TicketIssuer.sol";
import {TicketPaymaster} from "../src/TicketPaymaster.sol";
import {Tool} from "../test/utils/Tool.sol";

/// A token for the stealth payment of docs/spec/06-route-4337.md, section 6.
contract DemoToken is ERC20 {
    constructor() ERC20("Demo", "DEMO") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// Phase 3's chain, before any operation is sent through the bundler: a
/// freshly deployed EntryPoint v0.9.0, the issuer contract, a key with its
/// staked ERC-4337 payer, the EIP-7702 delegate, and a token paid to the
/// stealth accounts. It buys and answers key-mode tickets, and one slot-mode
/// ticket for the slot-mode stealth account's first nonce, and writes them,
/// with the stealth accounts' keys, to target/phase-3/setup.json for the
/// client in e2e/.
///
/// Local chains only. The stealth keys are derived from fixed labels and the
/// transactions are sent with anvil's first development key.
contract Setup is Script, Tool {
    uint256 internal constant DEV_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    uint256 internal constant D = 0.01 ether;
    uint256 internal constant F = 0.0001 ether;
    uint256 internal constant BURN = 0.05 ether;
    uint256 internal constant BOND = 1 ether;
    uint64 internal constant EXPIRY = 300;
    uint256 internal constant K = 4;
    uint256 internal constant STAKE = 1 ether;
    uint256 internal constant TICKETS = 12;
    uint256 internal constant STEALTH = 8;
    string internal constant OUT = "../target/phase-3/setup.json";

    function run() external {
        require(block.chainid == 31337, "local chains only");
        vm.startBroadcast(DEV_KEY);
        EntryPoint ep = new EntryPoint();
        TicketIssuer issuer = new TicketIssuer(ep, type(TicketPaymaster).creationCode, "", K, K);
        Simple7702Account delegate = new Simple7702Account(ep);
        DemoToken token = new DemoToken();
        bytes memory pk = keygen();
        uint64 start = uint64(block.timestamp);
        chi = issuer.register{value: BOND}(1, pk, start, start + 30 days, D, F, EXPIRY, BURN);
        TicketPaymaster pm = TicketPaymaster(payable(issuer.deployPayer{value: STAKE}(chi, 1)));

        // The stealth accounts: plain addresses with no ether, paid a token.
        uint256[] memory keys = new uint256[](STEALTH);
        for (uint256 i = 0; i < STEALTH; i++) {
            keys[i] =
                uint256(keccak256(abi.encodePacked("eth-blind-gas phase 3: stealth account ", vm.toString(i)))) >> 8;
            token.mint(vm.addr(keys[i]), 100 ether);
        }

        // Key-mode tickets, bought and answered in one batch, and one
        // slot-mode ticket for the last stealth account's nonce 0.
        Ticket[] memory ts = new Ticket[](TICKETS + 1);
        uint256[] memory ids = new uint256[](TICKETS + 1);
        bytes[] memory reqs = new bytes[](TICKETS + 1);
        bytes[] memory resps = new bytes[](TICKETS + 1);
        for (uint256 i = 0; i <= TICKETS; i++) {
            ts[i] = i < TICKETS
                ? request(address(pm), 1, uint64(i), address(0), 0)
                : request(address(pm), 2, uint64(i), vm.addr(keys[STEALTH - 1]), 0);
            ts[i].id = issuer.buy{value: D + F}(chi, ts[i].req);
            ts[i].resp = respond(ts[i].req, QUORUM);
            (ids[i], reqs[i], resps[i]) = (ts[i].id, ts[i].req, ts[i].resp);
        }
        require(issuer.answer(chi, ids, reqs, resps) == TICKETS + 1, "answer");
        issuer.topUp(address(pm));
        vm.stopBroadcast();

        string memory o = "setup";
        vm.serializeAddress(o, "entry_point", address(ep));
        vm.serializeAddress(o, "issuer", address(issuer));
        vm.serializeAddress(o, "paymaster", address(pm));
        vm.serializeAddress(o, "delegate", address(delegate));
        vm.serializeAddress(o, "token", address(token));
        vm.serializeBytes32(o, "chi", chi);
        vm.serializeUint(o, "denomination", D);
        vm.serializeUint(o, "window_start", start);
        vm.serializeUint(o, "window_end", start + 30 days);
        vm.serializeBytes32(o, "init_code_hash_4337", issuer.INIT_CODE_HASH_4337());
        vm.serializeBytes(o, "pk", pk);
        string memory stealth = "";
        for (uint256 i = 0; i < STEALTH; i++) {
            string memory s = string.concat("stealth", vm.toString(i));
            vm.serializeAddress(s, "address", vm.addr(keys[i]));
            stealth = vm.serializeString("stealth", vm.toString(i), vm.serializeUint(s, "key", keys[i]));
        }
        vm.serializeString(o, "stealth", stealth);
        string memory tickets = "";
        for (uint256 i = 0; i <= TICKETS; i++) {
            finish(ts[i]);
            string memory t = string.concat("ticket", vm.toString(i));
            vm.serializeUint(t, "mode", ts[i].mode);
            vm.serializeAddress(t, "sender", ts[i].sender);
            vm.serializeUint(t, "nonce", ts[i].nonce);
            vm.serializeBytes32(t, "kappa_secret", ts[i].kappaSecret);
            vm.serializeAddress(t, "kappa", ts[i].kappa);
            tickets = vm.serializeString("tickets", vm.toString(i), vm.serializeBytes(t, "pay", ts[i].pay));
        }
        vm.writeJson(vm.serializeString(o, "tickets", tickets), OUT);
    }
}
