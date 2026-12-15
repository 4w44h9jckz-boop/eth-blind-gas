// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {TicketIssuer} from "../src/TicketIssuer.sol";
import {DemoToken} from "./Phase3.s.sol";
import {Tool} from "../test/utils/Tool.sol";

/// Phase 4's chain, before any frame transaction is sent: the issuer contract
/// with the frames payer's template, two keys from two issuer sets (two
/// committees, seeds 7 and 8), each key's frames payer, and a token paid to
/// fresh senders. It buys and answers one slot-mode ticket per sender, for its
/// nonce 0, alternating between the keys, refills both payers, and writes
/// everything to target/phase-4/setup.json for frames/run.py.
///
/// The payer's init code comes from the environment, FRAMES_INITCODE, as
/// vectors/frames-payer.json gives it for the chain's profile. Local chains
/// only: the senders' keys are derived from fixed labels, and the
/// transactions are sent with a well-known development key.
contract Setup is Script, Tool {
    uint256 internal constant DEV_KEY = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    /// The second issuer set registers from an account of its own: the issuer
    /// contract refuses one registrant two keys with overlapping windows.
    uint256 internal constant DEV_KEY_2 = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
    uint256 internal constant D = 0.01 ether;
    uint256 internal constant F = 0.0001 ether;
    uint256 internal constant BURN = 0.05 ether;
    uint256 internal constant BOND = 1 ether;
    uint64 internal constant EXPIRY = 300;
    uint256 internal constant K = 4;
    uint256 internal constant SENDERS = 16;
    string internal constant OUT = "../target/phase-4/setup.json";

    struct Key {
        bytes32 chi;
        bytes pk;
        address payer;
        string seed;
    }

    function run() external {
        require(block.chainid == vm.envUint("CHAIN_ID"), "the chain the runner started");
        bytes memory initcode = vm.envBytes("FRAMES_INITCODE");
        vm.startBroadcast(DEV_KEY);
        TicketIssuer issuer = new TicketIssuer(IEntryPoint(address(0)), "", initcode, K, K);
        DemoToken token = new DemoToken();
        vm.stopBroadcast();
        uint64 start = uint64(block.timestamp);
        uint64 end = start + 30 days;

        Key[2] memory keys;
        string[2] memory seeds = ["7", "8"];
        for (uint256 j = 0; j < 2; j++) {
            committeeSeed = seeds[j];
            keys[j].seed = seeds[j];
            keys[j].pk = keygen();
            vm.startBroadcast(j == 0 ? DEV_KEY : DEV_KEY_2);
            keys[j].chi = issuer.register{value: BOND}(1, keys[j].pk, start, end, D, F, EXPIRY, BURN);
            keys[j].payer = issuer.deployPayer(keys[j].chi, 2);
            vm.stopBroadcast();
        }
        vm.startBroadcast(DEV_KEY);

        uint256[] memory secrets = new uint256[](SENDERS);
        Ticket[] memory ts = new Ticket[](SENDERS);
        for (uint256 i = 0; i < SENDERS; i++) {
            secrets[i] = uint256(keccak256(abi.encodePacked("eth-blind-gas phase 4: sender ", vm.toString(i)))) >> 8;
            token.mint(vm.addr(secrets[i]), 100 ether);
        }
        for (uint256 j = 0; j < 2; j++) {
            committeeSeed = keys[j].seed;
            chi = keys[j].chi;
            uint256 n = SENDERS / 2;
            uint256[] memory ids = new uint256[](n);
            bytes[] memory reqs = new bytes[](n);
            bytes[] memory resps = new bytes[](n);
            for (uint256 k = 0; k < n; k++) {
                uint256 i = 2 * k + j;
                ts[i] = request(keys[j].payer, 2, uint64(k), vm.addr(secrets[i]), 0);
                ts[i].id = issuer.buy{value: D + F}(chi, ts[i].req);
                ts[i].resp = respond(ts[i].req, QUORUM);
                (ids[k], reqs[k], resps[k]) = (ts[i].id, ts[i].req, ts[i].resp);
            }
            require(issuer.answer(chi, ids, reqs, resps) == n, "answer");
            issuer.topUp(keys[j].payer);
        }
        vm.stopBroadcast();

        string memory o = "setup";
        vm.serializeAddress(o, "issuer", address(issuer));
        vm.serializeAddress(o, "token", address(token));
        vm.serializeUint(o, "denomination", D);
        vm.serializeUint(o, "window_start", start);
        vm.serializeUint(o, "window_end", end);
        vm.serializeUint(o, "until", end + issuer.GRACE());
        vm.serializeBytes32(o, "init_code_hash_frames", issuer.INIT_CODE_HASH_FRAMES());
        string memory ks = "";
        for (uint256 j = 0; j < 2; j++) {
            string memory k = string.concat("key", vm.toString(j));
            vm.serializeBytes32(k, "chi", keys[j].chi);
            vm.serializeBytes(k, "pk", keys[j].pk);
            vm.serializeString(k, "committee_seed", keys[j].seed);
            ks = vm.serializeString("keys", vm.toString(j), vm.serializeAddress(k, "payer", keys[j].payer));
        }
        vm.serializeString(o, "keys", ks);
        string memory tickets = "";
        for (uint256 i = 0; i < SENDERS; i++) {
            committeeSeed = keys[i % 2].seed;
            chi = keys[i % 2].chi;
            finish(ts[i]);
            string memory t = string.concat("ticket", vm.toString(i));
            vm.serializeUint(t, "key", i % 2);
            vm.serializeAddress(t, "payer", ts[i].payer);
            vm.serializeAddress(t, "sender", ts[i].sender);
            vm.serializeUint(t, "sender_secret", secrets[i]);
            vm.serializeUint(t, "nonce", ts[i].nonce);
            vm.serializeBytes32(t, "kappa_secret", ts[i].kappaSecret);
            vm.serializeAddress(t, "kappa", ts[i].kappa);
            tickets = vm.serializeString("tickets", vm.toString(i), vm.serializeBytes(t, "pay", ts[i].pay));
        }
        vm.writeJson(vm.serializeString(o, "tickets", tickets), OUT);
    }
}
