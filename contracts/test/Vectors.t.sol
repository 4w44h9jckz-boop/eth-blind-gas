// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Harness} from "./utils/Harness.sol";
import {TicketIssuer} from "../src/TicketIssuer.sol";
import {TicketPaymaster} from "../src/TicketPaymaster.sol";

/// Plays Phase 1's vectors (vectors/) against the contracts: the contracts
/// must accept and refuse them as the Rust and TypeScript implementations do.
contract VectorsTest is Test {
    uint8 constant PAIRING = 7; // a well-formed input the pairing check refuses

    Harness h;

    function setUp() public {
        h = new Harness();
    }

    // ------------------------------------------------------------------
    // JSON helpers
    // ------------------------------------------------------------------

    function at(string memory base, uint256 i) internal pure returns (string memory) {
        return string.concat(base, "[", vm.toString(i), "]");
    }

    function count(string memory json, string memory base) internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, at(base, n))) n++;
    }

    function b(string memory json, string memory key) internal pure returns (bytes memory) {
        return vm.parseJsonBytes(json, key);
    }

    /// JSON null parses as one zero word. A string that looks like an address
    /// parses as an address, also one word, but not zero.
    function isNull(string memory json, string memory key) internal pure returns (bool) {
        bytes memory raw = vm.parseJson(json, key);
        return raw.length == 32 && bytes32(raw) == bytes32(0);
    }

    /// The vectors' error names as the contracts' codes; null is 0.
    function code(string memory json, string memory key) internal pure returns (uint8) {
        if (isNull(json, key)) return 0;
        bytes32 s = keccak256(bytes(vm.parseJsonString(json, key)));
        if (s == keccak256("length")) return 1;
        if (s == keccak256("padding")) return 2;
        if (s == keccak256("not_in_field")) return 3;
        if (s == keccak256("infinity")) return 4;
        if (s == keccak256("not_on_curve")) return 5;
        if (s == keccak256("not_in_subgroup")) return 6;
        if (s == keccak256("pairing")) return PAIRING;
        revert(string.concat("unknown error name at ", key));
    }

    function bindingCode(string memory json, string memory key) internal pure returns (uint8) {
        if (isNull(json, key)) return 0;
        bytes32 s = keccak256(bytes(vm.parseJsonString(json, key)));
        if (s == keccak256("length")) return 1;
        if (s == keccak256("bad_v")) return 2;
        if (s == keccak256("bad_scalar")) return 3;
        if (s == keccak256("high_s")) return 4;
        if (s == keccak256("recover")) return 5;
        if (s == keccak256("wrong_signer")) return 6;
        revert(string.concat("unknown error name at ", key));
    }

    // ------------------------------------------------------------------
    // Points, hashing, tickets, answers, batches
    // ------------------------------------------------------------------

    function test_points() public view {
        string memory j = vm.readFile("../vectors/points.json");
        uint256 n = count(j, ".g1");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".g1", i);
            assertEq(h.checkG1(b(j, string.concat(c, ".bytes"))), code(j, string.concat(c, ".error")), c);
        }
        n = count(j, ".g2");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".g2", i);
            assertEq(h.checkG2(b(j, string.concat(c, ".bytes"))), code(j, string.concat(c, ".error")), c);
        }
    }

    function test_hashToG1() public view {
        string memory j = vm.readFile("../vectors/hash_to_g1.json");
        uint256 n = count(j, ".cases");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".cases", i);
            assertEq(h.hashToG1(b(j, string.concat(c, ".m"))), b(j, string.concat(c, ".h")), c);
        }
    }

    function test_tickets() public view {
        string memory j = vm.readFile("../vectors/tickets.json");
        bytes memory pk = b(j, ".key.pk");
        uint256 n = count(j, ".cases");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".cases", i);
            bytes memory m = b(j, string.concat(c, ".m"));
            assertEq(h.hashToG1(m), b(j, string.concat(c, ".h")), c);
            assertTrue(h.verify(pk, m, b(j, string.concat(c, ".sigma"))), c);
            // The issuer contract's check of the combined answer.
            assertTrue(h.checkAnswer(pk, b(j, string.concat(c, ".request")), b(j, string.concat(c, ".response"))), c);
        }
        n = count(j, ".verify_refuse");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".verify_refuse", i);
            bytes memory key = b(j, string.concat(c, ".pk"));
            bytes memory m = b(j, string.concat(c, ".m"));
            bytes memory sigma = b(j, string.concat(c, ".sigma"));
            bool ok = h.verify(key, m, sigma);
            assertFalse(ok, c);
            uint8 got = h.checkG2(key);
            if (got == 0) got = h.checkG1(sigma);
            if (got == 0) got = PAIRING;
            assertEq(got, code(j, string.concat(c, ".error")), c);
        }
    }

    function test_answers() public view {
        string memory j = vm.readFile("../vectors/tickets.json");
        uint256 n = count(j, ".answers");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".answers", i);
            bytes memory key = b(j, string.concat(c, ".pk"));
            bytes memory req = b(j, string.concat(c, ".request"));
            bytes memory resp = b(j, string.concat(c, ".response"));
            bool ok = h.checkAnswer(key, req, resp);
            uint8 got = h.checkG1(resp);
            if (got == 0) got = h.checkG1(req);
            if (got == 0 && !ok) got = PAIRING;
            assertEq(got, code(j, string.concat(c, ".error")), c);
            assertEq(ok, got == 0, c);
        }
        // Each issuer's partial answer, against its public share.
        n = count(j, ".partials");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".partials", i);
            uint256 index = vm.parseJsonUint(j, string.concat(c, ".index"));
            bytes memory share = b(j, string.concat(at(".key.shares", index), ".pk"));
            bool ok = h.checkAnswer(share, b(j, string.concat(c, ".request")), b(j, string.concat(c, ".partial")));
            assertEq(ok, vm.parseJsonBool(j, string.concat(c, ".valid")), c);
        }
    }

    function test_batch() public view {
        string memory j = vm.readFile("../vectors/batch.json");
        bytes memory pk = b(j, ".pk");
        uint256 sets = count(j, ".sets");
        assertGt(sets, 0);
        for (uint256 s = 0; s < sets; s++) {
            string memory set = at(".sets", s);
            uint256 k = count(j, string.concat(set, ".items"));
            bytes[] memory ms = new bytes[](k);
            bytes[] memory sigmas = new bytes[](k);
            for (uint256 i = 0; i < k; i++) {
                string memory item = at(string.concat(set, ".items"), i);
                ms[i] = b(j, string.concat(item, ".m"));
                sigmas[i] = b(j, string.concat(item, ".sigma"));
            }
            (bool[] memory good, uint256[] memory coeffs) = h.batchTickets(pk, ms, sigmas);
            bool[] memory bad = new bool[](k);
            uint256 nb = count(j, string.concat(set, ".bad"));
            for (uint256 i = 0; i < nb; i++) {
                bad[vm.parseJsonUint(j, at(string.concat(set, ".bad"), i))] = true;
            }
            for (uint256 i = 0; i < k; i++) {
                bytes memory want = b(j, at(string.concat(set, ".coefficients"), i));
                assertEq(coeffs[i], uint256(uint128(bytes16(want))), set);
                assertEq(good[i], !bad[i], set);
            }
        }
    }

    function test_bindingRefusals() public view {
        string memory j = vm.readFile("../vectors/userop.json");
        uint256 n = count(j, ".refuse");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".refuse", i);
            uint8 got = h.binding(
                vm.parseJsonBytes32(j, string.concat(c, ".hash")),
                b(j, string.concat(c, ".signature")),
                vm.parseJsonAddress(j, string.concat(c, ".kappa"))
            );
            assertEq(got, bindingCode(j, string.concat(c, ".error")), c);
        }
    }

    // ------------------------------------------------------------------
    // The issuer and the paymaster, at the vectors' own addresses
    // ------------------------------------------------------------------

    /// Deploys EntryPoint v0.9.0 and the issuer at the addresses the vectors
    /// were made for, on the vectors' chain.
    function chain(string memory j, string memory terms) internal returns (TicketIssuer issuer) {
        string memory u = vm.readFile("../vectors/userop.json");
        vm.chainId(vm.parseJsonUint(j, string.concat(terms, ".chain_id")));
        address ep = vm.parseJsonAddress(u, ".entry_point");
        deployCodeTo("EntryPoint.sol:EntryPoint", ep);
        address at_ = vm.parseJsonAddress(j, string.concat(terms, ".issuer"));
        deployCodeTo(
            "TicketIssuer.sol:TicketIssuer",
            abi.encode(IEntryPoint(ep), type(TicketPaymaster).creationCode, bytes(""), uint256(4), uint256(4)),
            at_
        );
        issuer = TicketIssuer(payable(at_));
    }

    /// Registers the key of `terms` and puts its ERC-4337 payer's code at
    /// `payer`, the address the vectors name.
    function payerAt(TicketIssuer issuer, string memory j, string memory terms, address payer)
        internal
        returns (bytes32 chi)
    {
        chi = issuer.register{value: 1}(
            uint8(vm.parseJsonUint(j, string.concat(terms, ".scheme"))),
            b(j, string.concat(terms, ".pk")),
            uint64(vm.parseJsonUint(j, string.concat(terms, ".start"))),
            uint64(vm.parseJsonUint(j, string.concat(terms, ".end"))),
            vm.parseJsonUint(j, string.concat(terms, ".denomination")),
            vm.parseJsonUint(j, string.concat(terms, ".fee")),
            10,
            1
        );
        address deployed = issuer.deployPayer(chi, 1);
        vm.etch(payer, deployed.code);
    }

    function test_messages() public {
        string memory j = vm.readFile("../vectors/messages.json");
        TicketIssuer issuer = chain(j, ".cases[0].terms");
        uint256 n = count(j, ".cases");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".cases", i);
            string memory terms = string.concat(c, ".terms");
            bytes32 chi = vm.parseJsonBytes32(j, string.concat(c, ".chi"));
            assertEq(keccak256(b(j, string.concat(c, ".chi_preimage"))), chi, c);
            assertEq(
                issuer.chiOf(
                    uint8(vm.parseJsonUint(j, string.concat(terms, ".scheme"))),
                    b(j, string.concat(terms, ".pk")),
                    uint64(vm.parseJsonUint(j, string.concat(terms, ".start"))),
                    uint64(vm.parseJsonUint(j, string.concat(terms, ".end"))),
                    vm.parseJsonUint(j, string.concat(terms, ".denomination")),
                    vm.parseJsonUint(j, string.concat(terms, ".fee"))
                ),
                chi,
                c
            );
            address payer = vm.parseJsonAddress(j, string.concat(c, ".payer"));
            (address registrant,,,,,,,,) = issuer.keyOf(chi);
            if (registrant == address(0)) {
                // Each registrant may hold one key per window, scheme and D.
                vm.deal(address(uint160(0x1000 + i)), 1);
                vm.prank(address(uint160(0x1000 + i)));
                assertEq(payerAt(issuer, j, terms, payer), chi, c);
            } else {
                vm.etch(payer, issuer.payerOf(chi, 1).code);
            }
            bool slot = !isNull(j, string.concat(c, ".slot"));
            bytes memory m = TicketPaymaster(payable(payer))
                .message(
                    slot ? 2 : 1,
                    vm.parseJsonAddress(j, string.concat(c, ".kappa")),
                    vm.parseJsonBytes32(j, string.concat(c, ".rho")),
                    slot ? vm.parseJsonAddress(j, string.concat(c, ".slot.sender")) : address(0),
                    slot ? vm.parseJsonUint(j, string.concat(c, ".slot.nonce")) : 0
                );
            assertEq(m, b(j, string.concat(c, ".m")), c);
        }
    }

    function op(string memory u, string memory c) internal pure returns (PackedUserOperation memory o) {
        string memory p = string.concat(c, ".op");
        o.sender = vm.parseJsonAddress(u, string.concat(p, ".sender"));
        o.nonce = vm.parseJsonUint(u, string.concat(p, ".nonce"));
        o.initCode = b(u, string.concat(p, ".init_code"));
        o.callData = b(u, string.concat(p, ".call_data"));
        o.accountGasLimits = vm.parseJsonBytes32(u, string.concat(p, ".account_gas_limits"));
        o.preVerificationGas = vm.parseJsonUint(u, string.concat(p, ".pre_verification_gas"));
        o.gasFees = vm.parseJsonBytes32(u, string.concat(p, ".gas_fees"));
        o.paymasterAndData = b(u, string.concat(p, ".paymaster_and_data"));
        o.signature = b(u, string.concat(p, ".signature"));
    }

    /// Each operation's userOpHash from EntryPoint v0.9.0 itself, and the
    /// ticket paymaster's validation of it: the ticket verifies, kappa's
    /// signature binds it, and a second spend is refused.
    function test_userOpsThroughThePaymaster() public {
        string memory t = vm.readFile("../vectors/tickets.json");
        string memory u = vm.readFile("../vectors/userop.json");
        TicketIssuer issuer = chain(t, ".key.terms");
        address payer = vm.parseJsonAddress(t, ".cases[0].path.payer");
        bytes32 chi = payerAt(issuer, t, ".key.terms", payer);
        assertEq(chi, vm.parseJsonBytes32(t, ".key.chi"));
        IEntryPoint ep = IEntryPoint(vm.parseJsonAddress(u, ".entry_point"));
        TicketPaymaster pm = TicketPaymaster(payable(payer));
        uint256 d = pm.DENOMINATION();
        uint256 n = count(u, ".cases");
        assertGt(n, 0);
        for (uint256 i = 0; i < n; i++) {
            string memory c = at(".cases", i);
            PackedUserOperation memory o = op(u, c);
            if (!isNull(u, string.concat(c, ".delegate"))) {
                vm.etch(o.sender, abi.encodePacked(hex"ef0100", vm.parseJsonAddress(u, string.concat(c, ".delegate"))));
            }
            bytes32 hash = ep.getUserOpHash(o);
            assertEq(hash, vm.parseJsonBytes32(u, string.concat(c, ".user_op_hash")), c);

            vm.prank(address(ep));
            (bytes memory ctx, uint256 vd) = pm.validatePaymasterUserOp(o, hash, d);
            assertEq(uint160(vd), 0, c); // not SIG_VALIDATION_FAILED
            assertEq(uint48(vd >> 160), pm.VALID_UNTIL(), c);
            assertEq(uint48(vd >> 208), pm.VALID_AFTER(), c);
            assertEq(ctx, abi.encode(o.sender, d, uint256(uint128(bytes16(_slice(o.paymasterAndData, 36, 16))))), c);
            assertTrue(pm.spent(vm.parseJsonAddress(u, string.concat(c, ".kappa"))), c);

            // The same ticket again: refused as spent.
            vm.prank(address(ep));
            vm.expectRevert(
                abi.encodeWithSelector(
                    TicketPaymaster.TicketSpent.selector, vm.parseJsonAddress(u, string.concat(c, ".kappa"))
                )
            );
            pm.validatePaymasterUserOp(o, hash, d);
        }
        assertEq(pm.redeemed(), n);
    }

    function _slice(bytes memory data, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = data[start + i];
        }
    }
}
