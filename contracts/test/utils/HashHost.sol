// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IPayerConfig} from "../../src/TicketPaymaster.sol";
import {HashTicketPaymaster} from "../../src/HashTicketPaymaster.sol";
import {ForsVerifier} from "../../src/ForsVerifier.sol";

/// Stands in for the issuer contract for Phase 7: it serves `payerConfig`
/// to a HashTicketPaymaster while deploying it with CREATE2 at the key's
/// identifier, funds its deposit and stake, and computes chi as
/// TicketIssuer.chiOf does, with scheme 0x05. It sells nothing: a 0x05
/// ticket is bought off chain (docs/spec/10-hash-ticket.md, section 8).
contract HashHost is IPayerConfig {
    uint8 public constant SCHEME_FORS = 0x05;
    uint32 public constant UNSTAKE_DELAY = 1 days;

    IEntryPoint public immutable ENTRY_POINT;
    bytes32 private _chi;
    bytes private _pk;
    uint256 private _d;
    uint48 private _after;
    uint48 private _until;

    constructor(IEntryPoint ep) {
        ENTRY_POINT = ep;
    }

    function chiOf(uint8 scheme, bytes memory pk, uint64 start, uint64 end, uint256 denomination, uint256 fee)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(block.chainid, address(this), scheme, keccak256(pk), start, end, denomination, fee)
        );
    }

    /// Deploys the payer for a key and puts `deposit` in the EntryPoint for
    /// it and `stake` as its stake.
    function deploy(bytes calldata pk, uint64 start, uint64 end, uint256 d, uint256 fee, uint256 stake)
        external
        payable
        returns (HashTicketPaymaster pm, bytes32 chi)
    {
        chi = chiOf(SCHEME_FORS, pk, start, end, d, fee);
        (_chi, _pk, _d, _after, _until) = (chi, pk, d, uint48(start) - 1, uint48(end));
        pm = new HashTicketPaymaster{salt: chi}();
        _chi = bytes32(0);
        if (stake != 0) pm.addStake{value: stake}(UNSTAKE_DELAY);
        pm.deposit{value: msg.value - stake}();
    }

    function payerConfig()
        external
        view
        returns (
            IEntryPoint entryPoint,
            bytes32 chi,
            bytes memory pk,
            uint256 denomination,
            uint48 validAfter,
            uint48 validUntil
        )
    {
        require(_chi != bytes32(0), "HashHost: not deploying");
        return (ENTRY_POINT, _chi, _pk, _d, _after, _until);
    }
}

/// The check alone, for its gas.
contract ForsCheck {
    function verifyGas(bytes memory pk, bytes memory m, bytes calldata sigma)
        external
        view
        returns (bool ok, uint256 used)
    {
        uint256 g = gasleft();
        ok = ForsVerifier.verify(pk, m, sigma);
        used = g - gasleft();
    }

    function verify(bytes memory pk, bytes memory m, bytes calldata sigma) external pure returns (bool) {
        return ForsVerifier.verify(pk, m, sigma);
    }
}
