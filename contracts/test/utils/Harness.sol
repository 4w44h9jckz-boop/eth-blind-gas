// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Bls12381} from "../../src/Bls12381.sol";
import {Binding} from "../../src/Binding.sol";

/// Exposes the libraries as external calls, for the vectors and for gas.
contract Harness {
    function checkG1(bytes memory p) external view returns (uint8) {
        return Bls12381.checkG1(p);
    }

    function checkG2(bytes memory p) external view returns (uint8) {
        return Bls12381.checkG2(p);
    }

    function hashToG1(bytes memory m) external view returns (bytes memory) {
        return Bls12381.hashToG1(m);
    }

    function verify(bytes memory pk, bytes memory m, bytes memory sigma) external view returns (bool) {
        return Bls12381.verify(pk, m, sigma);
    }

    function checkAnswer(bytes memory pk, bytes memory req, bytes memory resp) external view returns (bool) {
        return Bls12381.checkAnswer(pk, req, resp);
    }

    /// A batch of tickets: items are m || sigma (docs/spec/02-schemes.md).
    function batchTickets(bytes memory pk, bytes[] memory ms, bytes[] memory sigmas)
        external
        view
        returns (bool[] memory good, uint256[] memory coefficients)
    {
        uint256 k = ms.length;
        bytes memory transcript = bytes.concat(Bls12381.BATCH_TAG, pk);
        bytes[] memory rights = new bytes[](k);
        bool[] memory skip = new bool[](k);
        for (uint256 i = 0; i < k; i++) {
            transcript = bytes.concat(transcript, ms[i], sigmas[i]);
            rights[i] = Bls12381.hashToG1(ms[i]);
            skip[i] = Bls12381.shapeG1(sigmas[i]) != Bls12381.OK;
        }
        bytes32 seed = keccak256(transcript);
        coefficients = new uint256[](k);
        for (uint256 i = 0; i < k; i++) {
            coefficients[i] = Bls12381.coefficient(seed, i);
        }
        good = Bls12381.batch(pk, seed, sigmas, rights, skip);
    }

    function binding(bytes32 hash, bytes calldata sig, address kappa) external pure returns (uint8) {
        return Binding.check(hash, sig, kappa);
    }

    // Gas of each check, measured inside the call.

    function hashToG1Gas(bytes memory m) external view returns (uint256 used) {
        uint256 g = gasleft();
        Bls12381.hashToG1(m);
        used = g - gasleft();
    }

    function verifyGas(bytes memory pk, bytes memory m, bytes memory sigma) external view returns (uint256 used) {
        uint256 g = gasleft();
        bool ok = Bls12381.verify(pk, m, sigma);
        used = g - gasleft();
        require(ok, "verify");
    }

    function checkAnswerGas(bytes memory pk, bytes memory req, bytes memory resp) external view returns (uint256 used) {
        uint256 g = gasleft();
        bool ok = Bls12381.checkAnswer(pk, req, resp);
        used = g - gasleft();
        require(ok, "checkAnswer");
    }

    function checkG1Gas(bytes memory p) external view returns (uint256 used) {
        uint256 g = gasleft();
        uint8 c = Bls12381.checkG1(p);
        used = g - gasleft();
        require(c == 0, "checkG1");
    }

    function checkG2Gas(bytes memory p) external view returns (uint256 used) {
        uint256 g = gasleft();
        uint8 c = Bls12381.checkG2(p);
        used = g - gasleft();
        require(c == 0, "checkG2");
    }

    /// The weighted check of a batch of answers, as the issuer runs it.
    function batchAnswersGas(bytes memory pk, bytes[] memory reqs, bytes[] memory resps)
        external
        view
        returns (uint256 used, uint256 passed)
    {
        uint256 g = gasleft();
        uint256 k = reqs.length;
        bytes memory transcript = bytes.concat(Bls12381.BATCH_TAG, pk);
        bool[] memory skip = new bool[](k);
        for (uint256 i = 0; i < k; i++) {
            transcript = bytes.concat(transcript, reqs[i], resps[i]);
        }
        bool[] memory good = Bls12381.batch(pk, keccak256(transcript), resps, reqs, skip);
        used = g - gasleft();
        for (uint256 i = 0; i < k; i++) {
            if (good[i]) passed++;
        }
    }

    function bindingGas(bytes32 hash, bytes calldata sig, address kappa) external view returns (uint256 used) {
        uint256 g = gasleft();
        uint8 c = Binding.check(hash, sig, kappa);
        used = g - gasleft();
        require(c == 0, "binding");
    }
}
