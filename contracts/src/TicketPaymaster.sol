// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BasePaymaster} from "account-abstraction/core/BasePaymaster.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {UserOperationLib} from "account-abstraction/core/UserOperationLib.sol";
import {_packValidationData} from "account-abstraction/core/Helpers.sol";
import {Bls12381} from "./Bls12381.sol";
import {Binding} from "./Binding.sol";

/// What a payer learns from the issuer contract while it is being deployed.
interface IPayerConfig {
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
        );
}

/// What the issuer contract reads from every payer.
interface ITicketPayer {
    /// Every redemption this payer has paid for.
    function redeemed() external view returns (uint256);
    /// The one-time key of a key-mode ticket for this payer that verifies
    /// and is not spent here, or zero.
    function unspentKey(bytes calldata pay) external view returns (address);
}

/// @title The ERC-4337 ticket paymaster, for EntryPoint v0.9.0
/// @notice docs/spec/06-route-4337.md. One per key: the issuer contract deploys
/// it with CREATE2 and no constructor arguments, so its address follows from
/// the key's identifier alone, and it reads the key's terms from the issuer
/// while it is constructed, into its code.
contract TicketPaymaster is BasePaymaster, ITicketPayer {
    using UserOperationLib for PackedUserOperation;

    uint8 internal constant KEY_MODE = 0x01;
    uint8 internal constant SLOT_MODE = 0x02;
    uint256 internal constant PAY_LENGTH = 181;

    /// h: a bound on the EntryPoint's gas after `postOp` that is still
    /// charged to the operation (docs/spec/06-route-4337.md, section 4),
    /// measured against EntryPoint v0.9.0 in results/phase-2/postop-overhead.json.
    uint256 public constant POSTOP_OVERHEAD = 10000;

    bytes32 public immutable CHI;
    uint256 public immutable DENOMINATION;
    uint48 public immutable VALID_AFTER;
    uint48 public immutable VALID_UNTIL;
    bytes32 private immutable PK0;
    bytes32 private immutable PK1;
    bytes32 private immutable PK2;
    bytes32 private immutable PK3;
    bytes32 private immutable PK4;
    bytes32 private immutable PK5;
    bytes32 private immutable PK6;
    bytes32 private immutable PK7;

    /// Key mode's record of spent one-time keys.
    mapping(address => bool) public spent;
    /// Every redemption this payer has paid for, in both modes.
    uint256 public redeemed;

    error CostAboveDenomination(uint256 maxCost, uint256 denomination);
    error PayLength(uint256 length);
    error BadMode(uint8 mode);
    error TicketInvalid();
    error TicketUnbound(uint8 code);
    error TicketSpent(address kappa);
    error OnlyEntryPointSends();

    event Redeemed(address indexed kappa, uint8 mode, address indexed sender);
    event Credited(address indexed sender, uint256 credit, uint256 actualGasCost, uint256 feePerGas);

    constructor() BasePaymaster(_entryPointOf(msg.sender), msg.sender) {
        (, bytes32 chi, bytes memory key, uint256 d, uint48 validAfter, uint48 validUntil) =
            IPayerConfig(msg.sender).payerConfig();
        require(key.length == 256, "TicketPaymaster: pk");
        CHI = chi;
        DENOMINATION = d;
        VALID_AFTER = validAfter;
        VALID_UNTIL = validUntil;
        bytes32[8] memory w;
        assembly ("memory-safe") {
            let src := add(key, 32)
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } { mstore(add(w, mul(i, 32)), mload(add(src, mul(i, 32)))) }
        }
        PK0 = w[0];
        PK1 = w[1];
        PK2 = w[2];
        PK3 = w[3];
        PK4 = w[4];
        PK5 = w[5];
        PK6 = w[6];
        PK7 = w[7];
    }

    function _entryPointOf(address issuer) private view returns (IEntryPoint ep) {
        (ep,,,,,) = IPayerConfig(issuer).payerConfig();
    }

    /// The key, in EIP-2537's G2 encoding.
    function pk() public view returns (bytes memory) {
        return abi.encodePacked(PK0, PK1, PK2, PK3, PK4, PK5, PK6, PK7);
    }

    /// The message a ticket for this payer signs (docs/spec/01-ticket.md,
    /// section 2). In slot mode it names the operation's sender and nonce.
    function message(uint8 mode, address kappa, bytes32 rho, address sender, uint256 nonce)
        public
        view
        returns (bytes memory)
    {
        if (mode == KEY_MODE) return abi.encodePacked(uint8(1), CHI, address(this), mode, kappa, rho);
        if (mode == SLOT_MODE) return abi.encodePacked(uint8(1), CHI, address(this), mode, kappa, rho, sender, nonce);
        revert BadMode(mode);
    }

    /// @inheritdoc ITicketPayer
    function unspentKey(bytes calldata pay) external view returns (address) {
        if (pay.length != PAY_LENGTH || uint8(pay[0]) != KEY_MODE) return address(0);
        address kappa = address(bytes20(pay[1:21]));
        if (spent[kappa]) return address(0);
        bytes memory m = message(KEY_MODE, kappa, bytes32(pay[21:53]), address(0), 0);
        return Bls12381.verify(pk(), m, pay[53:181]) ? kappa : address(0);
    }

    function _validatePaymasterUserOp(PackedUserOperation calldata op, bytes32 opHash, uint256 maxCost)
        internal
        override
        returns (bytes memory context, uint256 validationData)
    {
        if (maxCost > DENOMINATION) revert CostAboveDenomination(maxCost, DENOMINATION);
        bytes calldata pmd = op.paymasterAndData;
        bytes calldata pay = UserOperationLib.getSignedPaymasterData(pmd);
        if (pay.length != PAY_LENGTH) revert PayLength(pay.length);
        uint8 mode = uint8(pay[0]);
        address kappa = address(bytes20(pay[1:21]));
        bytes32 rho = bytes32(pay[21:53]);
        bytes memory m = message(mode, kappa, rho, op.sender, op.nonce);
        if (!Bls12381.verify(pk(), m, pay[53:181])) revert TicketInvalid();

        uint8 code = Binding.check(opHash, UserOperationLib.getPaymasterSignature(pmd), kappa);
        if (code == Binding.WRONG_SIGNER || code == Binding.RECOVER) {
            // A signature that does not match: ERC-4337's SIG_VALIDATION_FAILED.
            return ("", _packValidationData(true, VALID_UNTIL, VALID_AFTER));
        }
        if (code != Binding.OK) revert TicketUnbound(code);

        if (mode == KEY_MODE) {
            if (spent[kappa]) revert TicketSpent(kappa);
            spent[kappa] = true;
        }
        unchecked {
            redeemed++;
        }
        emit Redeemed(kappa, mode, op.sender);
        context = abi.encode(op.sender, maxCost, op.unpackPostOpGasLimit());
        validationData = _packValidationData(false, VALID_UNTIL, VALID_AFTER);
    }

    /// Credits what the operation leaves of D to the sender's own deposit:
    /// D - min(maxCost, c + (g + h) * p), capped by this payer's deposit.
    function _postOp(PostOpMode, bytes calldata context, uint256 actualGasCost, uint256 feePerGas) internal override {
        (address sender, uint256 maxCost, uint256 postOpGas) = abi.decode(context, (address, uint256, uint256));
        uint256 bound = actualGasCost + (postOpGas + POSTOP_OVERHEAD) * feePerGas;
        if (bound > maxCost) bound = maxCost;
        uint256 credit = DENOMINATION - bound;
        IEntryPoint ep = entryPoint();
        uint256 deposit = ep.balanceOf(address(this));
        if (credit > deposit) credit = deposit;
        if (credit != 0) {
            ep.withdrawTo(payable(address(this)), credit);
            ep.depositTo{value: credit}(sender);
        }
        emit Credited(sender, credit, actualGasCost, feePerGas);
    }

    /// Only the EntryPoint sends value here, as the credit on its way out.
    receive() external payable {
        if (msg.sender != address(entryPoint())) revert OnlyEntryPointSends();
    }
}
