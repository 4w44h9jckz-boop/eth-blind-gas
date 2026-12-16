// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {BasePaymaster} from "account-abstraction/core/BasePaymaster.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {UserOperationLib} from "account-abstraction/core/UserOperationLib.sol";
import {_packValidationData} from "account-abstraction/core/Helpers.sol";
import {IPayerConfig, ITicketPayer} from "./TicketPaymaster.sol";
import {ForsVerifier} from "./ForsVerifier.sol";
import {Binding} from "./Binding.sol";

/// @title The ERC-4337 paymaster for scheme 0x05 tickets, for EntryPoint v0.9.0
/// @notice docs/spec/10-hash-ticket.md, section 6. TicketPaymaster with the
/// pairing check replaced by ForsVerifier: the message, the binding, the
/// spent rule, the credit and the payer's terms are TicketPaymaster's, read
/// from its deployer as TicketPaymaster reads them. pay is
/// `mode || kappa || rho || sigma`, with sigma's length fixed by the key's
/// shape. The issuer contract does not deploy it yet (section 8 of the spec).
contract HashTicketPaymaster is BasePaymaster, ITicketPayer {
    using UserOperationLib for PackedUserOperation;

    uint8 internal constant KEY_MODE = 0x01;
    uint8 internal constant SLOT_MODE = 0x02;

    /// TicketPaymaster's bound h, as measured in results/phase-2/postop-overhead.json.
    uint256 public constant POSTOP_OVERHEAD = 10000;

    bytes32 public immutable CHI;
    uint256 public immutable DENOMINATION;
    uint48 public immutable VALID_AFTER;
    uint48 public immutable VALID_UNTIL;
    /// 53 bytes of mode, kappa and rho, then sigma.
    uint256 public immutable PAY_LENGTH;
    bytes32 private immutable PK0;
    bytes32 private immutable PK1;

    mapping(address => bool) public spent;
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
        require(key.length == ForsVerifier.PK_BYTES, "HashTicketPaymaster: pk");
        CHI = chi;
        DENOMINATION = d;
        VALID_AFTER = validAfter;
        VALID_UNTIL = validUntil;
        PAY_LENGTH = 53 + ForsVerifier.sigmaBytes(uint8(key[0]), uint8(key[1]));
        bytes32 w0;
        bytes32 w1;
        assembly ("memory-safe") {
            w0 := mload(add(key, 32))
            w1 := mload(add(key, 64))
        }
        PK0 = w0;
        PK1 = w1 & bytes32(uint256(type(uint80).max) << 176);
    }

    function _entryPointOf(address issuer) private view returns (IEntryPoint ep) {
        (ep,,,,,) = IPayerConfig(issuer).payerConfig();
    }

    /// The key: 42 bytes.
    function pk() public view returns (bytes memory) {
        return abi.encodePacked(PK0, bytes10(PK1));
    }

    /// The message a ticket for this payer signs: TicketPaymaster's.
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
        return ForsVerifier.verify(pk(), m, pay[53:]) ? kappa : address(0);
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
        if (!ForsVerifier.verify(pk(), m, pay[53:])) revert TicketInvalid();

        uint8 code = Binding.check(opHash, UserOperationLib.getPaymasterSignature(pmd), kappa);
        if (code == Binding.WRONG_SIGNER || code == Binding.RECOVER) {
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

    /// TicketPaymaster's credit: D - min(maxCost, c + (g + h) * p) to the
    /// sender's deposit, capped by this payer's deposit.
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

    receive() external payable {
        if (msg.sender != address(entryPoint())) revert OnlyEntryPointSends();
    }
}
