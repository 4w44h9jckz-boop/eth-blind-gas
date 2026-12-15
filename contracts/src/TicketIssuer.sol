// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {Bls12381} from "./Bls12381.sol";
import {IPayerConfig, ITicketPayer} from "./TicketPaymaster.sol";

/// Stake calls the issuer makes on an ERC-4337 payer it owns.
interface IStakeable {
    function addStake(uint32 unstakeDelaySec) external payable;
    function unlockStake() external;
    function withdrawStake(address payable to) external;
}

/// @title The issuer contract
/// @notice docs/spec/03-issuance.md and 04-escrow-and-caps.md. Keys are
/// registered with a bond; tickets are bought for exactly D + f and settled
/// only against an answer checked on chain; D goes to the key's pot, which no
/// one withdraws, and refills the key's payers up to K * D each. The bond
/// returns to the registrant after the key's window, unless a forgery was
/// shown, which burns it.
contract TicketIssuer is IPayerConfig {
    uint8 public constant SCHEME_BLS = 0x01;
    uint8 public constant ROUTE_4337 = 0x01;
    uint8 public constant ROUTE_FRAMES = 0x02;

    /// G: the grace period after a key's window in which its tickets can
    /// still be spent (docs/spec/01-ticket.md, section 1). Proposed in
    /// results/phase-2/parameters.json.
    uint64 public constant GRACE = 1 days;
    /// How long a key's bond is held after end + G, so that a forgery can
    /// still be shown with the tickets left unspent.
    uint64 public constant BOND_HOLD = 7 days;
    /// ERC-7562's MIN_UNSTAKE_DELAY, for the stake of ERC-4337 payers.
    uint32 public constant UNSTAKE_DELAY = 1 days;

    uint8 internal constant OPEN = 1;
    uint8 internal constant ANSWERED = 2;
    uint8 internal constant EXPIRED = 3;

    IEntryPoint public immutable entryPoint;
    /// Each route's payer template: a data contract whose code is 0x00
    /// followed by the payer's init code.
    address internal immutable TEMPLATE_4337;
    address internal immutable TEMPLATE_FRAMES;
    bytes32 public immutable INIT_CODE_HASH_4337;
    bytes32 public immutable INIT_CODE_HASH_FRAMES;
    /// K per route: a payer holds at most K * D after a refill.
    uint256 public immutable CAP_4337;
    uint256 public immutable CAP_FRAMES;

    struct Key {
        address registrant;
        uint8 scheme;
        bool compromised;
        bool tripped;
        uint64 start;
        uint64 end;
        uint64 expiry; // B, in blocks
        uint64 open; // requests bought, neither answered nor expired
        uint256 denomination; // D
        uint256 fee; // f
        uint256 burn; // b
        uint256 bond;
        uint256 pot;
        uint256 fees;
        uint256 issued;
        bytes pk;
    }

    struct Request {
        bytes32 chi;
        address buyer;
        uint64 blockNumber;
        uint8 state;
        bytes32 requestHash;
    }

    struct Payer {
        bytes32 chi;
        uint8 route;
        uint64 refilledAt; // the block of the last refill, plus one
        address staker;
    }

    mapping(bytes32 => Key) internal _keys;
    mapping(address => bytes32[]) internal _keysOf;
    mapping(bytes32 => mapping(uint8 => address)) public payerOf;
    mapping(address => Payer) public payers;
    mapping(uint256 => Request) public requests;
    uint256 public nextRequest;
    /// Refunds a buyer's address would not take, held for it to withdraw.
    mapping(address => uint256) public owed;

    bytes32 private transient _deployingChi;

    error UnknownScheme(uint8 scheme);
    error BadKey(uint8 code);
    error BadTerms();
    error BondTooSmall(uint256 bond, uint256 burn);
    error KeyExists(bytes32 chi);
    error Overlap(bytes32 other);
    error UnknownKey(bytes32 chi);
    error NotRegistrant();
    error OutsideWindow();
    error WrongPayment(uint256 sent, uint256 price);
    error KeyStopped(bytes32 chi);
    error KeyUnbonded(bytes32 chi);
    error BadRequest(uint8 code);
    error Lengths();
    error RequestMismatch(uint256 id);
    error NotOpen(uint256 id);
    error TooEarly(uint256 id, uint256 expiresAfter);
    error UnknownRoute(uint8 route);
    error PayerExists(address payer);
    error UnknownPayer(address payer);
    error OncePerBlock(address payer);
    error TopUpClosed(address payer);
    error NotStaker();
    error TransferFailed();
    error NotDistinct();
    error NotUnspent(uint256 index);
    error NoForgery(uint256 redeemed, uint256 presented, uint256 issued);
    error BondHeld(uint256 until);
    error RequestsOpen(uint256 open);

    event Registered(
        bytes32 indexed chi,
        address indexed registrant,
        uint8 scheme,
        bytes pk,
        uint64 start,
        uint64 end,
        uint256 denomination,
        uint256 fee,
        uint64 expiry,
        uint256 burn,
        uint256 bond
    );
    event PayerDeployed(bytes32 indexed chi, uint8 indexed route, address payer, uint256 stake);
    event Bought(uint256 indexed id, bytes32 indexed chi, address indexed buyer, bytes request);
    event Answered(uint256 indexed id, bytes32 indexed chi, bytes response);
    event AnswerRefused(uint256 indexed id, bytes32 indexed chi);
    event Expired(uint256 indexed id, bytes32 indexed chi, uint256 burned);
    event ToppedUp(address indexed payer, bytes32 indexed chi, uint256 amount);
    event Tripped(bytes32 indexed chi, uint256 redeemed, uint256 issued, uint256 burned);
    event Compromised(bytes32 indexed chi);
    event ForgeryProven(bytes32 indexed chi, address indexed payer, uint256 presented);
    event BondWithdrawn(bytes32 indexed chi, uint256 amount);
    event FeesWithdrawn(bytes32 indexed chi, uint256 amount);

    constructor(
        IEntryPoint entryPoint_,
        bytes memory template4337,
        bytes memory templateFrames,
        uint256 cap4337,
        uint256 capFrames
    ) {
        entryPoint = entryPoint_;
        TEMPLATE_4337 = _store(template4337);
        TEMPLATE_FRAMES = _store(templateFrames);
        INIT_CODE_HASH_4337 = keccak256(template4337);
        INIT_CODE_HASH_FRAMES = keccak256(templateFrames);
        CAP_4337 = cap4337;
        CAP_FRAMES = capFrames;
    }

    // ------------------------------------------------------------------
    // Keys
    // ------------------------------------------------------------------

    /// The identifier of a key (docs/spec/01-ticket.md, section 1).
    function chiOf(uint8 scheme, bytes memory pk, uint64 start, uint64 end, uint256 denomination, uint256 fee)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(block.chainid, address(this), scheme, keccak256(pk), start, end, denomination, fee)
        );
    }

    function register(
        uint8 scheme,
        bytes calldata pk,
        uint64 start,
        uint64 end,
        uint256 denomination,
        uint256 fee,
        uint64 expiry,
        uint256 burn
    ) external payable returns (bytes32 chi) {
        if (scheme != SCHEME_BLS) revert UnknownScheme(scheme);
        uint8 code = Bls12381.checkG2(pk);
        if (code != Bls12381.OK) revert BadKey(code);
        if (start == 0 || start >= end || denomination == 0 || expiry == 0 || burn == 0) revert BadTerms();
        if (msg.value < burn) revert BondTooSmall(msg.value, burn);
        chi = chiOf(scheme, pk, start, end, denomination, fee);
        if (_keys[chi].registrant != address(0)) revert KeyExists(chi);
        bytes32[] storage mine = _keysOf[msg.sender];
        for (uint256 i = 0; i < mine.length; i++) {
            Key storage o = _keys[mine[i]];
            if (o.scheme == scheme && o.denomination == denomination && o.start < end && start < o.end) {
                revert Overlap(mine[i]);
            }
        }
        Key storage k = _keys[chi];
        k.registrant = msg.sender;
        k.scheme = scheme;
        k.start = start;
        k.end = end;
        k.expiry = expiry;
        k.denomination = denomination;
        k.fee = fee;
        k.burn = burn;
        k.bond = msg.value;
        k.pk = pk;
        mine.push(chi);
        emit Registered(chi, msg.sender, scheme, pk, start, end, denomination, fee, expiry, burn, msg.value);
    }

    /// A key's terms and counts, without its public key.
    function keyOf(bytes32 chi)
        external
        view
        returns (
            address registrant,
            uint64 start,
            uint64 end,
            uint256 denomination,
            uint256 fee,
            uint256 bond,
            uint256 pot,
            uint256 issued,
            bool stopped
        )
    {
        Key storage k = _keys[chi];
        return
            (k.registrant, k.start, k.end, k.denomination, k.fee, k.bond, k.pot, k.issued, k.tripped || k.compromised);
    }

    function pkOf(bytes32 chi) external view returns (bytes memory) {
        return _keys[chi].pk;
    }

    function feesOf(bytes32 chi) external view returns (uint256) {
        return _keys[chi].fees;
    }

    function declareCompromised(bytes32 chi) external {
        Key storage k = _known(chi);
        if (msg.sender != k.registrant) revert NotRegistrant();
        k.compromised = true;
        emit Compromised(chi);
    }

    function withdrawFees(bytes32 chi) external {
        Key storage k = _known(chi);
        if (msg.sender != k.registrant) revert NotRegistrant();
        uint256 amount = k.fees;
        k.fees = 0;
        _send(msg.sender, amount);
        emit FeesWithdrawn(chi, amount);
    }

    // ------------------------------------------------------------------
    // Payers
    // ------------------------------------------------------------------

    /// Where a key's payer for a route is, or will be, deployed.
    function payerAddress(bytes32 chi, uint8 route) public view returns (address) {
        bytes32 h = route == ROUTE_4337 ? INIT_CODE_HASH_4337 : INIT_CODE_HASH_FRAMES;
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), _salt(chi, route), h)))));
    }

    /// Deploys a key's payer for a route. On the ERC-4337 route the call's
    /// value becomes the payer's EntryPoint stake.
    function deployPayer(bytes32 chi, uint8 route) external payable returns (address payer) {
        _known(chi);
        address template = route == ROUTE_4337 ? TEMPLATE_4337 : route == ROUTE_FRAMES ? TEMPLATE_FRAMES : address(0);
        if (template == address(0) || template.code.length <= 1) revert UnknownRoute(route);
        if (payerOf[chi][route] != address(0)) revert PayerExists(payerOf[chi][route]);
        bytes memory initCode = new bytes(template.code.length - 1);
        assembly ("memory-safe") {
            extcodecopy(template, add(initCode, 32), 1, mload(initCode))
        }
        bytes32 salt = _salt(chi, route);
        _deployingChi = chi;
        assembly ("memory-safe") {
            payer := create2(0, add(initCode, 32), mload(initCode), salt)
        }
        _deployingChi = bytes32(0);
        require(payer != address(0), "TicketIssuer: deploy");
        payerOf[chi][route] = payer;
        payers[payer] = Payer(chi, route, 0, msg.sender);
        if (msg.value != 0) {
            if (route != ROUTE_4337) revert UnknownRoute(route);
            IStakeable(payer).addStake{value: msg.value}(UNSTAKE_DELAY);
        }
        emit PayerDeployed(chi, route, payer, msg.value);
    }

    /// Read by a payer in its constructor.
    function payerConfig()
        external
        view
        returns (
            IEntryPoint entryPoint_,
            bytes32 chi,
            bytes memory pk,
            uint256 denomination,
            uint48 validAfter,
            uint48 validUntil
        )
    {
        chi = _deployingChi;
        require(chi != bytes32(0), "TicketIssuer: not deploying");
        Key storage k = _keys[chi];
        // The EntryPoint accepts validAfter < now <= validUntil, so a ticket
        // spends from `start` to `end + G`, both included.
        return (entryPoint, chi, k.pk, k.denomination, uint48(k.start) - 1, uint48(k.end + GRACE));
    }

    /// After the key's spending window, whoever staked a payer starts its
    /// unstake delay, and then takes the stake back.
    function unlockStake(address payer) external {
        Payer storage p = _payer(payer);
        if (msg.sender != p.staker) revert NotStaker();
        if (block.timestamp <= _keys[p.chi].end + GRACE) revert OutsideWindow();
        IStakeable(payer).unlockStake();
    }

    function withdrawStake(address payer) external {
        Payer storage p = _payer(payer);
        if (msg.sender != p.staker) revert NotStaker();
        IStakeable(payer).withdrawStake(payable(msg.sender));
    }

    /// Refills a payer from its key's pot, up to K * D, once a block, until
    /// the key's spending window ends. Trips the breaker instead, and burns
    /// the bond, if the key's payers have together redeemed more tickets
    /// than were issued.
    function topUp(address payer) external returns (uint256 amount) {
        Payer storage p = _payer(payer);
        Key storage k = _keys[p.chi];
        if (block.timestamp > k.end + GRACE) revert TopUpClosed(payer);
        if (p.refilledAt > block.number) revert OncePerBlock(payer);
        p.refilledAt = uint64(block.number) + 1;
        uint256 redeemedAll = _redeemed(p.chi);
        if (redeemedAll > k.issued && !k.tripped) {
            _trip(p.chi, k, redeemedAll);
            return 0;
        }
        if (k.tripped || k.compromised) revert KeyStopped(p.chi);
        uint256 cap = (p.route == ROUTE_4337 ? CAP_4337 : CAP_FRAMES) * k.denomination;
        uint256 holding = p.route == ROUTE_4337 ? entryPoint.balanceOf(payer) : payer.balance;
        if (holding >= cap) return 0;
        amount = cap - holding;
        if (amount > k.pot) amount = k.pot;
        if (amount == 0) return 0;
        k.pot -= amount;
        if (p.route == ROUTE_4337) {
            entryPoint.depositTo{value: amount}(payer);
        } else {
            _send(payer, amount);
        }
        emit ToppedUp(payer, p.chi, amount);
    }

    /// Trips the breaker on evidence: key-mode tickets that verify at a payer
    /// and are unspent there, more than the key issued less what its payers
    /// redeemed. Every issued ticket is either redeemed or unspent, so such
    /// tickets exist only if someone holding the key signed more than were
    /// bought. The whole bond is burned. The tickets are revealed, and stay
    /// unspent; with the breaker tripped they are worth nothing anyway.
    function proveForgery(address payer, bytes[] calldata pays) external {
        Payer storage p = _payer(payer);
        Key storage k = _keys[p.chi];
        if (k.tripped) revert KeyStopped(p.chi);
        address last;
        for (uint256 i = 0; i < pays.length; i++) {
            address kappa = ITicketPayer(payer).unspentKey(pays[i]);
            if (kappa == address(0)) revert NotUnspent(i);
            if (kappa <= last) revert NotDistinct();
            last = kappa;
        }
        uint256 redeemedAll = _redeemed(p.chi);
        if (redeemedAll + pays.length <= k.issued) revert NoForgery(redeemedAll, pays.length, k.issued);
        _trip(p.chi, k, redeemedAll);
        emit ForgeryProven(p.chi, payer, pays.length);
    }

    /// Returns the bond to the registrant once the key's window and the
    /// bond's hold have passed and no request is open. A tripped key's bond
    /// was burned, so nothing is left to return.
    function withdrawBond(bytes32 chi) external {
        Key storage k = _known(chi);
        if (msg.sender != k.registrant) revert NotRegistrant();
        uint256 until = uint256(k.end) + GRACE + BOND_HOLD;
        if (block.timestamp <= until) revert BondHeld(until);
        if (k.open != 0) revert RequestsOpen(k.open);
        uint256 amount = k.bond;
        k.bond = 0;
        _send(msg.sender, amount);
        emit BondWithdrawn(chi, amount);
    }

    /// What a key's payers have redeemed, together.
    function redeemedOf(bytes32 chi) external view returns (uint256) {
        return _redeemed(chi);
    }

    /// A key's requests bought and neither answered nor expired.
    function openOf(bytes32 chi) external view returns (uint256) {
        return _keys[chi].open;
    }

    // ------------------------------------------------------------------
    // Purchases
    // ------------------------------------------------------------------

    function buy(bytes32 chi, bytes calldata req) external payable returns (uint256 id) {
        Key storage k = _known(chi);
        if (block.timestamp < k.start || block.timestamp > k.end) revert OutsideWindow();
        uint256 price = k.denomination + k.fee;
        if (msg.value != price) revert WrongPayment(msg.value, price);
        if (k.tripped || k.compromised) revert KeyStopped(chi);
        if (k.bond < k.burn) revert KeyUnbonded(chi);
        uint8 code = Bls12381.checkG1(req);
        if (code != Bls12381.OK) revert BadRequest(code);
        id = nextRequest++;
        k.open++;
        requests[id] = Request(chi, msg.sender, uint64(block.number), OPEN, keccak256(req));
        emit Bought(id, chi, msg.sender, req);
    }

    /// Settles open requests under one key against their answers, checked in
    /// one weighted pairing check and halved down to the bad ones. A request
    /// that is no longer open is skipped; one whose answer fails stays open.
    /// The requests are passed again and checked against their hashes.
    function answer(bytes32 chi, uint256[] calldata ids, bytes[] calldata reqs, bytes[] calldata resps)
        external
        returns (uint256 settled)
    {
        Key storage k = _known(chi);
        uint256 n = ids.length;
        if (n == 0 || reqs.length != n || resps.length != n) revert Lengths();
        bytes[] memory lefts = new bytes[](n);
        bytes[] memory rights = new bytes[](n);
        bool[] memory skip = new bool[](n);
        bytes memory transcript = abi.encodePacked(Bls12381.BATCH_TAG, k.pk);
        for (uint256 i = 0; i < n; i++) {
            Request storage r = requests[ids[i]];
            if (r.chi != chi) revert RequestMismatch(ids[i]);
            if (keccak256(reqs[i]) != r.requestHash) revert RequestMismatch(ids[i]);
            lefts[i] = resps[i];
            rights[i] = reqs[i];
            skip[i] = r.state != OPEN || Bls12381.shapeG1(resps[i]) != Bls12381.OK;
            transcript = bytes.concat(transcript, reqs[i], resps[i]);
        }
        bool[] memory good = Bls12381.batch(k.pk, keccak256(transcript), lefts, rights, skip);
        for (uint256 i = 0; i < n; i++) {
            Request storage r = requests[ids[i]];
            if (r.state != OPEN) continue;
            if (good[i]) {
                r.state = ANSWERED;
                k.open--;
                k.pot += k.denomination;
                k.fees += k.fee;
                k.issued++;
                settled++;
                emit Answered(ids[i], chi, resps[i]);
            } else {
                emit AnswerRefused(ids[i], chi);
            }
        }
    }

    /// Refunds a request left unanswered for more than B blocks, and burns b
    /// of its key's bond.
    function expire(uint256 id) external {
        Request storage r = requests[id];
        if (r.state != OPEN) revert NotOpen(id);
        Key storage k = _keys[r.chi];
        uint256 after_ = uint256(r.blockNumber) + k.expiry;
        if (block.number <= after_) revert TooEarly(id, after_);
        r.state = EXPIRED;
        k.open--;
        uint256 burned = k.burn < k.bond ? k.burn : k.bond;
        k.bond -= burned;
        uint256 refund = k.denomination + k.fee;
        (bool ok,) = r.buyer.call{value: refund}("");
        if (!ok) owed[r.buyer] += refund;
        _send(address(0), burned);
        emit Expired(id, r.chi, burned);
    }

    function withdrawOwed() external {
        uint256 amount = owed[msg.sender];
        owed[msg.sender] = 0;
        _send(msg.sender, amount);
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    function _known(bytes32 chi) internal view returns (Key storage k) {
        k = _keys[chi];
        if (k.registrant == address(0)) revert UnknownKey(chi);
    }

    function _payer(address payer) internal view returns (Payer storage p) {
        p = payers[payer];
        if (p.chi == bytes32(0)) revert UnknownPayer(payer);
    }

    function _redeemed(bytes32 chi) internal view returns (uint256 total) {
        address a = payerOf[chi][ROUTE_4337];
        address b = payerOf[chi][ROUTE_FRAMES];
        if (a != address(0)) total += ITicketPayer(a).redeemed();
        if (b != address(0)) total += ITicketPayer(b).redeemed();
    }

    function _salt(bytes32 chi, uint8 route) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(chi, route));
    }

    /// Stops the key's refills and sales for good, and burns its bond.
    function _trip(bytes32 chi, Key storage k, uint256 redeemedAll) internal {
        k.tripped = true;
        uint256 burned = k.bond;
        k.bond = 0;
        _send(address(0), burned);
        emit Tripped(chi, redeemedAll, k.issued, burned);
    }

    function _send(address to, uint256 amount) internal {
        if (amount == 0) return;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// Writes data into the code of a new contract, behind a STOP byte, and
    /// returns its address; empty data stores nothing.
    function _store(bytes memory data) private returns (address at) {
        if (data.length == 0) return address(0);
        bytes memory code = abi.encodePacked(hex"61", uint16(data.length + 1), hex"80600c6000396000f300", data);
        assembly ("memory-safe") {
            at := create(0, add(code, 32), mload(code))
        }
        require(at != address(0), "TicketIssuer: template");
    }
}
