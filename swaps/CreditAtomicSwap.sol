// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

// Machine-readable licence line for the Solidity compiler and block explorers, which do not
// read the identifier split across two lines in the banner above.
// SPDX-License-Identifier: Apache-2.0

pragma solidity ^0.8.24;

/// @title CreditAtomicSwap — Zero-Custody SHA-256 HTLC Counterpart for Credits (XCR)
/// @notice Enables trustless atomic swaps between ETH / ERC-20 tokens (USDC, USDT, WBTC) on any
///         EVM chain (Ethereum, Arbitrum, Base, Optimism) and Credits (`XCR`) with **zero wrapped
///         bridges, zero multisig custodians, and zero external Solidity dependencies**.
/// @dev Uses EVM precompile `0x02` (`sha256(abi.encodePacked(preimage))`) rather than `keccak256`
///      so the **exact same 32-byte preimage** unlocks both this contract and Credit's `HTLC`
///      (`xcr-cli htlc-lock` / `htlc-claim`).
///
/// Cross-Chain Swap Safety Ordering:
/// 1. Taker (buying XCR with ETH/USDC) generates `(preimage, hashlock = sha256(preimage))` via
///    `xcr-cli htlc-secret` and locks ETH/ERC-20 here with `expiry = now + 4 hours`.
/// 2. Maker (selling XCR) verifies the `Locked` event here, then locks `XCR` on Credit to the
///    identical `hashlock` with a **shorter** `expiry = now + 1 hour`.
/// 3. Taker claims `XCR` on Credit (`xcr-cli htlc-claim --preimage <S>`), exposing `<S>`.
/// 4. Maker calls `claim(escrowId, S)` on this contract to sweep ETH/ERC-20! If abandoned, both
///    sides call `refund` after their respective `expiry` timestamps.
///
/// The rule behind the two expiries, whichever chain each leg is on: **the side that generated
/// the preimage locks first and is refunded second.** Its lock must expire well after the other
/// side's, because it alone can claim without waiting for anyone: if its own lock expired first
/// (or at the same time) it could refund that lock and still claim the other leg with the
/// preimage. The other side needs the gap between the two expiries to see the revealed
/// preimage and claim; keep it at an hour or more, never a few blocks.
///
/// So when the preimage holder is the one locking `XCR` (the gateway's `POST /api/htlc/lock`
/// locks its own `XCR` for 4 hours), a lock made here in answer must be the **shorter** one:
/// check the `XCR` lock on Credit first, then lock here with an `expiry` at least an hour
/// before the `XCR` lock expires (`now + 1 hour` against a fresh 4 hour lock). Before locking
/// here in answer to any counterparty lock, check that lock's `expiry` yourself; this contract
/// cannot see the other chain and enforces only `MIN_SWAP_DURATION` and `MAX_SWAP_DURATION`,
/// which are bounds on a single lock, not a safe pair of expiries.
contract CreditAtomicSwap {
    uint8 private constant STATUS_EMPTY = 0;
    uint8 private constant STATUS_OPEN = 1;
    uint8 private constant STATUS_CLAIMED = 2;
    uint8 private constant STATUS_REFUNDED = 3;

    /// @notice Minimum and maximum HTLC timelock bounds preventing 1-second race/griefing locks.
    uint64 public constant MIN_SWAP_DURATION = 15 minutes;
    uint64 public constant MAX_SWAP_DURATION = 30 days;
    uint256 public constant MAX_TARGET_HANDLE_BYTES = 128;

    struct Escrow {
        address depositor;
        address recipient;
        address token; // `address(0)` for native ETH
        uint256 amount;
        bytes32 hashlock; // NIST SHA-256(preimage) matching Credit `Hash32`
        uint64 expiry;
        uint8 status;
    }

    uint256 private _reentrancyLock = 1;
    mapping(bytes32 => Escrow) public escrows;

    event Locked(
        bytes32 indexed escrowId,
        address indexed depositor,
        address indexed recipient,
        address token,
        uint256 amount,
        bytes32 sha256Hashlock,
        uint64 expiry,
        string xcrTargetHandleOrPocket
    );
    event Claimed(bytes32 indexed escrowId, bytes32 preimage);
    event Refunded(bytes32 indexed escrowId);

    error ReentrancyBlocked();
    error InvalidParameters();
    error EscrowAlreadyExists();
    error EscrowNotOpen();
    error InvalidSha256Preimage();
    error EscrowExpired();
    error EscrowNotYetExpired();
    error TransferFailed();

    modifier nonReentrant() {
        if (_reentrancyLock != 1) revert ReentrancyBlocked();
        _reentrancyLock = 2;
        _;
        _reentrancyLock = 1;
    }

    /// @notice Locks native ETH under a Credit-compatible `SHA-256` hashlock.
    function lockEth(
        address recipient,
        bytes32 sha256Hashlock,
        uint64 expiry,
        bytes32 salt,
        string calldata xcrTargetHandleOrPocket
    ) external payable nonReentrant returns (bytes32 escrowId) {
        if (
            recipient == address(0) ||
            msg.value == 0 ||
            sha256Hashlock == bytes32(0) ||
            expiry < block.timestamp + MIN_SWAP_DURATION ||
            expiry > block.timestamp + MAX_SWAP_DURATION ||
            bytes(xcrTargetHandleOrPocket).length > MAX_TARGET_HANDLE_BYTES
        ) {
            revert InvalidParameters();
        }

        escrowId = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                msg.sender,
                recipient,
                address(0),
                msg.value,
                sha256Hashlock,
                expiry,
                salt
            )
        );
        if (escrows[escrowId].status != STATUS_EMPTY) revert EscrowAlreadyExists();

        escrows[escrowId] = Escrow({
            depositor: msg.sender,
            recipient: recipient,
            token: address(0),
            amount: msg.value,
            hashlock: sha256Hashlock,
            expiry: expiry,
            status: STATUS_OPEN
        });

        emit Locked(
            escrowId,
            msg.sender,
            recipient,
            address(0),
            msg.value,
            sha256Hashlock,
            expiry,
            xcrTargetHandleOrPocket
        );
    }

    /// @notice Locks ERC-20 tokens (e.g. USDC / USDT / WBTC) under a Credit-compatible `SHA-256` hashlock.
    function lockErc20(
        address token,
        uint256 amount,
        address recipient,
        bytes32 sha256Hashlock,
        uint64 expiry,
        bytes32 salt,
        string calldata xcrTargetHandleOrPocket
    ) external nonReentrant returns (bytes32 escrowId) {
        if (
            token == address(0) ||
            token.code.length == 0 ||
            recipient == address(0) ||
            amount == 0 ||
            sha256Hashlock == bytes32(0) ||
            expiry < block.timestamp + MIN_SWAP_DURATION ||
            expiry > block.timestamp + MAX_SWAP_DURATION ||
            bytes(xcrTargetHandleOrPocket).length > MAX_TARGET_HANDLE_BYTES
        ) {
            revert InvalidParameters();
        }

        escrowId = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                msg.sender,
                recipient,
                token,
                amount,
                sha256Hashlock,
                expiry,
                salt
            )
        );
        if (escrows[escrowId].status != STATUS_EMPTY) revert EscrowAlreadyExists();

        escrows[escrowId] = Escrow({
            depositor: msg.sender,
            recipient: recipient,
            token: token,
            amount: 0,
            hashlock: sha256Hashlock,
            expiry: expiry,
            status: STATUS_OPEN
        });

        uint256 balBefore = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 balAfter = _balanceOf(token, address(this));
        if (balAfter <= balBefore) revert InvalidParameters();
        uint256 actualReceived = balAfter - balBefore;
        if (actualReceived < amount) revert InvalidParameters();

        escrows[escrowId].amount = actualReceived;

        emit Locked(
            escrowId,
            msg.sender,
            recipient,
            token,
            actualReceived,
            sha256Hashlock,
            expiry,
            xcrTargetHandleOrPocket
        );
    }

    /// @notice Claims locked ETH or ERC-20 by revealing the 32-byte `SHA-256` preimage before `expiry`.
    function claim(bytes32 escrowId, bytes32 preimage) external nonReentrant {
        Escrow storage e = escrows[escrowId];
        if (e.status != STATUS_OPEN) revert EscrowNotOpen();
        if (block.timestamp >= e.expiry) revert EscrowExpired();
        if (sha256(abi.encodePacked(preimage)) != e.hashlock) revert InvalidSha256Preimage();

        e.status = STATUS_CLAIMED;
        emit Claimed(escrowId, preimage);

        if (e.token == address(0)) {
            (bool ok, ) = e.recipient.call{value: e.amount}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(e.token, e.recipient, e.amount);
        }
    }

    /// @notice Refunds 100% of locked ETH or ERC-20 back to `depositor` once `block.timestamp >= expiry`.
    function refund(bytes32 escrowId) external nonReentrant {
        Escrow storage e = escrows[escrowId];
        if (e.status != STATUS_OPEN) revert EscrowNotOpen();
        if (block.timestamp < e.expiry) revert EscrowNotYetExpired();

        e.status = STATUS_REFUNDED;
        emit Refunded(escrowId);

        if (e.token == address(0)) {
            (bool ok, ) = e.depositor.call{value: e.amount}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(e.token, e.depositor, e.amount);
        }
    }

    function _balanceOf(address token, address account) private view returns (uint256) {
        if (token.code.length == 0) revert InvalidParameters();
        (bool ok, bytes memory ret) = token.staticcall(
            abi.encodeWithSelector(0x70a08231, account)
        );
        if (!ok || ret.length < 32) revert TransferFailed();
        return abi.decode(ret, (uint256));
    }

    function _safeTransfer(address token, address to, uint256 value) private {
        if (token.code.length == 0) revert InvalidParameters();
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(0xa9059cbb, to, value)
        );
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }

    function _safeTransferFrom(address token, address from, address to, uint256 value) private {
        if (token.code.length == 0) revert InvalidParameters();
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(0x23b872dd, from, to, value)
        );
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
    }
}
