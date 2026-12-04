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
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier       //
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

// Machine-readable licence line for the Solidity compiler and block explorers. The banner above
// spells the identifier without its colon on purpose: solc reads every
// "SPDX-License-Identifier" followed by a colon anywhere outside the code, and refuses to compile
// a file with two of them, or with one whose value is not a licence name.
// SPDX-License-Identifier: Apache-2.0

// The compiler is pinned to the exact version the tests compile it with (swaps/package.json,
// EVM version `cancun`), so every chain gets the same runtime bytecode from the same source.
pragma solidity 0.8.38;

/// @title CreditAtomicSwap — Zero-Custody SHA-256 HTLC Counterpart for Credits (XCR)
/// @notice Enables trustless atomic swaps between ETH / ERC-20 tokens (USDC, USDT, WBTC) on any
///         EVM chain (Ethereum, Arbitrum, Base, Optimism) and Credits (`XCR`) with **zero wrapped
///         bridges, zero multisig custodians, and zero external Solidity dependencies**. The
///         contract is immutable and has no owner.
/// @dev Uses EVM precompile `0x02` (`sha256(abi.encodePacked(preimage))`) rather than `keccak256`
///      so the **exact same 32-byte preimage** unlocks both this contract and Credit's `HTLC`
///      (`xcr-cli htlc-lock` / `htlc-claim`). Credits checks `SHA-256(preimage) == hashlock` over
///      exactly 32 bytes with no domain prefix (`verify_htlc_preimage`), and so does `claim`:
///      the preimage is a `bytes32`, so a longer or shorter secret cannot be used on either side.
///
/// The rule behind the two expiries, whichever chain each leg is on: **the side that generated
/// the preimage locks first and is refunded second.** Its lock must expire well after the other
/// side's, because it alone can claim without waiting for anyone: if its own lock expired first
/// (or at the same time) it could refund that lock and still claim the other leg with the
/// preimage. The other side needs the gap between the two expiries to see the revealed
/// preimage and claim.
///
/// How wide the gap must be depends on the EVM chain. A rollup's sequencer can be down, and a
/// transaction can then reach the rollup's history hours after the time its block carries:
/// forced inclusion through Ethereum takes up to 24 hours on Arbitrum One, and an OP Stack
/// chain (Optimism, Base) can fill in up to 12 hours of its history late (its sequencing
/// window). A claim made before `expiry` by the chain's clock can therefore become visible to
/// the other side that much later, and a claim sent before `expiry` can be held out until after
/// it. So the gap between the two expiries is at least **one hour plus that window**: 1 hour on
/// Ethereum, 13 hours on Optimism or Base, 25 hours on Arbitrum One (and on any chain whose
/// window you do not know). The same rule is written in xcr-core `docs/BITCOIN_ETHEREUM_XRP.md`
/// (section 5.2) and applied by the gateway (`SwapSchedule` in
/// `crates/xcr-gateway/src/live_wallet/instruments.rs`).
///
/// **Wait for finality before answering a lock or revealing the preimage.** A lock that is
/// later dropped by a reorganisation leaves whoever answered it with nothing to claim, while
/// the preimage they let out (or the leg they locked) is gone. Treat an EVM lock as confirmed
/// only once its block is finalized: on Ethereum, the `finalized` block (about 13 minutes); on a
/// rollup, once the rollup reports the block as `finalized`, which means its batch is in a
/// finalized Ethereum block. A lock on Credits is final when it is sealed.
///
/// Flow A, the EVM side makes the preimage (taker buying XCR with ETH/USDC on Arbitrum):
/// 1. Taker generates `(preimage, hashlock = sha256(preimage))` via `xcr-cli htlc-secret` and
///    locks ETH/ERC-20 here with `expiry = now + 28 hours`.
/// 2. Maker waits until that lock is finalized, checks `token`, `amount`, `recipient` (their own
///    address), `hashlock` and `expiry` in storage, then locks `XCR` on Credit to the identical
///    `hashlock` expiring at least 25 hours before it (`now + 1 hour` if they lock within the
///    first 2 hours).
/// 3. Taker claims `XCR` on Credit (`xcr-cli htlc-claim --preimage <S>`), exposing `<S>`.
/// 4. Maker calls `claim(escrowId, S)` here at once, by forced inclusion through Ethereum if the
///    sequencer is down. If abandoned, both sides call `refund` after their `expiry`.
///
/// Flow B, the Credits side makes the preimage (the gateway's `POST /api/htlc/lock`): the
/// gateway locks its own `XCR` first, for the other side's lock plus the gap plus the time the
/// offer stays open. A lock made here in answer is the **shorter** one: check the `XCR` lock on
/// Credit first, then lock here with an `expiry` that leaves the gap before the `XCR` lock
/// expires. The gateway prints the latest `expiry` it accepts. The gateway's owner claims here
/// only after this lock is finalized, and early enough that the claim lands before `expiry`.
///
/// On a rollup that lock must also run long enough for the owner to force the claim in through
/// Ethereum before `expiry`. A sequencer that holds the claim back can still include the
/// depositor's `refund`, which moves the rollup's clock past `expiry`; a transaction forced in
/// later then carries the later time and reverts with `EscrowExpired`. The owner can force the
/// claim in only once the rollup's window has passed, so the lock runs for **that window plus 2
/// hours**: 26 hours on Arbitrum One (and on any chain whose window you do not know), 14 hours
/// on Optimism or Base, 2 hours on Ethereum. The gateway prints the length it asks for
/// (`counter_lock_secs`); an answering lock shorter than that should not be claimed.
///
/// This contract cannot see the other chain. It enforces only `MIN_SWAP_DURATION` and
/// `MAX_SWAP_DURATION`, which are bounds on a single lock, not a safe pair of expiries; each
/// side checks the other's expiry before locking or claiming.
///
/// Whoever holds the preimage has a free option while both legs are locked: they can let the
/// swap lapse if the price moves against them. Short offer windows limit it; nothing on-chain
/// removes it.
///
/// Tokens. `lockErc20` reverts unless exactly `amount` arrives, so tokens that take a fee on
/// transfer, or add a bonus to it, cannot be locked and the escrow id always names the amount
/// the escrow holds. Tokens that return nothing from `transfer` (USDT) or return `false` are
/// handled. Do not lock rebasing tokens (stETH, AMPL; use a wrapped, non-rebasing form such as
/// wstETH): the contract holds every escrow of a token in one balance, so a rebase would move
/// value between escrows. A
/// token whose issuer can block addresses (USDC, USDT) can stop a `claim` or `refund` to a
/// blocked address. ERC-777 hooks and other callbacks cannot re-enter: every state-changing
/// function holds one lock, and each escrow is closed before any tokens or ETH leave.
contract CreditAtomicSwap {
    uint8 private constant STATUS_EMPTY = 0;
    uint8 private constant STATUS_OPEN = 1;
    uint8 private constant STATUS_CLAIMED = 2;
    uint8 private constant STATUS_REFUNDED = 3;

    /// @notice Bounds on a single lock. They stop locks too short to claim from and locks that
    ///         tie funds up for months; they are not the gap between the two legs of a swap.
    uint64 public constant MIN_SWAP_DURATION = 1 hours;
    uint64 public constant MAX_SWAP_DURATION = 30 days;
    uint256 public constant MAX_TARGET_HANDLE_BYTES = 128;

    /// @dev Five storage slots: `token`, `expiry` and `status` share one (20 + 8 + 1 bytes).
    struct Escrow {
        address depositor;
        address recipient;
        address token; // `address(0)` for native ETH
        uint64 expiry;
        uint8 status;
        uint256 amount;
        bytes32 hashlock; // NIST SHA-256(preimage) matching Credit `Hash32`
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
        if (msg.value == 0) revert InvalidParameters();
        _checkLock(recipient, sha256Hashlock, expiry, xcrTargetHandleOrPocket);

        escrowId = _escrowId(recipient, address(0), msg.value, sha256Hashlock, expiry, salt);
        if (escrows[escrowId].status != STATUS_EMPTY) revert EscrowAlreadyExists();

        _open(
            escrowId,
            recipient,
            address(0),
            msg.value,
            sha256Hashlock,
            expiry,
            xcrTargetHandleOrPocket
        );
    }

    /// @notice Locks ERC-20 tokens (e.g. USDC / USDT / WBTC) under a Credit-compatible `SHA-256`
    ///         hashlock.
    function lockErc20(
        address token,
        uint256 amount,
        address recipient,
        bytes32 sha256Hashlock,
        uint64 expiry,
        bytes32 salt,
        string calldata xcrTargetHandleOrPocket
    ) external nonReentrant returns (bytes32 escrowId) {
        if (token == address(0) || token.code.length == 0 || amount == 0) {
            revert InvalidParameters();
        }
        _checkLock(recipient, sha256Hashlock, expiry, xcrTargetHandleOrPocket);

        escrowId = _escrowId(recipient, token, amount, sha256Hashlock, expiry, salt);
        if (escrows[escrowId].status != STATUS_EMPTY) revert EscrowAlreadyExists();

        // The escrow is written only once the tokens are in, so nothing (not even a view call
        // from a token hook) ever sees an open escrow with nothing behind it. The lock above
        // keeps a hook from calling back into this contract meanwhile.
        uint256 balBefore = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 balAfter = _balanceOf(token, address(this));
        // Exactly `amount` must arrive: less is a fee on transfer, more a bonus or a rebase, and
        // either would make the escrow id (which hashes `amount`) differ from what is held.
        if (balAfter < balBefore || balAfter - balBefore != amount) revert InvalidParameters();

        _open(
            escrowId,
            recipient,
            token,
            amount,
            sha256Hashlock,
            expiry,
            xcrTargetHandleOrPocket
        );
    }

    /// @notice Claims locked ETH or ERC-20 by revealing the 32-byte `SHA-256` preimage before
    ///         `expiry`. Anyone may submit the claim; the funds always go to `recipient`, so
    ///         copying a pending claim gains nothing.
    function claim(bytes32 escrowId, bytes32 preimage) external nonReentrant {
        Escrow storage e = escrows[escrowId];
        if (e.status != STATUS_OPEN) revert EscrowNotOpen();
        if (block.timestamp >= e.expiry) revert EscrowExpired();
        if (sha256(abi.encodePacked(preimage)) != e.hashlock) revert InvalidSha256Preimage();

        e.status = STATUS_CLAIMED;
        emit Claimed(escrowId, preimage);
        _pay(e.token, e.recipient, e.amount);
    }

    /// @notice Refunds 100% of locked ETH or ERC-20 back to `depositor` once
    ///         `block.timestamp >= expiry`. Anyone may submit the refund; the funds always go to
    ///         `depositor`.
    function refund(bytes32 escrowId) external nonReentrant {
        Escrow storage e = escrows[escrowId];
        if (e.status != STATUS_OPEN) revert EscrowNotOpen();
        if (block.timestamp < e.expiry) revert EscrowNotYetExpired();

        e.status = STATUS_REFUNDED;
        emit Refunded(escrowId);
        _pay(e.token, e.depositor, e.amount);
    }

    function _checkLock(
        address recipient,
        bytes32 sha256Hashlock,
        uint64 expiry,
        string calldata xcrTargetHandleOrPocket
    ) private view {
        if (
            recipient == address(0) ||
            sha256Hashlock == bytes32(0) ||
            expiry < block.timestamp + MIN_SWAP_DURATION ||
            expiry > block.timestamp + MAX_SWAP_DURATION ||
            bytes(xcrTargetHandleOrPocket).length > MAX_TARGET_HANDLE_BYTES
        ) {
            revert InvalidParameters();
        }
    }

    function _escrowId(
        address recipient,
        address token,
        uint256 amount,
        bytes32 sha256Hashlock,
        uint64 expiry,
        bytes32 salt
    ) private view returns (bytes32) {
        // The depositor is part of the id, so nobody can take an id another depositor is about
        // to use by front-running their lock.
        return
            keccak256(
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
    }

    function _open(
        bytes32 escrowId,
        address recipient,
        address token,
        uint256 amount,
        bytes32 sha256Hashlock,
        uint64 expiry,
        string calldata xcrTargetHandleOrPocket
    ) private {
        escrows[escrowId] = Escrow({
            depositor: msg.sender,
            recipient: recipient,
            token: token,
            amount: amount,
            hashlock: sha256Hashlock,
            expiry: expiry,
            status: STATUS_OPEN
        });
        emit Locked(
            escrowId,
            msg.sender,
            recipient,
            token,
            amount,
            sha256Hashlock,
            expiry,
            xcrTargetHandleOrPocket
        );
    }

    function _pay(address token, address to, uint256 value) private {
        if (token == address(0)) {
            (bool ok, ) = to.call{value: value}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(token, to, value);
        }
    }

    function _balanceOf(address token, address account) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(
            abi.encodeWithSelector(0x70a08231, account)
        );
        if (!ok || ret.length < 32) revert TransferFailed();
        return abi.decode(ret, (uint256));
    }

    /// @dev `transfer` and `transferFrom` must not revert, and must return either nothing (USDT)
    ///      or a 32-byte `true`. A token address with no code is refused at lock time, since a
    ///      call to it would "succeed" with no return data.
    function _safeTransfer(address token, address to, uint256 value) private {
        if (token.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(0xa9059cbb, to, value)
        );
        if (!ok || !_returnedTrueOrNothing(ret)) revert TransferFailed();
    }

    function _safeTransferFrom(address token, address from, address to, uint256 value) private {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(0x23b872dd, from, to, value)
        );
        if (!ok || !_returnedTrueOrNothing(ret)) revert TransferFailed();
    }

    function _returnedTrueOrNothing(bytes memory ret) private pure returns (bool) {
        if (ret.length == 0) return true;
        if (ret.length < 32) return false;
        return abi.decode(ret, (uint256)) == 1;
    }
}
