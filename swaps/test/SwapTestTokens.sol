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

// Test doubles for test/swap.test.js only; never deployed. See the note on the licence line in
// ../CreditAtomicSwap.sol.
// SPDX-License-Identifier: Apache-2.0

pragma solidity ^0.8.24;

interface ISwap {
    function claim(bytes32 escrowId, bytes32 preimage) external;
    function refund(bytes32 escrowId) external;
    function lockEth(
        address recipient,
        bytes32 sha256Hashlock,
        uint64 expiry,
        bytes32 salt,
        string calldata xcrTargetHandleOrPocket
    ) external payable returns (bytes32);
}

/// @notice A plain ERC-20 that returns `true`. `mode` makes it misbehave:
///         1 = return nothing (USDT), 2 = return `false` and move nothing,
///         3 = keep a 1% fee on every transfer, 4 = call `hook` on the sender and receiver
///         (the ERC-777 `tokensToSend` / `tokensReceived` pattern), 5 = add a 1% bonus to what
///         the receiver gets on every transfer (a rebase or hook bonus).
contract TestToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint8 public immutable mode;
    mapping(address => address) public hookOf;

    constructor(uint8 mode_) {
        mode = mode_;
    }

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        return true;
    }

    function setHook(address hook) external {
        hookOf[msg.sender] = hook;
    }

    function transfer(address to, uint256 value) external {
        _move(msg.sender, to, value);
    }

    function transferFrom(address from, address to, uint256 value) external {
        allowance[from][msg.sender] -= value;
        _move(from, to, value);
    }

    function _move(address from, address to, uint256 value) private {
        if (mode == 2) {
            assembly {
                mstore(0, 0)
                return(0, 32)
            }
        }
        if (mode == 4 && hookOf[from] != address(0)) Hook(payable(hookOf[from])).onTokens();
        balanceOf[from] -= value;
        uint256 fee = mode == 3 ? value / 100 : 0;
        uint256 bonus = mode == 5 ? value / 100 : 0;
        balanceOf[to] += value - fee + bonus;
        if (mode == 4 && hookOf[to] != address(0)) Hook(payable(hookOf[to])).onTokens();
        if (mode == 1) {
            assembly {
                return(0, 0)
            }
        }
        assembly {
            mstore(0, 1)
            return(0, 32)
        }
    }
}

/// @notice A depositor or recipient that calls back into the swap from a token hook or when it
///         receives ETH, and records whether the swap let it in.
contract Hook {
    ISwap public immutable swap;
    bytes32 public target;
    bytes32 public preimage;
    uint256 public attempts;
    uint256 public succeeded;

    constructor(ISwap swap_) {
        swap = swap_;
    }

    function arm(bytes32 target_, bytes32 preimage_) external {
        target = target_;
        preimage = preimage_;
    }

    function approveToken(TestToken token, address spender, uint256 value) external {
        token.approve(spender, value);
        token.setHook(address(this));
    }

    function lockToken(
        address swapAddr,
        TestToken token,
        uint256 amount,
        address recipient,
        bytes32 hashlock,
        uint64 expiry
    ) external returns (bytes32 id) {
        (bool ok, bytes memory ret) = swapAddr.call(
            abi.encodeWithSignature(
                "lockErc20(address,uint256,address,bytes32,uint64,bytes32,string)",
                address(token),
                amount,
                recipient,
                hashlock,
                expiry,
                bytes32(0),
                ""
            )
        );
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        id = abi.decode(ret, (bytes32));
    }

    function lockEth(address recipient, bytes32 hashlock, uint64 expiry)
        external
        payable
        returns (bytes32)
    {
        return swap.lockEth{value: msg.value}(recipient, hashlock, expiry, bytes32(0), "");
    }

    function onTokens() external {
        _reenter();
    }

    receive() external payable {
        _reenter();
    }

    function _reenter() private {
        if (target == bytes32(0)) return;
        attempts += 1;
        try swap.claim(target, preimage) {
            succeeded += 1;
        } catch {}
        try swap.refund(target) {
            succeeded += 1;
        } catch {}
    }
}
