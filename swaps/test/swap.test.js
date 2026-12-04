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

// Compiles ../CreditAtomicSwap.sol with solc (warnings fail the build) and runs it in an
// in-process EVM (@ethereumjs/vm): claims and refunds at the expiry boundary, lock bounds,
// the SHA-256 preimage the Credits side uses, tokens that return nothing, return false or keep a
// fee, and callbacks (ERC-777-style token hooks, ETH receivers) that try to re-enter.
// Run with `npm ci --ignore-scripts && npm test` in swaps/.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import solc from 'solc';
import { createVM } from '@ethereumjs/vm';
import { createBlock } from '@ethereumjs/block';
import { Common, Hardfork, Mainnet } from '@ethereumjs/common';
import { bytesToHex, createAddressFromString, hexToBytes } from '@ethereumjs/util';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const EVM_VERSION = 'cancun';

function compile() {
  const input = {
    language: 'Solidity',
    sources: {
      'CreditAtomicSwap.sol': { content: readFileSync(here('../CreditAtomicSwap.sol'), 'utf8') },
      'test/SwapTestTokens.sol': { content: readFileSync(here('./SwapTestTokens.sol'), 'utf8') },
    },
    settings: {
      evmVersion: EVM_VERSION,
      optimizer: { enabled: true, runs: 200 },
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const problems = (out.errors || []).map((e) => e.formattedMessage);
  return { out, problems };
}

const { out, problems } = compile();
const artifact = (file, name) => out.contracts[file][name];

// --- ABI encoding for the handful of types used here -------------------------------------
const hex = (b) => Buffer.from(b).toString('hex');
const word = (v) => BigInt(v).toString(16).padStart(64, '0');
const addr = (a) => word(BigInt(a.toString()));
const selector = (sig) => hex(keccak_256(new TextEncoder().encode(sig))).slice(0, 8);

function encode(types, values) {
  let head = '';
  let tail = '';
  const headLen = 32 * types.length;
  types.forEach((t, i) => {
    const v = values[i];
    if (t === 'string') {
      head += word(headLen + tail.length / 2);
      const b = Buffer.from(v, 'utf8');
      tail += word(b.length) + hex(b).padEnd(Math.ceil(b.length / 32) * 64, '0');
    } else if (t === 'address') {
      head += addr(v);
    } else if (t === 'bytes32') {
      head += hex(v).padStart(64, '0');
    } else {
      head += word(v);
    }
  });
  return head + tail;
}
const call = (sig, types = [], values = []) => hexToBytes('0x' + selector(sig) + encode(types, values));
const errorId = (name) => selector(`${name}()`);

// --- A tiny chain ----------------------------------------------------------------------------
const common = new Common({ chain: Mainnet, hardfork: Hardfork.Cancun });
const START = 1_800_000_000n;
const MIN = 3600n;
const MAX = 30n * 24n * 3600n;

async function chain() {
  const vm = await createVM({ common });
  let now = START;
  const block = () => createBlock({ header: { timestamp: now, number: 1n, gasLimit: 30_000_000n } }, { common });
  const eoa = (n) => createAddressFromString('0x' + n.toString(16).padStart(40, '0'));
  async function send(from, to, data, value = 0n) {
    const r = await vm.evm.runCall({
      caller: from,
      to,
      data,
      value,
      gasLimit: 10_000_000n,
      block: block(),
      skipBalance: true,
    });
    const err = r.execResult.exceptionError;
    return {
      ok: !err,
      ret: r.execResult.returnValue,
      logs: r.execResult.logs || [],
      created: r.createdAddress,
      revertId: err ? hex(r.execResult.returnValue.slice(0, 4)) : null,
    };
  }
  async function deploy(file, name, ctorTypes = [], ctorValues = []) {
    const bin = artifact(file, name).evm.bytecode.object;
    const r = await send(eoa(0xdead), undefined, hexToBytes('0x' + bin + encode(ctorTypes, ctorValues)));
    assert.ok(r.ok && r.created, `deploy ${name}`);
    return r.created;
  }
  const balance = async (a) => ((await vm.stateManager.getAccount(a)) || { balance: 0n }).balance;
  return {
    vm, send, deploy, eoa, balance,
    setTime: (t) => { now = t; },
    now: () => now,
  };
}

const u256 = (ret, i = 0) => BigInt('0x' + hex(ret.slice(32 * i, 32 * i + 32)));
const b32 = (ret, i = 0) => ret.slice(32 * i, 32 * i + 32);

async function view(c, to, sig, types = [], values = []) {
  const r = await c.send(c.eoa(0xbeef), to, call(sig, types, values));
  assert.ok(r.ok, sig);
  return r.ret;
}

// `escrows(id)` returns (depositor, recipient, token, expiry, status, amount, hashlock).
const OPEN = 1n, CLAIMED = 2n, REFUNDED = 3n;
const escrowField = async (c, swap, id, i) => u256(await view(c, swap, 'escrows(bytes32)', ['bytes32'], [id]), i);
const escrowStatus = (c, swap, id) => escrowField(c, swap, id, 4);
const escrowAmount = (c, swap, id) => escrowField(c, swap, id, 5);

const LOCK_ETH = 'lockEth(address,bytes32,uint64,bytes32,string)';
const LOCK_ERC20 = 'lockErc20(address,uint256,address,bytes32,uint64,bytes32,string)';
const CLAIM = 'claim(bytes32,bytes32)';
const REFUND = 'refund(bytes32)';

const secret = (n) => new Uint8Array(32).fill(n);
const hashlockOf = (p) => sha256(p);
const salt = (n) => new Uint8Array(32).fill(n);

async function setup() {
  const c = await chain();
  const swap = await c.deploy('CreditAtomicSwap.sol', 'CreditAtomicSwap');
  return { c, swap, alice: c.eoa(0xa11ce), bob: c.eoa(0xb0b) };
}

async function lockEth(c, swap, from, to, preimage, expiry, value = 1000n, s = 1) {
  return c.send(
    from,
    swap,
    call(LOCK_ETH, ['address', 'bytes32', 'uint64', 'bytes32', 'string'], [to, hashlockOf(preimage), expiry, salt(s), 'alice.xcr']),
    value,
  );
}

async function token(c, mode) {
  return c.deploy('test/SwapTestTokens.sol', 'TestToken', ['uint8'], [mode]);
}

async function fundAndApprove(c, tok, owner, spender, amount) {
  assert.ok((await c.send(owner, tok, call('mint(address,uint256)', ['address', 'uint256'], [owner, amount]))).ok);
  assert.ok((await c.send(owner, tok, call('approve(address,uint256)', ['address', 'uint256'], [spender, amount]))).ok);
}

async function lockToken(c, swap, tok, from, to, preimage, expiry, amount) {
  return c.send(
    from,
    swap,
    call(LOCK_ERC20, ['address', 'uint256', 'address', 'bytes32', 'uint64', 'bytes32', 'string'], [tok, amount, to, hashlockOf(preimage), expiry, salt(1), '']),
  );
}

const tokenBalance = async (c, tok, who) => u256(await view(c, tok, 'balanceOf(address)', ['address'], [who]));

// --- Tests -------------------------------------------------------------------------------

test('the contract compiles with no errors or warnings', () => {
  assert.deepEqual(problems, []);
  assert.ok(artifact('CreditAtomicSwap.sol', 'CreditAtomicSwap').evm.bytecode.object.length > 0);
});

test('a claim with the 32-byte SHA-256 preimage pays the recipient and publishes the preimage', async () => {
  const { c, swap, alice, bob } = await setup();
  const p = secret(0x71);
  const r = await lockEth(c, swap, alice, bob, p, START + 3600n);
  assert.ok(r.ok);
  const id = b32(r.ret);
  assert.equal(await escrowStatus(c, swap, id), OPEN);

  const wrong = await c.send(bob, swap, call(CLAIM, ['bytes32', 'bytes32'], [id, secret(0x72)]));
  assert.equal(wrong.revertId, errorId('InvalidSha256Preimage'));
  // The hashlock is SHA-256 over the raw 32 bytes, as Credits' `verify_htlc_preimage`; a
  // keccak256 hashlock does not open with the same secret.
  const k = await c.send(alice, swap, call(LOCK_ETH, ['address', 'bytes32', 'uint64', 'bytes32', 'string'], [bob, keccak_256(p), START + 3600n, salt(2), '']), 1n);
  assert.ok(k.ok);
  assert.equal((await c.send(bob, swap, call(CLAIM, ['bytes32', 'bytes32'], [b32(k.ret), p]))).revertId, errorId('InvalidSha256Preimage'));

  const before = await c.balance(bob);
  // Anyone may submit the claim; the money still goes to the recipient.
  const ok = await c.send(c.eoa(0xe7e), swap, call(CLAIM, ['bytes32', 'bytes32'], [id, p]));
  assert.ok(ok.ok);
  assert.equal((await c.balance(bob)) - before, 1000n);
  assert.equal(await escrowStatus(c, swap, id), CLAIMED);
  const claimed = ok.logs.find((l) => hex(l[1][0]) === hex(keccak_256(new TextEncoder().encode('Claimed(bytes32,bytes32)'))));
  assert.ok(claimed, 'Claimed event');
  assert.equal(hex(claimed[2]), hex(p), 'the event carries the preimage');

  const again = await c.send(bob, swap, call(CLAIM, ['bytes32', 'bytes32'], [id, p]));
  assert.equal(again.revertId, errorId('EscrowNotOpen'));
  const refund = await c.send(alice, swap, call(REFUND, ['bytes32'], [id]));
  assert.equal(refund.revertId, errorId('EscrowNotOpen'));
});

test('claims stop and refunds start at exactly the expiry', async () => {
  const { c, swap, alice, bob } = await setup();
  const p = secret(0x11);
  const expiry = START + 2n * 3600n;
  const id = b32((await lockEth(c, swap, alice, bob, p, expiry)).ret);

  c.setTime(expiry - 1n);
  assert.equal((await c.send(alice, swap, call(REFUND, ['bytes32'], [id]))).revertId, errorId('EscrowNotYetExpired'));
  c.setTime(expiry);
  assert.equal((await c.send(bob, swap, call(CLAIM, ['bytes32', 'bytes32'], [id, p]))).revertId, errorId('EscrowExpired'));
  const before = await c.balance(alice);
  assert.ok((await c.send(c.eoa(0xe7e), swap, call(REFUND, ['bytes32'], [id]))).ok);
  assert.equal((await c.balance(alice)) - before, 1000n);
  assert.equal(await escrowStatus(c, swap, id), REFUNDED);
  assert.equal((await c.send(bob, swap, call(CLAIM, ['bytes32', 'bytes32'], [id, p]))).revertId, errorId('EscrowNotOpen'));
});

test('a lock must run between 1 hour and 30 days and name a recipient and a hashlock', async () => {
  const { c, swap, alice, bob } = await setup();
  const p = secret(0x22);
  const bad = errorId('InvalidParameters');
  assert.equal((await lockEth(c, swap, alice, bob, p, START + MIN - 1n)).revertId, bad);
  assert.ok((await lockEth(c, swap, alice, bob, p, START + MIN)).ok);
  assert.ok((await lockEth(c, swap, alice, bob, p, START + MAX, 1000n, 2)).ok);
  assert.equal((await lockEth(c, swap, alice, bob, p, START + MAX + 1n, 1000n, 3)).revertId, bad);
  assert.equal((await lockEth(c, swap, alice, bob, p, START + 3600n, 0n, 4)).revertId, bad);
  assert.equal((await lockEth(c, swap, alice, c.eoa(0), p, START + 3600n, 1000n, 5)).revertId, bad);
  const zeroHash = await c.send(alice, swap, call(LOCK_ETH, ['address', 'bytes32', 'uint64', 'bytes32', 'string'], [bob, new Uint8Array(32), START + 3600n, salt(6), '']), 1n);
  assert.equal(zeroHash.revertId, bad);
  const longHandle = await c.send(alice, swap, call(LOCK_ETH, ['address', 'bytes32', 'uint64', 'bytes32', 'string'], [bob, hashlockOf(p), START + 3600n, salt(7), 'x'.repeat(129)]), 1n);
  assert.equal(longHandle.revertId, bad);
});

test('escrow ids cannot be reused, and include the depositor', async () => {
  const { c, swap, alice, bob } = await setup();
  const p = secret(0x33);
  const a = await lockEth(c, swap, alice, bob, p, START + 3600n);
  assert.ok(a.ok);
  assert.equal((await lockEth(c, swap, alice, bob, p, START + 3600n)).revertId, errorId('EscrowAlreadyExists'));
  // The same parameters from someone else make a different escrow: an id cannot be squatted.
  const m = await lockEth(c, swap, c.eoa(0x5a7), bob, p, START + 3600n);
  assert.ok(m.ok);
  assert.notEqual(hex(b32(m.ret)), hex(b32(a.ret)));
});

test('ERC-20 tokens that return true or nothing (USDT) lock, claim and refund', async () => {
  for (const mode of [0, 1]) {
    const { c, swap, alice, bob } = await setup();
    const tok = await token(c, mode);
    await fundAndApprove(c, tok, alice, swap, 5000n);
    const p = secret(0x44);
    const r = await lockToken(c, swap, tok, alice, bob, p, START + 3600n, 2000n);
    assert.ok(r.ok, `mode ${mode} lock`);
    const id = b32(r.ret);
    assert.equal(await escrowAmount(c, swap, id), 2000n);
    assert.ok((await c.send(bob, swap, call(CLAIM, ['bytes32', 'bytes32'], [id, p]))).ok);
    assert.equal(await tokenBalance(c, tok, bob), 2000n);

    const r2 = await lockToken(c, swap, tok, alice, bob, secret(0x45), START + 3600n, 3000n);
    assert.ok(r2.ok);
    c.setTime(START + 3600n);
    assert.ok((await c.send(alice, swap, call(REFUND, ['bytes32'], [b32(r2.ret)]))).ok);
    assert.equal(await tokenBalance(c, tok, alice), 3000n);
    assert.equal(await tokenBalance(c, tok, swap), 0n);
  }
});

test('a token that returns false, keeps a fee, or has no code cannot be locked', async () => {
  const { c, swap, alice, bob } = await setup();
  const falseTok = await token(c, 2);
  await fundAndApprove(c, falseTok, alice, swap, 5000n);
  assert.equal((await lockToken(c, swap, falseTok, alice, bob, secret(1), START + 3600n, 100n)).revertId, errorId('TransferFailed'));

  const feeTok = await token(c, 3);
  await fundAndApprove(c, feeTok, alice, swap, 5000n);
  assert.equal((await lockToken(c, swap, feeTok, alice, bob, secret(1), START + 3600n, 1000n)).revertId, errorId('InvalidParameters'));
  assert.equal(await tokenBalance(c, feeTok, alice), 5000n, 'nothing moved');

  assert.equal((await lockToken(c, swap, c.eoa(0x70c), alice, bob, secret(1), START + 3600n, 1n)).revertId, errorId('InvalidParameters'));
});

test('a token that delivers more than asked cannot be locked either, so the escrow id names what is held', async () => {
  const { c, swap, alice, bob } = await setup();
  const bonusTok = await token(c, 5);
  await fundAndApprove(c, bonusTok, alice, swap, 5000n);
  assert.equal((await lockToken(c, swap, bonusTok, alice, bob, secret(1), START + 3600n, 1000n)).revertId, errorId('InvalidParameters'));
  assert.equal(await tokenBalance(c, bonusTok, alice), 5000n, 'nothing moved');
  // A plain token locks for exactly the amount, and the stored amount is the one asked for.
  const plain = await token(c, 0);
  await fundAndApprove(c, plain, alice, swap, 5000n);
  const r = await lockToken(c, swap, plain, alice, bob, secret(2), START + 3600n, 1234n);
  assert.ok(r.ok);
  assert.equal(await escrowAmount(c, swap, b32(r.ret)), 1234n);
});

test('an escrow fits five storage slots and the source pins its compiler', () => {
  const src = readFileSync(here('../CreditAtomicSwap.sol'), 'utf8');
  assert.match(src, /^pragma solidity 0\.8\.\d+;$/m, 'an exact compiler version, no caret');
  assert.ok(src.includes(`pragma solidity ${solc.version().split('+')[0]};`), 'the version the tests compile with');
  const layout = JSON.parse(solc.compile(JSON.stringify({
    language: 'Solidity',
    sources: { 'CreditAtomicSwap.sol': { content: src } },
    settings: { evmVersion: EVM_VERSION, outputSelection: { '*': { '*': ['storageLayout'] } } },
  }))).contracts['CreditAtomicSwap.sol'].CreditAtomicSwap.storageLayout;
  const escrow = Object.values(layout.types).find((t) => t.label === 'struct CreditAtomicSwap.Escrow');
  assert.equal(escrow.numberOfBytes, String(5 * 32));
});

test('an ERC-777-style token hook cannot re-enter the swap', async () => {
  const { c, swap, alice, bob } = await setup();
  const victimSecret = secret(0x55);
  // An open ETH escrow whose preimage the attacker knows, paying someone else.
  const victim = b32((await lockEth(c, swap, alice, bob, victimSecret, START + 3600n, 7000n)).ret);

  const tok = await token(c, 4);
  const hook = await c.deploy('test/SwapTestTokens.sol', 'Hook', ['address'], [swap]);
  assert.ok((await c.send(alice, tok, call('mint(address,uint256)', ['address', 'uint256'], [hook, 1000n]))).ok);
  assert.ok((await c.send(alice, hook, call('approveToken(address,address,uint256)', ['address', 'address', 'uint256'], [tok, swap, 1000n]))).ok);
  assert.ok((await c.send(alice, hook, call('arm(bytes32,bytes32)', ['bytes32', 'bytes32'], [victim, victimSecret]))).ok);

  // The token calls the depositor's hook in the middle of `lockErc20`.
  const own = secret(0x56);
  const r = await c.send(alice, hook, call('lockToken(address,address,uint256,address,bytes32,uint64)', ['address', 'address', 'uint256', 'address', 'bytes32', 'uint64'], [swap, tok, 1000n, bob, hashlockOf(own), START + 3600n]));
  assert.ok(r.ok, 'the lock itself goes through');
  assert.equal(u256(await view(c, hook, 'attempts()')), 1n);
  assert.equal(u256(await view(c, hook, 'succeeded()')), 0n, 'no claim or refund got in');
  assert.equal(await escrowStatus(c, swap, victim), OPEN);

  // And the receiver's hook during `claim`.
  const tok2 = await token(c, 4);
  await fundAndApprove(c, tok2, alice, swap, 500n);
  const id = b32((await lockToken(c, swap, tok2, alice, hook, own, START + 3600n, 500n)).ret);
  assert.ok((await c.send(hook, tok2, call('setHook(address)', ['address'], [hook]))).ok);
  assert.ok((await c.send(bob, swap, call(CLAIM, ['bytes32', 'bytes32'], [id, own]))).ok);
  assert.equal(u256(await view(c, hook, 'attempts()')), 2n);
  assert.equal(u256(await view(c, hook, 'succeeded()')), 0n);
  assert.equal(await escrowStatus(c, swap, victim), OPEN);
});

test('an ETH recipient cannot re-enter the swap when paid', async () => {
  const { c, swap, alice, bob } = await setup();
  const hook = await c.deploy('test/SwapTestTokens.sol', 'Hook', ['address'], [swap]);
  const victimSecret = secret(0x66);
  const victim = b32((await lockEth(c, swap, alice, bob, victimSecret, START + 3600n, 9000n)).ret);
  assert.ok((await c.send(alice, hook, call('arm(bytes32,bytes32)', ['bytes32', 'bytes32'], [victim, victimSecret]))).ok);

  const p = secret(0x67);
  const id = b32((await lockEth(c, swap, alice, hook, p, START + 3600n, 1000n, 9)).ret);
  assert.ok((await c.send(bob, swap, call(CLAIM, ['bytes32', 'bytes32'], [id, p]))).ok);
  assert.equal(u256(await view(c, hook, 'attempts()')), 1n);
  assert.equal(u256(await view(c, hook, 'succeeded()')), 0n);
  assert.equal(await escrowStatus(c, swap, victim), OPEN);
  assert.equal(await c.balance(hook), 1000n);
});
