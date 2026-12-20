import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { network } from 'hardhat';

const MAX = 2n ** 64n - 1n;
const FAR = 4102444800n; // 2100-01-01

void describe('BlindCap v2 port (Iggy 12 + sec15-17)', async function () {
  const connection = await network.create();
  const { fhevm, viem } = connection;
  const [owner, agent, auditor, recipient, stranger] = await viem.getWalletClients();
  const publicClient = await viem.getPublicClient();
  const chainId = BigInt(await publicClient.getChainId());

  async function encFor(c: any, value: bigint, user = agent) {
    return fhevm.helpers.encryptUint64({
      value,
      contractAddress: c.address,
      userAddress: user.account.address,
    });
  }
  async function mintToVault(c: any, amt: bigint) {
    const e = await fhevm.helpers.encryptUint64({
      value: amt,
      contractAddress: c.tokenContract.address,
      userAddress: owner.account.address,
    });
    await c.tokenContract.write.mint([c.address, e.externalEuint64, e.inputProof]);
  }
  async function deploy(cap: bigint, fundAmt: bigint = cap, budget = 100n) {
    const c: any = await viem.deployContract('BlindCap', [
      agent.account.address,
      auditor.account.address,
    ]);
    c.tokenContract = await viem.deployContract('MockConfidentialToken', []);
    if (fundAmt > 0n) await mintToVault(c, fundAmt);
    await c.write.setToken([c.tokenContract.address]);
    const enc = await encFor(c, cap, owner);
    const ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, budget, true]);
    return c;
  }
  const tokenBalance = async (c: any, who: any) =>
    fhevm.helpers.decryptUint64({
      euint64: await c.tokenContract.read.balanceHandle([who.account.address]),
      contractAddress: c.tokenContract.address,
      userAddress: who.account.address,
    });
  async function spendRaw(c: any, enc: any, opts: any = {}) {
    const epoch = opts.epoch ?? (await c.read.epoch());
    const hash = await c.write.spend(
      [
        enc.externalEuint64,
        enc.inputProof,
        opts.recipient ?? recipient.account.address,
        opts.nonce ?? 1n,
        opts.expiry ?? FAR,
        epoch,
        opts.chainId ?? chainId,
        opts.contract ?? c.address,
      ],
      { account: (opts.from ?? agent).account },
    );
    return publicClient.waitForTransactionReceipt({ hash });
  }
  async function spend(c: any, amt: bigint, opts: any = {}) {
    return spendRaw(c, await encFor(c, amt), opts);
  }
  const dec = (c: any, handle: any, user = owner) =>
    fhevm.helpers.decryptUint64({
      euint64: handle,
      contractAddress: c.address,
      userAddress: user.account.address,
    });
  const remaining = async (c: any, user = owner) => dec(c, await c.read.capRemainingHandle(), user);
  const spent = async (c: any, user = owner) => dec(c, await c.read.spentTotalHandle(), user);
  const balance = async (c: any) => dec(c, await c.read.vaultBalanceHandle());
  const status = async (c: any, user = agent) =>
    fhevm.helpers.decryptBool({
      ebool: await c.read.lastStatusHandle(),
      contractAddress: c.address,
      userAddress: user.account.address,
    });
  async function state(c: any) {
    const [r, s] = [await remaining(c), await spent(c)];
    return { remaining: r, spent: s };
  }

  // Port order per Pepper msg522: 8, 5, 2 first.
  void it('8 underflow/boundary: cap7 spend8 blocked, spend7 applied, spend1 blocked', async () => {
    const c = await deploy(7n);
    await spend(c, 8n, { nonce: 1n });
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 7n, spent: 0n });
    await spend(c, 7n, { nonce: 2n });
    assert.equal(await status(c), true);
    assert.deepEqual(await state(c), { remaining: 0n, spent: 7n });
    await spend(c, 1n, { nonce: 3n });
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 0n, spent: 7n });
  });

  void it('5 double_spend_split: 60 applied, 60 blocked, spent stays 60', async () => {
    const c = await deploy(100n);
    await spend(c, 60n, { nonce: 1n });
    await spend(c, 60n, { nonce: 2n });
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 40n, spent: 60n });
  });

  void it('2 blocked_consumes_nonce+budget: cap50 spend60 blocked tx ok, retry nonce reverts', async () => {
    const c = await deploy(50n, 50n, 10n);
    const receipt = await spend(c, 60n, { nonce: 1n });
    assert.equal(receipt.status, 'success');
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 50n, spent: 0n });
    assert.equal(await c.read.budgetRemaining(), 9n);
    await assert.rejects(spend(c, 10n, { nonce: 1n }));
    // ACL on new handles after blocked spend: owner/auditor ok, agent not
    assert.equal(await remaining(c, auditor), 50n);
    await assert.rejects(remaining(c, agent));
  });

  void it('1 replay: same nonce new ciphertext/recipient reverts, spent 60', async () => {
    const c = await deploy(100n);
    await spend(c, 60n, { nonce: 1n });
    await assert.rejects(spend(c, 10n, { nonce: 1n, recipient: stranger.account.address }));
    assert.deepEqual(await state(c), { remaining: 40n, spent: 60n });
  });

  void it('3 cross_domain metadata reverts keep nonce; fixed metadata applies', async () => {
    const c = await deploy(100n);
    await assert.rejects(spend(c, 10n, { nonce: 1n, chainId: 999n }));
    await assert.rejects(spend(c, 10n, { nonce: 1n, contract: stranger.account.address }));
    await assert.rejects(spend(c, 10n, { nonce: 1n, epoch: 99n }));
    await assert.rejects(spend(c, 10n, { nonce: 1n, from: owner })); // wrong agent
    assert.equal(await c.read.nonceUsed([1n, 1n]), false);
    assert.equal(await c.read.budgetRemaining(), 100n);
    await spend(c, 10n, { nonce: 1n });
    assert.equal(await status(c), true);
    assert.deepEqual(await state(c), { remaining: 90n, spent: 10n });
  });

  void it('4 expired reverts keep nonce; unexpired same nonce applies', async () => {
    const c = await deploy(100n);
    await assert.rejects(spend(c, 10n, { nonce: 1n, expiry: 1n }));
    assert.equal(await c.read.nonceUsed([1n, 1n]), false);
    await spend(c, 10n, { nonce: 1n });
    assert.deepEqual(await state(c), { remaining: 90n, spent: 10n });
  });

  void it('12 zero recipient reverts keep nonce; correct recipient applies', async () => {
    const c = await deploy(100n);
    await assert.rejects(
      spend(c, 10n, { nonce: 1n, recipient: '0x0000000000000000000000000000000000000000' }),
    );
    assert.equal(await c.read.nonceUsed([1n, 1n]), false);
    await spend(c, 10n, { nonce: 1n });
    assert.deepEqual(await state(c), { remaining: 90n, spent: 10n });
  });

  void it('6 overflow_amt: spend MAX vs cap100 blocked, no wrap', async () => {
    const c = await deploy(100n);
    await spend(c, MAX, { nonce: 1n });
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 100n, spent: 0n });
  });

  void it('7 overflow_spent: cap MAX spend MAX applied, spend1 blocked, spent MAX', async () => {
    const c = await deploy(MAX, MAX);
    await spend(c, MAX, { nonce: 1n });
    assert.equal(await status(c), true);
    assert.deepEqual(await state(c), { remaining: 0n, spent: MAX });
    await spend(c, 1n, { nonce: 2n });
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 0n, spent: MAX });
  });

  void it('9 ACL: agent status only, owner/auditor cap+spent, stranger/auditor-status denied', async () => {
    const c = await deploy(100n);
    await spend(c, 30n, { nonce: 1n });
    assert.equal(await status(c, agent), true);
    await assert.rejects(remaining(c, agent));
    await assert.rejects(spent(c, agent));
    assert.equal(await remaining(c, owner), 70n);
    assert.equal(await spent(c, auditor), 30n);
    await assert.rejects(remaining(c, stranger));
    await assert.rejects(status(c, auditor)); // auditor not granted per-intent status
    // recipient decrypts own token balance, agent cannot
    assert.equal(await tokenBalance(c, recipient), 30n);
    await assert.rejects(tokenBalance(c, agent));
  });

  void it('10 probe_budget: budget8, 9th attempt reverts, nonce kept', async () => {
    const c = await deploy(123456n, 123456n, 8n);
    for (let i = 1; i <= 8; i++) {
      await spend(c, BigInt(i * 1000), { nonce: BigInt(i) });
    }
    assert.equal(await c.read.budgetRemaining(), 0n);
    await assert.rejects(spend(c, 1n, { nonce: 9n }));
    assert.equal(await c.read.nonceUsed([1n, 9n]), false);
  });

  void it('11 zero_amt: applied no-op, consumes nonce+budget, replay reverts', async () => {
    const c = await deploy(100n, 100n, 10n);
    await spend(c, 0n, { nonce: 1n });
    assert.equal(await status(c), true);
    assert.deepEqual(await state(c), { remaining: 100n, spent: 0n });
    assert.equal(await c.read.budgetRemaining(), 9n);
    await assert.rejects(spend(c, 0n, { nonce: 1n }));
  });

  void it('15 copied amount + new nonce/recipient: cap100 blocked, cap150 applied (proof not one-time)', async () => {
    const c = await deploy(100n);
    const enc = await encFor(c, 60n);
    await spendRaw(c, enc, { nonce: 1n });
    await spendRaw(c, enc, { nonce: 2n, recipient: stranger.account.address });
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 40n, spent: 60n });

    const c2 = await deploy(150n);
    const enc2 = await encFor(c2, 60n);
    await spendRaw(c2, enc2, { nonce: 1n });
    await spendRaw(c2, enc2, { nonce: 2n, recipient: stranger.account.address });
    assert.equal(await status(c2), true);
    assert.deepEqual(await state(c2), { remaining: 30n, spent: 120n });
  });

  void it('16 budget global carry-over: same-cap rotation no refill, changed cap after cooldown refills', async () => {
    const c = await deploy(100n, 100n, 2n);
    await spend(c, 10n, { nonce: 1n });
    await spend(c, 10n, { nonce: 2n });
    assert.equal(await c.read.budgetRemaining(), 0n);
    await c.write.closeEpoch();
    let enc = await encFor(c, 100n, owner);
    let ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 99n, false]);
    assert.equal(await c.read.budgetRemaining(), 0n); // carry-over, 99 ignored
    await assert.rejects(spend(c, 1n, { nonce: 1n }));
    await c.write.closeEpoch();
    const testClient: any = await viem.getTestClient();
    await testClient.increaseTime({ seconds: 86401 });
    await testClient.mine({ blocks: 1 });
    enc = await encFor(c, 200n, owner);
    ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 5n, true]);
    assert.equal(await c.read.budgetRemaining(), 5n);
    await spend(c, 10n, { nonce: 1n });
    assert.equal(await status(c), true);
  });

  void it('17 balance<cap: cap100/bal30 spend60 blocked, 30 applied, 1 blocked, mint70 spend70 applied', async () => {
    const c = await deploy(100n, 30n);
    await spend(c, 60n, { nonce: 1n });
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 100n, spent: 0n });
    assert.equal(await balance(c), 30n);
    await spend(c, 30n, { nonce: 2n });
    assert.equal(await status(c), true);
    await spend(c, 1n, { nonce: 3n });
    assert.equal(await status(c), false);
    await mintToVault(c, 70n);
    await spend(c, 70n, { nonce: 4n });
    assert.equal(await status(c), true);
    assert.deepEqual(await state(c), { remaining: 0n, spent: 100n });
    assert.equal(await balance(c), 0n);
  });

  void it('FHEVM copied-proof: cross-contract and owner-cap ciphertext rejected, nonce kept', async () => {
    const c1 = await deploy(100n);
    const c2 = await deploy(100n);
    const encForC1 = await encFor(c1, 10n);
    await assert.rejects(spendRaw(c2, encForC1, { nonce: 1n }));
    assert.equal(await c2.read.nonceUsed([1n, 1n]), false);
    const ownerEnc = await encFor(c1, 50n, owner); // cap-style ciphertext by owner
    await assert.rejects(spendRaw(c1, ownerEnc, { nonce: 1n }));
    assert.equal(await c1.read.nonceUsed([1n, 1n]), false);
    // other submitter of agent ciphertext: onlyAgent
    const agentEnc = await encFor(c1, 10n);
    await assert.rejects(spendRaw(c1, agentEnc, { nonce: 1n, from: stranger }));
    assert.equal(await c1.read.nonceUsed([1n, 1n]), false);
  });

  void it('FHEVM stale handle: old epoch handle keeps old value, agent locked out of new cap', async () => {
    const c = await deploy(100n);
    await spend(c, 30n, { nonce: 1n });
    const oldHandle = await c.read.capRemainingHandle();
    await c.write.closeEpoch();
    const enc = await encFor(c, 200n, owner);
    const ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 100n, false]);
    assert.equal(await dec(c, oldHandle, owner), 70n); // stale = old epoch only
    assert.equal(await remaining(c, owner), 200n);
    await assert.rejects(remaining(c, agent));
    await assert.rejects(spend(c, 10n, { nonce: 2n, epoch: 1n })); // old-epoch intent
    await spend(c, 10n, { nonce: 1n }); // nonce reuse across epochs ok
    assert.equal(await status(c), true);
    assert.deepEqual(await state(c), { remaining: 190n, spent: 10n });
  });

  void it('FHEVM gas+event: applied vs blocked gas, event has only intentId/epoch/timestamp', async () => {
    const cA = await deploy(100n);
    const rApplied = await spend(cA, 30n, { nonce: 1n });
    const cB = await deploy(100n);
    const rBlocked = await spend(cB, 101n, { nonce: 1n });
    const cZ = await deploy(100n);
    const rZero = await spend(cZ, 0n, { nonce: 1n });
    console.log(
      `GAS applied=${rApplied.gasUsed} blocked=${rBlocked.gasUsed} zero=${rZero.gasUsed} ` +
        `delta_blocked_applied=${rBlocked.gasUsed - rApplied.gasUsed}`,
    );
    for (let i = 0; i < 3; i++) {
      const ca = await deploy(100n);
      const ra = await spend(ca, 30n, { nonce: 1n });
      const cb = await deploy(100n);
      const rb = await spend(cb, 101n, { nonce: 1n });
      console.log(`GAS sample${i} applied=${ra.gasUsed} blocked=${rb.gasUsed} delta=${rb.gasUsed - ra.gasUsed}`);
    }
    const logs = await cA.getEvents.SpendAttempt({}, { fromBlock: 0n });
    assert.equal(logs.length, 1);
    assert.deepEqual(Object.keys(logs[0].args).sort(), ['epoch', 'intentId', 'timestamp']);
    assert.equal(logs[0].args.intentId, 1n);
    assert.equal(logs[0].args.epoch, 1n);
  });

  void it('19 token mode sec17: vaultBalance=token handle, always transfer(applied) incl 0, assert off-chain', async () => {
    const c: any = await viem.deployContract('BlindCap', [
      agent.account.address,
      auditor.account.address,
    ]);
    const tok: any = await viem.deployContract('MockConfidentialToken', []);
    const mintEnc = await fhevm.helpers.encryptUint64({
      value: 30n,
      contractAddress: tok.address,
      userAddress: owner.account.address,
    });
    await tok.write.mint([c.address, mintEnc.externalEuint64, mintEnc.inputProof]);
    await c.write.setToken([tok.address]);
    const enc = await encFor(c, 100n, owner);
    const ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 100n, true]);
    const tokBal = async (who: any) =>
      fhevm.helpers.decryptUint64({
        euint64: await tok.read.balanceHandle([who.account.address]),
        contractAddress: tok.address,
        userAddress: who.account.address,
      });
    const transferred = async () => dec(c, await c.read.lastTransferredHandle(), owner);
    // cap100/balance30: spend60 blocked, transfer(0) still called
    await spend(c, 60n, { nonce: 1n });
    assert.equal(await status(c), false);
    assert.equal(await transferred(), 0n); // off-chain assert transferred==applied
    assert.equal(await balance(c), 30n); // vaultBalance mirrors token handle
    await spend(c, 30n, { nonce: 2n });
    assert.equal(await status(c), true);
    assert.equal(await transferred(), 30n);
    assert.equal(await tokBal(recipient), 30n);
    assert.equal(await balance(c), 0n);
    await spend(c, 1n, { nonce: 3n });
    assert.equal(await status(c), false);
    assert.equal(await transferred(), 0n);
    assert.deepEqual(await state(c), { remaining: 70n, spent: 30n });
  });

  void it('20 sub-asserts msg531 a-d: ACL both ways, flags false, auditor rotation cuts future handles', async () => {
    const c = await deploy(100n);
    await spend(c, 30n, { nonce: 7n });
    // (a) owner+auditor decrypt cap AND spent; stranger nothing; flags false
    assert.equal(await remaining(c, owner), 70n);
    assert.equal(await spent(c, owner), 30n);
    assert.equal(await remaining(c, auditor), 70n);
    assert.equal(await spent(c, auditor), 30n);
    await assert.rejects(remaining(c, stranger));
    await assert.rejects(spent(c, stranger));
    await assert.rejects(status(c, stranger));
    assert.deepEqual(await c.read.publiclyDecryptableFlags(), [false, false, false, false]);
    // old handle never granted to agent; (d) intentId == nonce, not a hash
    const oldHandle = await c.read.capRemainingHandle();
    await assert.rejects(dec(c, oldHandle, agent));
    const logs = await c.getEvents.SpendAttempt({}, { fromBlock: 0n });
    assert.equal(logs[0].args.intentId, 7n);
    assert.deepEqual(Object.keys(logs[0].args).sort(), ['epoch', 'intentId', 'timestamp']);
    // (b) msg668: rotation while epoch open reverts; close first, then rotate
    await assert.rejects(c.write.setAuditor([stranger.account.address]));
    await c.write.closeEpoch();
    await c.write.setAuditor([stranger.account.address]);
    // no re-grant of current handles: new auditor cannot read closed epoch
    await assert.rejects(dec(c, oldHandle, stranger));
    const enc = await encFor(c, 200n, owner);
    const ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 100n, false]);
    await spend(c, 10n, { nonce: 1n });
    await assert.rejects(remaining(c, auditor));
    await assert.rejects(spent(c, auditor));
    assert.equal(await remaining(c, stranger), 190n);
    assert.equal(await spent(c, stranger), 10n);
    assert.equal(await dec(c, oldHandle, auditor), 70n); // old epoch only, explicit limit
  });

  void it('21 sec15 recipientB payout: 0 at cap100, 60 at cap150', async () => {
    const c = await deploy(100n);
    const enc = await encFor(c, 60n);
    await spendRaw(c, enc, { nonce: 1n });
    await spendRaw(c, enc, { nonce: 2n, recipient: stranger.account.address });
    assert.equal(await tokenBalance(c, stranger), 0n);
    const c2 = await deploy(150n);
    const enc2 = await encFor(c2, 60n);
    await spendRaw(c2, enc2, { nonce: 1n });
    await spendRaw(c2, enc2, { nonce: 2n, recipient: stranger.account.address });
    assert.equal(await tokenBalance(c2, stranger), 60n);
  });

  void it('22 msg538/541/543: setAuditor onlyOwner, event (epoch,intentId), token-revert rollback', async () => {
    const c = await deploy(100n);
    // setAuditor: agent/auditor/stranger all revert, auditor unchanged
    for (const who of [agent, auditor, stranger]) {
      await assert.rejects(
        c.write.setAuditor([stranger.account.address], { account: who.account }),
      );
    }
    assert.equal((await c.read.auditor()).toLowerCase(), auditor.account.address.toLowerCase());
    // owner: zero address reverts; msg668 rotation while epoch open reverts
    await assert.rejects(c.write.setAuditor(['0x0000000000000000000000000000000000000000']));
    await assert.rejects(c.write.setAuditor([stranger.account.address]));
    assert.equal((await c.read.auditor()).toLowerCase(), auditor.account.address.toLowerCase());
    // event (epoch,intentId) unique across epochs: same nonce in epoch 1 and 2
    await spend(c, 10n, { nonce: 1n });
    await c.write.closeEpoch();
    // valid rotation only once epoch closed
    await c.write.setAuditor([stranger.account.address]);
    assert.equal((await c.read.auditor()).toLowerCase(), stranger.account.address.toLowerCase());
    const enc = await encFor(c, 100n, owner);
    const ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 100n, false]);
    await spend(c, 10n, { nonce: 1n });
    const logs = await c.getEvents.SpendAttempt({}, { fromBlock: 0n });
    assert.deepEqual(
      logs.map((l: any) => [l.args.epoch, l.args.intentId]),
      [
        [1n, 1n],
        [2n, 1n],
      ],
    );
    // token transfer revert (pause stand-in): whole spend reverts,
    // nonce + budget + cap roll back, intent retryable (Edison msg542)
    const c2: any = await viem.deployContract('BlindCap', [
      agent.account.address,
      auditor.account.address,
    ]);
    const rtok: any = await viem.deployContract('RevertingConfidentialToken', []);
    await c2.write.setToken([rtok.address]);
    const enc2 = await encFor(c2, 100n, owner);
    const ez2 = await encFor(c2, 0n, owner);
    await c2.write.openEpoch([enc2.externalEuint64, enc2.inputProof, ez2.externalEuint64, ez2.inputProof, 5n, true]);
    await assert.rejects(spend(c2, 10n, { nonce: 1n }));
    assert.equal(await c2.read.nonceUsed([1n, 1n]), false);
    assert.equal(await c2.read.budgetRemaining(), 5n);
    assert.deepEqual(await state(c2), { remaining: 100n, spent: 0n });
  });

  void it('23 msg589: setToken once-only + mandatory token-mode, normal flow unchanged', async () => {
    const c: any = await viem.deployContract('BlindCap', [
      agent.account.address,
      auditor.account.address,
    ]);
    const tok: any = await viem.deployContract('MockConfidentialToken', []);
    c.tokenContract = tok;
    // openEpoch before setToken reverts, epoch/budget untouched
    const enc = await encFor(c, 100n, owner);
    const ez = await encFor(c, 0n, owner);
    await assert.rejects(
      c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 100n, true]),
    );
    assert.equal(await c.read.epoch(), 0n);
    assert.equal(await c.read.epochOpen(), false);
    assert.equal(await c.read.budgetRemaining(), 0n);
    // spend before setToken reverts even with epoch simulated open
    // (storage: epoch slot4, epochOpen slot5, budgetRemaining slot6)
    const testClient: any = await viem.getTestClient();
    const pad = (v: bigint) => `0x${v.toString(16).padStart(64, '0')}`;
    await testClient.setStorageAt({ address: c.address, index: pad(4n), value: pad(1n) });
    await testClient.setStorageAt({ address: c.address, index: pad(5n), value: pad(1n) });
    await testClient.setStorageAt({ address: c.address, index: pad(6n), value: pad(10n) });
    assert.equal(await c.read.epochOpen(), true);
    await assert.rejects(spend(c, 40n, { nonce: 1n, epoch: 1n }));
    assert.equal(await c.read.nonceUsed([1n, 1n]), false); // nonce not consumed
    assert.equal(await c.read.budgetRemaining(), 10n); // budget not consumed
    // reset simulated epoch
    await testClient.setStorageAt({ address: c.address, index: pad(4n), value: pad(0n) });
    await testClient.setStorageAt({ address: c.address, index: pad(5n), value: pad(0n) });
    await testClient.setStorageAt({ address: c.address, index: pad(6n), value: pad(0n) });
    // setToken guards: zero reverts, non-owner reverts, first set ok, second reverts
    await assert.rejects(c.write.setToken(['0x0000000000000000000000000000000000000000']));
    for (const who of [agent, auditor, stranger]) {
      await assert.rejects(c.write.setToken([tok.address], { account: who.account }));
    }
    await mintToVault(c, 100n);
    await c.write.setToken([tok.address]);
    const tok2: any = await viem.deployContract('MockConfidentialToken', []);
    await assert.rejects(c.write.setToken([tok2.address])); // no rotation
    await assert.rejects(c.write.setToken([tok.address])); // not even same token
    assert.equal((await c.read.token()).toLowerCase(), tok.address.toLowerCase());
    // normal flow unchanged: mint100 -> openEpoch cap100 -> spend40 applied -> spend61 blocked
    const enc2 = await encFor(c, 100n, owner);
    const ez2 = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc2.externalEuint64, enc2.inputProof, ez2.externalEuint64, ez2.inputProof, 100n, true]);
    await spend(c, 40n, { nonce: 1n });
    assert.equal(await status(c), true);
    assert.deepEqual(await state(c), { remaining: 60n, spent: 40n });
    assert.equal(await tokenBalance(c, recipient), 40n);
    await spend(c, 61n, { nonce: 2n });
    assert.equal(await status(c), false);
    assert.deepEqual(await state(c), { remaining: 60n, spent: 40n });
    assert.equal(await tokenBalance(c, recipient), 40n);
    assert.equal(await balance(c), 60n);
  });

  void it('24 msg625/634: zero agent/auditor revert, fund() locked, spend0 consumes nonce+budget', async () => {
    await assert.rejects(
      viem.deployContract('BlindCap', [
        '0x0000000000000000000000000000000000000000',
        auditor.account.address,
      ]),
    );
    await assert.rejects(
      viem.deployContract('BlindCap', [
        agent.account.address,
        '0x0000000000000000000000000000000000000000',
      ]),
    );
    const c: any = await viem.deployContract('BlindCap', [
      agent.account.address,
      auditor.account.address,
    ]);
    const tok: any = await viem.deployContract('MockConfidentialToken', []);
    c.tokenContract = tok;
    // fund() reverts before setToken (no internal accounting to be overwritten)
    const f = await encFor(c, 50n, owner);
    await assert.rejects(c.write.fund([f.externalEuint64, f.inputProof]));
    await mintToVault(c, 100n);
    await c.write.setToken([tok.address]);
    // ...and after setToken
    const f2 = await encFor(c, 50n, owner);
    await assert.rejects(c.write.fund([f2.externalEuint64, f2.inputProof]));
    const enc = await encFor(c, 100n, owner);
    const ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 100n, true]);
    assert.equal(await balance(c), 100n); // fund attempts changed nothing
    // spend amount=0: status true, nonce+budget consumed, cap/balance unchanged
    await spend(c, 0n, { nonce: 1n });
    assert.equal(await status(c), true);
    assert.equal(await c.read.nonceUsed([1n, 1n]), true);
    assert.equal(await c.read.budgetRemaining(), 99n);
    assert.deepEqual(await state(c), { remaining: 100n, spent: 0n });
    assert.equal(await balance(c), 100n);
  });

  void it('25 msg625: encZero trust assumption documented (owner ez=5 leaks on blocked)', async () => {
    const c: any = await viem.deployContract('BlindCap', [
      agent.account.address,
      auditor.account.address,
    ]);
    const tok: any = await viem.deployContract('MockConfidentialToken', []);
    c.tokenContract = tok;
    await mintToVault(c, 100n);
    await c.write.setToken([tok.address]);
    const enc = await encFor(c, 100n, owner);
    const ezBad = await encFor(c, 5n, owner); // owner error: encZero must encrypt 0
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ezBad.externalEuint64, ezBad.inputProof, 100n, true]);
    await spend(c, 101n, { nonce: 1n }); // blocked by cap...
    assert.equal(await status(c), false);
    // ...but applied = select(false, 101, 5) = 5 still transfers, cap drops to 95
    assert.equal(await tokenBalance(c, recipient), 5n);
    assert.deepEqual(await state(c), { remaining: 95n, spent: 10n });
  });

  void it('26 msg668 ACL: vault owner-only, setAuditor closed-epoch only, no re-grant', async () => {
    const c = await deploy(100n);
    const vault = async (user: any) => dec(c, await c.read.vaultBalanceHandle(), user);
    const transferred = async (user: any) => dec(c, await c.read.lastTransferredHandle(), user);
    await spend(c, 30n, { nonce: 1n }); // applied
    // (a) vaultBalance: owner only; auditor/agent/recipient/stranger denied
    assert.equal(await vault(owner), 70n);
    for (const who of [auditor, agent, recipient, stranger]) {
      await assert.rejects(vault(who));
    }
    // auditor still gets cap/spent (explicit grant class unchanged)
    assert.equal(await remaining(c, auditor), 70n);
    assert.equal(await spent(c, auditor), 30n);
    // lastTransferred: BlindCap grants owner only; auditor/agent/stranger denied.
    // MOCK LIMITATION: MockConfidentialToken grants the same transferred
    // handle to recipient, so recipient CAN decrypt locally (30). Pin real
    // cUSDCMock behavior before claiming recipient-denied (msg668 report).
    assert.equal(await transferred(owner), 30n);
    for (const who of [auditor, agent, stranger]) {
      await assert.rejects(transferred(who));
    }
    assert.equal(await transferred(recipient), 30n);
    await spend(c, 101n, { nonce: 2n }); // blocked: re-grant check on new handles
    assert.equal(await status(c), false);
    assert.equal(await vault(owner), 70n);
    await assert.rejects(vault(auditor));
    assert.equal(await transferred(owner), 0n);
    await assert.rejects(transferred(auditor));
    // (b) rotation while epoch open reverts, auditor unchanged
    await assert.rejects(c.write.setAuditor([stranger.account.address]));
    assert.equal((await c.read.auditor()).toLowerCase(), auditor.account.address.toLowerCase());
    const closedCap = await c.read.capRemainingHandle();
    const closedSpent = await c.read.spentTotalHandle();
    await c.write.closeEpoch();
    await c.write.setAuditor([stranger.account.address]);
    // no re-grant: new auditor cannot read just-closed epoch handles
    await assert.rejects(dec(c, closedCap, stranger));
    await assert.rejects(dec(c, closedSpent, stranger));
    await assert.rejects(vault(stranger));
    // next epoch: new auditor gets cap/spent grants, vault stays owner-only,
    // old auditor cut from new handles
    const enc = await encFor(c, 200n, owner);
    const ez = await encFor(c, 0n, owner);
    await c.write.openEpoch([enc.externalEuint64, enc.inputProof, ez.externalEuint64, ez.inputProof, 100n, false]);
    await spend(c, 10n, { nonce: 1n });
    assert.equal(await remaining(c, stranger), 190n);
    assert.equal(await spent(c, stranger), 10n);
    await assert.rejects(vault(stranger));
    await assert.rejects(remaining(c, auditor));
    await assert.rejects(spent(c, auditor));
    assert.equal(await vault(owner), 60n);
  });
});
