import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { network } from 'hardhat';
import { encodeFunctionData } from 'viem';

// Local/mock only (Pepper msg797/799/804). No on-chain tx.
// Fixed-length + fixed-cost calldata padding variant:
//   base spend calldata L0=548, z = zero bytes in base
//   append P=32 bytes: k zero bytes + (32-k) 0x01 bytes, k = ZTOT - z, ZTOT=224
//   total length 580, total zero bytes 224
//   calldata gas = 16*580 - 12*224 = 6592 (constant), valid iff 192<=z<=224
const P = 32;
const ZTOT = 296; // local mock proof (644B, many zero bytes); BSC cohort ZTOT=224 for 548B base, see evidence md
const FAR = 4102444800n;

function padCalldata(base: `0x${string}`) {
  const bytes = Buffer.from(base.slice(2), 'hex');
  const z = bytes.filter((b) => b === 0).length;
  const k = ZTOT - z;
  assert.ok([548,644].includes(bytes.length), `base len ${bytes.length}`); // 548 BSC real proof (60/60 gate rows); 644 local mock proof
  assert.ok(k >= 0 && k <= P, `z=${z} k=${k} out of range`);
  const pad = Buffer.concat([Buffer.alloc(P - k, 0x01), Buffer.alloc(k, 0x00)]);
  const padded = Buffer.concat([bytes, pad]);
  const cost = [...padded].reduce((s, b) => s + (b === 0 ? 4 : 16), 0);
  return { data: `0x${padded.toString('hex')}` as `0x${string}`, z, k, len: padded.length, cost };
}

void describe('padding verify local mock', async function () {
  const connection = await network.create();
  const { fhevm, viem } = connection;
  const [owner, agent, auditor, recipient] = await viem.getWalletClients();
  const publicClient = await viem.getPublicClient();
  const chainId = BigInt(await publicClient.getChainId());

  it('applied40/blocked60 fresh state: gasUsed constant with padding', async () => {
    const rows: any[] = [];
    for (let i = 0; i < 8; i++) {
      const amt = i % 2 === 0 ? 40n : 60n; // cap 50: applied / blocked
      const c: any = await viem.deployContract('BlindCap', [agent.account.address, auditor.account.address]);
      c.tokenContract = await viem.deployContract('MockConfidentialToken', []);
      const mint = await fhevm.helpers.encryptUint64({
        value: 100n,
        contractAddress: c.tokenContract.address,
        userAddress: owner.account.address,
      });
      await c.tokenContract.write.mint([c.address, mint.externalEuint64, mint.inputProof]);
      await c.write.setToken([c.tokenContract.address]);
      const cap = await fhevm.helpers.encryptUint64({
        value: 50n,
        contractAddress: c.address,
        userAddress: owner.account.address,
      });
      const ez = await fhevm.helpers.encryptUint64({
        value: 0n,
        contractAddress: c.address,
        userAddress: owner.account.address,
      });
      await c.write.openEpoch([cap.externalEuint64, cap.inputProof, ez.externalEuint64, ez.inputProof, 100n, true]);
      const enc = await fhevm.helpers.encryptUint64({
        value: amt,
        contractAddress: c.address,
        userAddress: agent.account.address,
      });
      const base = encodeFunctionData({
        abi: c.abi,
        functionName: 'spend',
        args: [enc.externalEuint64, enc.inputProof, recipient.account.address, 1n, FAR, 1n, chainId, c.address],
      });
      const { data, z, k, len, cost } = padCalldata(base);
      const hash = await agent.sendTransaction({ to: c.address, data });
      const receipt = await publicClient.waitForTransactionReceipt({ hash });
      assert.equal(receipt.status, 'success');
      rows.push({ i, amt: amt.toString(), z, k, len, cost, gasUsed: receipt.gasUsed.toString() });
      console.log(JSON.stringify(rows[rows.length - 1]));
    }
    // Cleartext mock branches on plaintext amount, so applied/blocked differ
    // locally (artifact; BSC gate mean diff was 1.1 gas). What padding must
    // prove: within each label, gasUsed identical despite varying z.
    for (const amt of ['40', '60']) {
      const gases = new Set(rows.filter((r) => r.amt === amt).map((r) => r.gasUsed));
      console.log('amt', amt, 'distinct gasUsed:', [...gases]);
      assert.equal(gases.size, 1, `gasUsed not constant within amt ${amt}`);
    }
  });
});
