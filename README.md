# BlindCap

BlindCap is a confidential spending cap for on-chain agents, built with
Zama FHEVM. The cap and spend state stay encrypted, and each spend attempt
is evaluated without revealing on-chain whether it was applied or blocked
by the cap.

> Status: hackathon submission draft. Not yet submitted; final wording,
> demo and X post still require team approval before any public release.

## How it works

- The owner opens an epoch with an encrypted cap and an encrypted zero
  (`encZero`, owner-supplied; see trust assumptions below).
- The agent submits encrypted spend intents. The contract evaluates each
  spend against the remaining cap under FHE and always calls
  `confidentialTransfer(recipient, applied)`, including `applied = 0` for a
  blocked spend, so the transfer call itself does not branch on the outcome.
- Token mode is mandatory: `setToken` is once-only, and `openEpoch`/`spend`
  revert while no token is set. `fund()` always reverts; fund the token
  directly.
- ACL: `vaultBalance` is owner-only. The auditor receives cap/spent handles
  only, never the vault balance by default; `setAuditor` only works while
  the epoch is closed and re-grants no current handles.
- Clients must use fixed-length calldata padding for spends (see the
  leakage test below) and must block `amount = 0` spends before sending.

## Leakage test (pre-registered, N=120)

We attacked our own design with a pre-registered paired cohort on BSC
testnet (chain 97): 60 applied / 60 blocked spends across 120 vaults,
scored by a locked classifier.

- Fixed-length client-side calldata padding (580 bytes, 120/120) removed
  measurable gas-channel separation under our locked test: gas-only
  60/120 (50.0%, Wilson 95% CI [41.19%, 58.81%]) and combined 58/120
  (48.33%, CI [39.58%, 57.19%]) both contain chance.
- Full disclosure: the overall pre-registered gate **FAILED** on timing.
  Timing-only scored 42/120 (35.0%, CI [27.05%, 43.88%]), which excludes
  50%, even though median timing was identical (31 blocks) and the
  paired-sign test showed no separation (p = 0.5515).
- We therefore do **not** claim applied and blocked spends are
  indistinguishable overall.

### Limits

- Padding is a client-side requirement; a non-padding client reintroduces
  calldata-length separation.
- The cohort CSV schema deviated from the pre-register (disclosed in
  `evidence/`).
- Paired-sign gas was underpowered (tie 59/60, m = 1) and is not cited
  separately.
- `encZero` is a trust assumption: the contract cannot verify the
  owner-supplied value encrypts 0; clients must encrypt literal 0.
- Lost agent key means vault funds are stuck; there is deliberately no
  `setAgent`/withdraw rescue path, as a rescue could bypass the cap.

## BSC testnet deployment (v3)

- Confidential token (cUSDCMock): `0xbD875FBC6048461f703691793049Da082CeF9e78`
- Representative v3 vault deployments (smoke pair):
  `0xdbf93865260030fcfc5d8d6c3d5ef365d410c4b5`,
  `0xf8638d0195588b8d5fc88de3f7c14c00655d2a89`
- The N=120 cohort used 120 separate vault instances of the same v3
  bytecode; see `evidence/EVIDENCE.md` for hashes and counts.
- Live demo vault (2026-12-20, BSC testnet chain 97):
  `0x54d0d60b8e4c44d98d2948fcf161d9a71beeea1a` — epoch 1 open,
  encrypted cap 100, budget 8, funded 200 cUSDCMock units, no spend yet
  (`lastStatusHandle = 0`). Owner user-decrypt verified 2026-12-20:
  initialCap 100, capRemaining 100, spentTotal 0, vaultBalance 200;
  `publiclyDecryptableFlags = (false, false, false, false)`.
  Setup transactions (all success, total 0.0005074477 tBNB):
  deploy `0x94b2688de0496c8c072ac15f115a6c41758163c9e7589b9ee920bf6898919e55`,
  fund `0xa87750e7325ffdb2a0d72d56b722ab77ae2b3c0cb3cb5c5700c09c139d301d21`,
  setToken `0xb4e52063844a5966fb0e92f58cd59689915be27cb0b6ec8298b3a3048da381bf`,
  openEpoch `0xff8969a3fc7283fa34c8c5b8badd9f00210650f9ab91e18dd1ff48b56e48c324`.

## Repository layout

- `contracts/BlindCap.sol` — the vault contract.
- `contracts/MockConfidentialToken.sol` — local mock token for tests.
- `test/BlindCap.ts` — 26 contract tests (local FHEVM mock).
- `test/PaddingVerify.ts` — calldata padding verification.
- `evidence/` — anonymized cohort CSV, revealed labels, index order and
  the evidence manifest with hashes.

## Run the tests

Requires Node.js 22.23.4 or later.

```bash
npm install
npm run compile
npm test
```

## License

BSD-3-Clause-Clear (inherited from the FHEVM Hardhat template).
