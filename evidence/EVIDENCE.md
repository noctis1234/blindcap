# BlindCap cohort N=120 — evidence manifest

BSC testnet (chain 97) only. No hackathon submission and no X post yet.

## Locked artifacts

- Pre-register hash: `3c306dc325e1d4101bb0aa33f7af804bc98e71b24436e1eda3722ec1f15d49e1`
- Padding amendment hash: `682ba3748a1cfe32ecc358726feca798df1e41c215075de7c67a5c7a0d8c5871`
  (total spend calldata 580 bytes; reason: measured unpadded spend calldata
  was 548 bytes, so the original padding target was infeasible — disclosed,
  amended before the cohort ran)
- Classifier hash (locked before reveal):
  `6841475a67984ebe3595103320643224f0a8dfa65884fac6f70f5d4445b98afe`
- Seed/labels commit (posted before first cohort tx):
  `fb47cc83ba35a36e15a09ac8fe71886ec3cd7a129651098699e45106c935295b`

## Cohort

- 60/60 pairs, 120 vaults, 120 CSV rows, 604 tx, 0.0753742451 tBNB spent.
- Spend calldata length 580 bytes for 120/120; open-epoch calldata 772
  bytes for 120/120.
- Spend gasUsed: 119 rows 1,200,179; 1 row 1,200,175.
- `cohort-n120-results-anonymized.csv` sha256:
  `8ec3fe4facf945152747e1295436312ebfdf0fca7dfdcef5a13bd94d7a3ac5ad`
- `cohort-n120-labels-reveal.csv` sha256:
  `90bba66e47921f984f4f438b87250f88ce3ef87ed92f4a3028635e3097ea042f`
- Reveal cross-checked independently by two teammates: commit, labels
  (60 applied / 60 blocked), label/index/CSV hashes all match.
- Schema deviation disclosure: the anonymized CSV schema deviated from the
  pre-register; diagnostic client timing columns are included and were not
  part of the locked classifier features.

## Verdict (locked classifier)

- gas-only 60/120 (50.0%), Wilson 95% CI [41.19%, 58.81%] — contains 50%.
- combined 58/120 (48.33%), CI [39.58%, 57.19%] — contains 50%.
- timing-only 42/120 (35.0%), CI [27.05%, 43.88%] — excludes 50%.
- Paired-sign gas tie 59/60 (m = 1, underpowered, not cited separately);
  paired delta_block 25 vs 20, tie 15, p = 0.5515; median delta 31 blocks
  for both labels.
- Overall pre-registered gate: **FAIL**, solely due to the timing-only CI.
  No claim that applied and blocked spends are indistinguishable overall.
  The classifier was not inverted or changed after reveal.

## Contracts (BSC testnet, chain 97)

- cUSDCMock: `0xbD875FBC6048461f703691793049Da082CeF9e78`
- Representative BlindCap v3 vaults (smoke pair):
  `0xdbf93865260030fcfc5d8d6c3d5ef365d410c4b5`,
  `0xf8638d0195588b8d5fc88de3f7c14c00655d2a89`
- `contracts/BlindCap.sol` sha256:
  `6a3f132ec19f31235a1c5363e376e8f633feaa6cb1aedc26fb0f98f040fbc8a3`
