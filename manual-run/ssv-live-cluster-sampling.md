# SSV Live-Cluster Sampling Pass

Date: 2026-04-29
Target proxy: `0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1`
Views proxy: `0xafE830B6Ee262ba11cce5F32fDCd760FFE6a66e4`
RPC: `https://ethereum-rpc.publicnode.com`

## Result

No verified reportable finding survived this live-cluster pass.

The pass sampled recent mainnet cluster lifecycle events, reconstructed emitted `Cluster` structs, compared event-state hashes against raw proxy storage where needed, and simulated sensitive operations with `eth_call`. The only live state that initially looked materially suspicious was a zero-validator, active, positive-balance legacy SSV cluster after bulk validator removal. That state is real, but it is an intended self-resolution path rather than a public extraction path.

## Event Sampling

Recent event families checked from deployment block `24912723` onward:

- `ValidatorAdded`: 2082 logs
- `ValidatorRemoved`: 3965 logs
- `ClusterBalanceUpdated`: 1147 logs
- `ClusterLiquidated`: 47 logs
- `ClusterWithdrawn`: 9 logs
- `ClusterDeposited`: 38 logs
- `ClusterMigratedToETH`: 130 logs
- `OperatorRemoved`: 49 logs

High-signal sampled states:

- Recent liquidation: `0x8db03c5e582535d0b047fab21e70b0c6a58aa7f9a522640af05fa2851ca2b53`
- Pre-liquidation bulk validator removal: `0x4f93e6ea373a691d55f7ca6e0dfd94c8266f6eb66a49e2b0db0b103ae60eede4`
- Recent migrations: `0x761346076c42ba96e146d8390eab90a0c7485e636ac108995b4220b6d1964855`, `0x9e7ef1ba2637932656ef2b6895e97cbd5b9960740dcb35b2bba348873bea7c93`
- Recent deposit: `0xe7ac451becadce283cdf7cb22ed68f06a45b978615b5c3bf2e9090d877ece041`
- Recent effective-balance update: `0xc0528c3c70987c0145311148960a5379164c8bb54f76b274d4072896c38732c4`

## Falsified Path: Zero-Validator Active Cluster With Balance

Transaction `0x4f93e6ea373a691d55f7ca6e0dfd94c8266f6eb66a49e2b0db0b103ae60eede4` emitted 80 `ValidatorRemoved` events for:

- owner: `0xAF1beC9B5A0A35199529E8B8e7bC5B74C9bFd252`
- operator IDs: `[1482, 1491, 1492, 1494, 1518, 1622, 1690]`
- emitted cluster: `[0, 585566307950, 0, true, 102923560020800000000]`

This looked dangerous because `validatorCount == 0`, `active == true`, and `balance > 0`. Raw storage confirmed the state was real at blocks `24985955` through `24985988`. The correct cluster ID must use Solidity's `abi.encodePacked(address,uint64[])` array packing, not individually packed `uint64` arguments:

- cluster ID: `0x05c66b4dcacd1930f07a7ab57ccbfbc6295fb6766acdabb800638271ee263fd3`
- SSV storage slot: `0x306c35b55dc23de08ccd749a22f14e36682d9b5bdb44889c3fc34339b04452df`
- stored hash at block `24985956`: `0x5e842319f711621267bab0ad7b65e03f0310c9140f9c2dabb893ca00d73bc60c`
- event cluster hash: `0x5e842319f711621267bab0ad7b65e03f0310c9140f9c2dabb893ca00d73bc60c`

Why this is not a report:

- Public liquidation is blocked for zero-validator clusters because both ETH and SSV liquidation predicates return false when `validatorCount == 0`.
- The cluster owner is explicitly allowed to self-liquidate regardless of liquidation threshold.
- This exact design is covered by tests: owner self-liquidation is allowed when healthy, SSV self-liquidation returns remaining SSV balance to the owner, and removed-operator self-liquidation remains available.
- The sampled cluster was later self-resolved by `ClusterLiquidated` in tx `0x8db03c5e582535d0b047fab21e70b0c6a58aa7f9a522640af05fa2851ca2b53`.

Relevant tests executed:

```bash
npm test -- --grep "self-liquidate|self-liquidation|Owner can always self-liquidate|Owner can self-liquidate"
npm test -- test/integration/SSVNetwork/removedOperatorExplicitEB.test.ts
npm test -- test/sanity/removed-operator-with-deviated-cluster.test.ts
```

Results:

- self-liquidation grep: 13 passing
- removed-operator explicit EB integration: 4 passing
- removed-operator deviated cluster sanity matrix: 76 passing

## Falsified Path: Fresh ETH Migrations Immediately Liquidatable

Sampled migrated ETH clusters:

- owner `0x177bDa7243F8b2b641245158f01B5AfdF4a67caa`, operators `[2017, 2018, 2019, 2020]`, cluster `[1000, 2245320204, 0, true, 1590920496000000000]`
- owner `0x1DB131C9061e84B74b1abfc2593FDb77F330262E`, operators `[676, 677, 678, 679]`, cluster `[398, 2244545886, 0, true, 393343040208000000]`

`eth_call` results at latest:

- `isLiquidatable(...)`: `false`
- owner `withdraw(..., 1 wei, ...)`: succeeds
- owner withdraw of full emitted balance: reverts with `InsufficientBalance` after fee accrual/threshold accounting
- third-party `liquidate(...)`: reverts with `ClusterNotLiquidatable`
- owner self-liquidation: succeeds by design

This kills the immediate-migration liquidation hypothesis.

## Falsified Path: Recent Deposit Under-Collateralized After Accrual

Sample:

- owner `0x60cd284aDC16f5858C23B26c8377c13f72c49e35`
- operators `[25, 26, 27, 28]`
- cluster `[34, 2162602842, 0, true, 60440415755000000]`

`eth_call` results at latest:

- `isLiquidatable(...)`: `false`
- owner `withdraw(..., 1 wei, ...)`: succeeds
- owner full-balance withdraw: reverts with `InsufficientBalance`
- third-party liquidation: reverts with `ClusterNotLiquidatable`
- owner self-liquidation: succeeds by design

No third-party extraction or forced liquidation path was found.

## Falsified Path: Stale Effective-Balance Event Struct Usable As Current State

Sample:

- owner `0x17F3803682D543b4894b475BbEbD9f04B91d6835`
- operators `[1485, 1487, 1488, 1489]`
- event cluster `[185, 542924724164, 0, true, 1459166884648910000000]`

At latest, attempts to use this event cluster reverted with `IncorrectClusterVersion`. That means the event snapshot is no longer the current usable cluster state, so it is not directly exploitable as a stale-state replay.

## Notes For Further Hunting

The next useful direction is not basic lifecycle behavior. Those paths are heavily tested and the live samples match the intended model. The remaining realistic attack surface is narrower:

- stale or malformed oracle EB proofs that pass root validation;
- migration/accounting transitions where SSV and ETH cluster hashes can be made to coexist or be misclassified;
- raw storage-layout mistakes around `clusterEB`, `operatorEthVUnits`, and module upgrades;
- owner-contract or smart-wallet behaviors that make owner-only self-liquidation economically harmful to third parties outside the core contract assumptions.

## Follow-Up: Chronological Live Anomaly Scan

After the first sampling pass, a wider post-upgrade log scan was run across all cluster lifecycle events from block `24912723` to block `24987789`.
The scan included:

- `ValidatorAdded`
- `ValidatorRemoved`
- `ClusterLiquidated`
- `ClusterReactivated`
- `ClusterWithdrawn`
- `ClusterDeposited`
- `ClusterBalanceUpdated`
- `ClusterMigratedToETH`
- `OperatorRemoved`

The first merge pass incorrectly let older migration events overwrite later removals/liquidations because event families were grouped before merging.
That produced a false lead: active ETH-migrated clusters whose operator sets appeared to contain only removed operators.

The corrected chronological merge covered `7487` logs, `271` reconstructed cluster states, and `49` removed operators. It found `25` edge states involving removed operators or zero-validator active clusters. The apparently dangerous all-removed active clusters were already resolved by later `ValidatorRemoved` or `ClusterLiquidated` events once logs were ordered by `(blockNumber, transactionIndex, logIndex)`.

Two current edge states were simulated with live `eth_call`:

- zero-validator active cluster with positive balance:
  - owner `0xCDB35Fe42e19860B061BA6d1D85cE12C8F491ddF`
  - operators `[828, 829, 830, 831]`
  - cluster `[0, 45280770, 0, true, 1765087346700000]`
  - `getBalance`: `1765087346700000`
  - `isLiquidatable`: `false`
  - third-party `liquidate`: reverts `ClusterNotLiquidatable`
  - owner `withdraw(1)` and owner full withdraw: succeed
- active cluster with one removed operator:
  - owner `0xCDB35Fe42e19860B061BA6d1D85cE12C8F491ddF`
  - operators `[828, 829, 830, 2220]`
  - cluster `[1, 13601064, 0, true, 1530105399900000]`
  - `getBalance`: `1305543080100000`
  - `isLiquidatable`: `false`
  - third-party `liquidate`: reverts `ClusterNotLiquidatable`
  - owner `withdraw(1)`: succeeds
  - owner full stored-balance withdraw: reverts `InsufficientBalance`

Verdict: falsified as a reportable issue. The live states are either resolved or owner-resolvable, and no public extraction, forced liquidation, or fund freeze was found.

Additional focused verification:

```bash
npm test -- test/e2e/effective-balance/oracle-commits.test.ts test/unit/SSVStaking/claimEthRewards.test.ts test/unit/SSVStaking/onCSSVTransfer.test.ts test/unit/SSVStaking/solvencyInvariant.test.ts
```

Result: `53 passing`.

## Follow-Up: Validator Public-Key Duplication

Because SSV's historical slashing lesson is duplicate validator authority, the validator registry was checked for public-key uniqueness.
The contract stores validator state by `keccak256(abi.encodePacked(publicKey, owner))`, so uniqueness is enforced per owner rather than globally per validator public key.

Live post-upgrade `ValidatorAdded` logs were scanned for cross-owner public-key reuse:

- logs scanned: `2085`
- unique public keys: `2080`
- cross-owner duplicate public keys: `1`

The duplicate was:

- public key: `0x8d4aceedde017f7468c31fe44a3a763587e770f81f3234185351035d01dee1c2be1eba73e570c499b739e65e8a16e8b1`
- owner A added at block `24931324`, tx `0xcbea8ef74aa9d73731dad471f3579c7dee10f15d5b047e37ee26c936ff3155a8`
- owner A removed at block `24973950`, tx `0xc5da7ab6b9cd3745e440b5567ca96764f135312066c37e903d1043a1c47864d6`
- owner B added at block `24974085`, tx `0x27384553b40a3e1b49ee0a3fd6fe29cae29128f5b47fd0a7e702fca666c2bca6`

Live `getValidator(owner, publicKey)` confirmed owner A is no longer active and owner B is active, so this was not a simultaneous live duplicate.

Verdict: not a defended report yet. The code-level behavior appears to permit simultaneous cross-owner duplicate public keys, but a contract-only impact depends on whether offchain SSV operators accept malformed or duplicate `sharesData` for a validator public key that the registering account may not actually control. Without proving that offchain acceptance path or a live simultaneous duplicate, this remains an attack lead rather than an Immunefi-ready finding.

A local PoC test now proves the contract-level behavior:

```bash
npm test -- test/sanity/duplicate-validator-cross-owner.test.ts
```

Result: `1 passing`.

The PoC registers the same 48-byte validator public key for two different owners and verifies both `validatorPKs[keccak256(publicKey, owner)]` entries are non-zero at the same time. This proves the registry is owner-scoped, not globally public-key-scoped.

What remains unproven:

- whether SSV node/operator software accepts both registrations as live duties for the same validator public key;
- whether `sharesData` must cryptographically bind to the validator public key and operator set before operators act;
- whether a malicious second owner can create a duplicate registration without possessing the validator key material;
- whether the resulting offchain behavior produces slashable duties, fund loss, freeze, or another in-scope contract-linked impact.
