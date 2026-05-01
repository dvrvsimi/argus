# SSV Manual Audit Ledger

Date: 2026-04-29
Target: `test/vulnerable-repos/ssv-network`
Profile: `src/knowledge/protocols/ssv-network.json`

## Result

No verified reportable finding survived this pass.

This pass focused on post-mortem-driven attack paths rather than audit-report replay:
staking share backing, oracle quorum manipulation, module routing, validator lifecycle duplication,
operator degradation/removal, legacy SSV-to-ETH migration, and EB/vUnit accounting.

## Falsified Candidates

### Whitelisting-contract reentrancy resurrects removed operator state

Hypothesis: during `registerValidator`, `OperatorLib.updateClusterOperatorsOnRegistration` loads an operator into memory, then calls an external whitelisting contract. A malicious whitelist contract owned by the operator could reenter `removeOperator`, then the outer registration could write the stale in-memory operator back to storage.

Verdict: falsified. The call is made through `ISSVWhitelistingContract.isWhitelisted`, which is declared `view`; Solidity emits a `STATICCALL`. The whitelist contract cannot perform state-changing reentrancy such as `removeOperator` from that hook. This remains a useful pattern to keep in the profile, but it is not exploitable in the current code.

### Oracle replacement double-vote / quorum bypass

Hypothesis: replacing an oracle mid-round could let old and new addresses vote for the same root, or let a new oracle vote against a frozen supply snapshot with different weight.

Verdict: falsified. Votes are keyed by stable `oracleId`, not address. Replacement updates the reverse mapping but inherits the same `oracleId`, so a replacement address cannot revote for the same commitment. Supply is frozen per `(blockNum, root)` on first vote. Targeted tests passed.

### cSSV transfer, unstake, and claim ordering steals rewards

Hypothesis: transfer hooks, burn-before-withdrawal, zero-balance claims, or dust rounding could let a user claim another holder's accrued ETH or leave backed SSV insolvent.

Verdict: falsified for the tested flows. `onCSSVTransfer` settles sender and receiver before balance movement; `requestUnstake` syncs and settles before burning; `withdrawUnlocked` only releases already burned cSSV requests after cooldown. Dust behavior is known and bounded; targeted staking tests passed.

### Removed-operator explicit EB/vUnit accounting drift

Hypothesis: deleting `operatorEthVUnits` on operator removal could underflow, double-charge, or skip DAO/operator deviation cleanup during liquidation, EB update, migration, reactivation, or validator removal.

Verdict: falsified by code review and regression tests. Removed operators are skipped where their `ethSnapshot.block == 0`, deviation cleanup is applied to live operators and DAO totals, and migration preserves frozen SSV/ETH indices without recharging removed operators. The broad removed-operator and migration suites passed.

### Stale caller-supplied cluster snapshot replay

Hypothesis: because many functions accept `Cluster memory`, an old cluster struct could be replayed after a mutation to withdraw, remove validators, liquidate, or update EB against stale state.

Verdict: falsified. `validateHashedCluster` binds the supplied struct to the current stored cluster hash before mutation. Replay tests across update, liquidation, remove, and reactivate paths passed.

### Module-routing selector or fallback bypass

Hypothesis: user-facing proxy functions could route to modules with weaker access control, or fallback could expose mutating module selectors through the views module.

Verdict: no low-privilege bypass found. User-facing privileged functions enforce `onlyOwner` on the proxy before delegatecall. Fallback routes unknown selectors to the configured views module; the mutating module selectors are explicitly routed through guarded proxy functions. Direct module calls do not operate on proxy storage and are not the scoped asset impact path.

## Verification Run

Commands executed:

```bash
npm test -- --grep "Oracle Commits|SSV-2|stale snapshot replay matrix|E2E Staking Edge Cases"
npm test -- --grep "removeOperator\\(\\)|Cluster with a removed operator|Migration Regression"
npm test -- test/sanity/*.test.ts test/e2e/cross-cutting/*.test.ts test/e2e/migration/*.test.ts test/e2e/effective-balance/*.test.ts
```

Results:

- 36 passing
- 98 passing, 6 pending
- 202 passing

Live checks:

- `owner()` on `0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1` returned `0xb35096b074fdb9bBac63E3AdaE0Bbde512B2E6b6`.
- `getVersion()` returned `v2.0.0`.
- `getQuorumBps()` returned `7500`.
- `getOracle(1..4)` matched the configured oracle addresses.

## Next High-Value Passes

1. Fork-state differential checks against live mainnet storage: module addresses, implementation bytecode hashes, CSSV token address, staking balances, and representative active clusters.
2. A focused custom test for whitelist staticcall assumptions, mostly as regression documentation.
3. Gas griefing search on `withdrawUnlocked` with 2000 requests and on bulk validator operations, comparing against Immunefi medium impact thresholds.
