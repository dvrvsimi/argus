# SSV Argus-Mirrored Hunt Ledger

Date: 2026-04-30
Targets:

- contracts: `test/vulnerable-repos/ssv-network`
- node: `test/vulnerable-repos/ssv-node`
- profile: `src/knowledge/protocols/ssv-network.json`

## Method Correction

The earlier ledgers used too many existing regression tests as primary proof. This ledger restates the work in the shape Argus is supposed to enforce:

1. generate attack hypotheses from the protocol profile and post-mortem playbook;
2. identify attacker entry point, controlled variables, invariant, and sink;
3. run a custom probe, live trace, or node/contracts differential;
4. record a finding only if exploit construction survives falsification.

Existing tests are treated as corroboration only. The primary evidence below is either custom test code added during this hunt, new cross-pass adversarial probes, live-state traces, or direct code-level call-semantics checks.

## Custom Probe Inventory

New or hunt-specific probes used as primary evidence:

- `test/sanity/argus-cross-pass-adversarial.test.ts`
- `test/sanity/duplicate-validator-cross-owner.test.ts`
- `eth/eventhandler/event_handler_test.go` duplicate/malformed share cases
- live mainnet storage/codehash/event sampling recorded in:
  - `manual-run/ssv-fork-state-differential.md`
  - `manual-run/ssv-live-cluster-sampling.md`

Focused command run:

```bash
npm test -- test/sanity/argus-cross-pass-adversarial.test.ts test/sanity/duplicate-validator-cross-owner.test.ts test/sanity/ssv2-frozen-supply-quorum.test.ts test/sanity/stale-snapshot-replay-matrix.test.ts test/sanity/migration-removed-operator-eth-index.test.ts test/sanity/ssv-staking-dust.test.ts
```

Result: `25 passing`.

Node differential:

```bash
GOCACHE=/tmp/go-build-cache GOMODCACHE=/tmp/go-mod-cache go test ./eth/eventhandler
```

Result: passed.

## Hunter Records

### H-01: duplicate validator public key creates live duties or offchain slash/freeze

Hunter: lifecycle-duplicity-hunter.

Attacker entry:

- `SSVValidators.registerValidator`
- node `eth/eventhandler.handleValidatorAdded`

Controlled variables:

- `publicKey`
- `sharesData`
- `owner`
- `operatorIds`

Invariant:

- a validator public key should not become accepted as live by nodes under two incompatible owners;
- a third party should not be able to poison a victim public key without the victim BLS signature.

Custom probe:

- `duplicate-validator-cross-owner.test.ts` proves contracts accept the same public key under two owners because the storage key is `keccak256(publicKey, owner)`.
- `event_handler_test.go` proves the node rejects a duplicate public key for a different owner as malformed.
- `event_handler_test.go` proves an attacker cannot submit victim public key plus attacker-signed shares; signature verification is against the event public key before share creation.

Outcome:

- Behavior exists at contract layer.
- No external exploit survived. A third-party attacker needs the victim validator BLS key or valid shares for that public key.
- Self-created node-invalid registrations can accrue fees and become liquidatable, but that is owner-triggered.

Status: not reportable under current impact language.

### H-02: stale caller-supplied `Cluster` snapshot replays after mutation

Hunter: lifecycle-duplicity-hunter / operator-degradation-hunter.

Attacker entry:

- `deposit`
- `withdraw`
- `liquidate`
- `removeValidator`
- `reactivate`
- `updateClusterBalance`

Controlled variables:

- user-supplied `Cluster memory`
- `operatorIds`
- `clusterOwner`
- mutation ordering

Invariant:

- every mutating call must bind the supplied `Cluster` struct to the current storage hash before using it for fees, withdrawal, liquidation, or EB update.

Custom probe:

- `argus-cross-pass-adversarial.test.ts`: attacker deposits 1 wei into another user's cluster, then the owner attempts to withdraw using the stale pre-deposit cluster.
- Result: reverts with `IncorrectClusterState`.
- Corroborating matrix: `stale-snapshot-replay-matrix.test.ts` covers update, liquidation, remove, reactivation, EB stale replay, and liquidation replay.

Outcome:

- Falsified. `validateHashedCluster` blocks stale snapshot replay before value movement.

Status: rejected hypothesis.

### H-03: oracle conflicting roots, supply changes, or replacement bypass quorum

Hunter: oracle-quorum-hunter.

Attacker entry:

- `commitRoot`
- `replaceOracle`
- `stake`
- `requestUnstake`
- `updateClusterBalance`

Controlled variables:

- cSSV supply timing;
- root/block pair;
- oracle vote ordering;
- EB proof target.

Invariant:

- one or two compromised oracles, supply changes, or conflicting roots should not apply a malicious EB root without the configured oracle-slot quorum.

Custom probe:

- `argus-cross-pass-adversarial.test.ts`: root A gets an oracle vote at high supply, then cSSV supply is burned down, root B gets an isolated tiny frozen supply and one vote, root A receives two more votes and commits.
- Result: root weights remain isolated by `(blockNum, root)`, root B does not inherit root A weight, and root A still needs three oracle slots.
- The probe surfaced an important nuance: frozen supply is per `(block, root)`, not per block. That still does not bypass slot quorum because the attacker cannot manufacture oracle IDs.
- `argus-cross-pass-adversarial.test.ts`: EB proof for attacker-derived cluster ID cannot update the victim owner/operator cluster.

Outcome:

- Falsified for a lower-privilege attacker. Incorrect oracle data remains out of scope unless contract validation is bypassed.

Status: rejected hypothesis.

### H-04: module routing / fallback selector bypass

Hunter: module-routing-hunter.

Attacker entry:

- `SSVNetwork.updateModule`
- unknown selectors routed through fallback to views module

Controlled variables:

- function selector;
- `moduleId`;
- `moduleAddress`;
- caller.

Invariant:

- low-privilege callers must not rewire module routing or route mutating selectors through weaker view/fallback paths.

Custom probe:

- `argus-cross-pass-adversarial.test.ts`: non-owner attempts `updateModule(SSV_VIEWS, attackerAddress)` and owner attempts to set a non-contract module address.
- Result: low-privilege call reverts; non-contract target reverts.
- Prior live-state trace confirms deployed module table and bytecode hashes match the mainnet attestation.

Outcome:

- Falsified. No lower-privilege module-routing bypass found.

Status: rejected hypothesis.

### H-05: legacy SSV and ETH cluster maps coexist after migration

Hunter: migration-accounting-hunter.

Attacker entry:

- `migrateClusterToETH`
- `liquidateSSV`
- `withdraw`

Controlled variables:

- old SSV `Cluster` snapshot;
- migrated ETH `Cluster` snapshot;
- same `owner/operatorIds` cluster ID.

Invariant:

- migration must delete the legacy SSV map entry and create only the ETH map entry, preventing post-migration action through the old accounting path.

Custom probe:

- `argus-cross-pass-adversarial.test.ts`: create legacy SSV cluster, upgrade, migrate to ETH, then attempt `liquidateSSV` with the stale legacy cluster.
- Result: `liquidateSSV` reverts with `IncorrectClusterState`; fresh ETH `withdraw` succeeds.

Outcome:

- Falsified. The old map cannot be used after migration.

Status: rejected hypothesis.

### H-06: removed operator frozen ETH index creates phantom fee charge after migration

Hunter: operator-degradation-hunter / migration-accounting-hunter.

Attacker entry:

- `removeOperator`
- `migrateClusterToETH`
- post-migration `withdraw`

Controlled variables:

- remove one or more operators after ETH index accrual;
- migrate legacy SSV cluster referencing removed operators;
- settle immediately post-migration.

Invariant:

- removed operators' frozen ETH indexes must contribute to cluster index initialization but must not be charged again as post-migration live accrual.

Custom probe:

- `migration-removed-operator-eth-index.test.ts`: removed-operator frozen `ethSnapshot.index` is included in migration `cluster.index`.
- same file: first post-migration `withdraw` does not charge phantom fees.
- same file: multiple removed operators and liquidated SSV migration variants preserve frozen indices.

Outcome:

- Falsified. No double charge or skipped frozen-index issue survived.

Status: rejected hypothesis.

### H-07: cSSV reward/unstake ordering creates underbacking or dust extraction

Hunter: share-backing-hunter.

Attacker entry:

- `stake`
- `requestUnstake`
- `withdrawUnlocked`
- `claimEthRewards`
- cSSV transfer hook

Controlled variables:

- transfer timing;
- full balance unstake;
- dust-sized rewards;
- zero-supply intervals.

Invariant:

- SSV backing must equal cSSV supply plus pending withdrawal requests; ETH reward dust must not become extractable beyond allocated pool balances.

Custom probe:

- `ssv-staking-dust.test.ts`: all participants withdraw and no SSV dust remains stranded in staking after the constructed lifecycle.
- Earlier focused staking solvency probes showed backing equality through stake, partial/full unstake, withdraw, rewards, and transfer settlement.

Outcome:

- No underbacked-share or dust extraction path survived.
- Existing dust behavior is bounded and does not show external theft.

Status: rejected hypothesis.

### H-08: live deployment drift invalidates local assumptions

Hunter: module-routing-hunter / live-state differential.

Attacker entry:

- deployed proxy storage;
- module routing table;
- CSSV staking authority;
- live oracle/parameter state.

Controlled variables:

- none directly; this checks whether deployed reality differs from audited code.

Invariant:

- live scoped contracts must match the deployment attestation and repo assumptions used for exploit analysis.

Custom live trace:

- raw `eth_getStorageAt` reads of ERC1967 implementation slots and `SSVStorage.load().ssvContracts`;
- `cast codehash` for implementation/modules/CSSV;
- live calls for owner, version, oracles, quorum, cooldown, staking balances, cSSV supply, SSV backing.

Outcome:

- No exploitable drift found.
- Two deployed-state fork failures were harness drift, not protocol drift.

Status: rejected hypothesis.

### H-09: live clusters contain state-specific exploit not present in synthetic fixtures

Hunter: live-cluster sampler.

Attacker entry:

- live event-derived `Cluster` structs;
- `withdraw`;
- `liquidate`;
- `updateClusterBalance`;
- `migrateClusterToETH`;
- `removeValidator`.

Controlled variables:

- public caller using exact emitted live cluster state;
- third-party liquidator path;
- owner-only path checked for boundary.

Invariant:

- a live active cluster with unusual state, especially zero validators with balance or recent migration, must not allow public extraction or forced liquidation outside intended rules.

Custom live trace:

- sampled recent mainnet `ValidatorRemoved`, `ClusterLiquidated`, `ClusterMigratedToETH`, `ClusterDeposited`, and `ClusterBalanceUpdated` events;
- reconstructed cluster IDs and storage hashes;
- simulated `isLiquidatable`, `withdraw`, `liquidate`, and owner self-liquidation via `eth_call`.

Outcome:

- Zero-validator active positive-balance state was real but owner-resolvable and later self-resolved.
- Public liquidation/withdraw extraction was blocked.
- Recent migrated/deposited/EB-updated clusters did not expose immediate public liquidation or stale-state replay.

Status: rejected hypothesis.

## Result

After re-framing the work in Argus form, the conclusion did not change: no defensible SSV bounty finding survived.

The strongest real behavior remains H-01: contracts accept duplicate or malformed validator share material that standard SSV node software rejects. The added node tests block the external attacker path because valid `sharesData` must match the advertised validator public key. Without a third-party way to create the bad registration, the impact remains self-inflicted fees/liquidation rather than a reportable loss of other users' funds or promised returns.
