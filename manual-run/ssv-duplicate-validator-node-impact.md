# SSV Duplicate Validator Node-Impact Check

Date: 2026-04-29
Contracts repo: `test/vulnerable-repos/ssv-network`
Node repo: `test/vulnerable-repos/ssv-node`

## Question

Can the same validator public key be registered by two different cluster owners, and will SSV node/operator software accept both registrations as live duties in a way that can cause slashing, freeze, or loss?

## Contract Layer

The contract layer allows the same validator public key to exist under two different owners because validator uniqueness is keyed by `(publicKey, owner)`, not by `publicKey` globally.

Local PoC:

```bash
npm test -- test/sanity/duplicate-validator-cross-owner.test.ts
```

Result: `1 passing`.

The PoC registers the same 48-byte validator public key for two different owners and confirms both `getValidatorData(publicKey, ownerA)` and `getValidatorData(publicKey, ownerB)` are nonzero simultaneously.

## Node Layer

The node software does not appear to accept both registrations as two simultaneous live duties in a single node process.

Evidence:

- Event handler looks up an existing share by validator public key only:
  `eh.nodeStorage.Shares().Get(txn, event.PublicKey)`.
- If a share exists and the incoming `ValidatorAdded` event has a different owner, the event is classified as malformed with `ErrShareBelongsToDifferentOwner`.
- Share storage is keyed by `ValidatorPubKey` only, not `(owner, ValidatorPubKey)`.
- The running validator map is also keyed by `ValidatorPK`, and duty execution finds validators by `duty.PubKey`.

Relevant code:

- `test/vulnerable-repos/ssv-node/eth/eventhandler/handlers.go`: duplicate-owner guard in `handleValidatorAdded`.
- `test/vulnerable-repos/ssv-node/registry/storage/shares.go`: `sharesStorage.Get`, `Save`, and DB keying by validator public key.
- `test/vulnerable-repos/ssv-node/operator/validators/validators_map.go`: running validators map keyed by `spectypes.ValidatorPK`.
- `test/vulnerable-repos/ssv-node/operator/validator/controller.go`: duty execution retrieves a validator by `duty.PubKey`.

## Current Verdict

The direct slashing impact is not proven. The current code evidence points the other way: onchain duplicate ownership is possible, but a node that has already stored owner A's share rejects owner B's duplicate `ValidatorAdded` event as malformed rather than scheduling two live validators for the same public key.

This means the strongest defensible statement today is:

> Contract accepts duplicate validator public keys across owners, but SSV node software appears to deduplicate/reject the second owner by public key, so node-level slashing or dual-duty impact is not currently proven.

However, this exposes a validation mismatch:

> The contract emits a valid `ValidatorAdded` event for owner B, while the node classifies that valid chain event as malformed and ignores the duplicate registration.

That is a stronger low/medium candidate than the slashing hypothesis if it can be tied to economic impact for owner B: owner B can have an onchain-active validator that the standard node software refuses to store or run.

## Proof Still Needed For A Report

To turn this into a reportable impact, we would need one of these artifacts:

1. A node test replaying two valid `ValidatorAdded` events with the same validator public key and different owners, showing both are stored and scheduled.
2. A node test showing the second event overwrites the first share and causes the first owner's validator to stop, lose duties, or become unremovable.
3. A live-node trace showing operators act on both registrations for the same validator public key.

The exact regression test should assert:

- after owner A event: share exists with `OwnerAddress == ownerA`;
- after owner B event with the same public key: event is either rejected as malformed and share remains owner A, or the test captures a concrete overwrite/start/stop behavior;
- validator controller has at most one running validator for that public key unless impact is being proven.

## Verification

Go was installed with Homebrew:

```bash
go version
```

Result: `go version go1.26.2 darwin/arm64`.

Focused node packages were executed:

```bash
GOCACHE=/tmp/go-build-cache GOMODCACHE=/tmp/go-mod-cache go test ./eth/eventhandler ./registry/storage ./operator/validators ./operator/validator
```

Results:

- `github.com/ssvlabs/ssv/eth/eventhandler`: ok
- `github.com/ssvlabs/ssv/registry/storage`: ok
- `github.com/ssvlabs/ssv/operator/validators`: no test files
- `github.com/ssvlabs/ssv/operator/validator`: ok

An additional eventhandler regression test was added:

```bash
GOCACHE=/tmp/go-build-cache GOMODCACHE=/tmp/go-mod-cache go test ./eth/eventhandler
```

Result: ok.

The test proves the validation mismatch:

- owner A's validator share is already stored;
- owner B submits a contract-valid `RegisterValidator` event for the same validator public key;
- event sync returns no error and advances the block;
- the node still stores the share under owner A;
- the share count does not increase;
- owner B's node nonce is consumed.

## Attacker Feasibility Check

An explicit attacker-feasibility regression was added to `eth/eventhandler/event_handler_test.go`.

Scenario:

- attacker controls owner B;
- attacker chooses a victim validator public key;
- attacker submits contract-valid `RegisterValidator(publicKey=victimPK, sharesData=signedByAttackerBLSKey)`;
- the simulated contract accepts the transaction and emits `ValidatorAdded`;
- node event sync processes the block without error.

Result:

- the node stores no share for the victim public key;
- the node stores no share for the attacker's BLS public key;
- the share count is unchanged;
- owner B's node nonce is consumed.

This verifies that a third party cannot poison node storage for a victim validator public key unless they can produce a valid `sharesData` signature under the victim's BLS key. That weakens the external griefing angle substantially. The remaining validation mismatch requires either the same validator key owner deliberately registering the same key under multiple SSV owners, leaked/compromised BLS signing ability, or another path that bypasses node signature validation.

## Remaining Angle Checks

### 1. Same validator key owner registers under multiple SSV owners

Verified as possible at the contract layer and rejected at the node layer.

- Contract uniqueness is `(publicKey, owner)`, so two owners can both be contract-active for the same validator public key.
- Node storage is keyed only by validator public key.
- If owner A's share is already stored, owner B's same-pubkey event is treated as malformed and ignored.

This is a real validation mismatch, but it is not an external attacker grief unless the attacker can sign valid `sharesData` for the victim validator key.

### 2. Leaked or compromised BLS key

If an attacker has the victim validator BLS signing key, they can create `sharesData` that passes node signature validation. That would make duplicate registration poisoning feasible, but the prerequisite is already a validator-key compromise. This is not a clean protocol vulnerability on its own and is unlikely to satisfy a bounty impact standard without a separate protocol path to obtain or misuse that key.

### 3. Signature-validation bypass

No bypass found in the node event ingestion paths checked.

- Live log processing calls `processEvent -> handleValidatorAdded`.
- Local YAML event processing calls `processLocalEvent -> handleValidatorAdded`.
- `handleValidatorAdded` verifies the event signature against `event.PublicKey` before share lookup or share creation.
- `LocalKeyManager.AddShare` additionally checks that the decrypted share private key matches the advertised share public key.

Important distinction:

- Live log processing swallows `MalformedEventError` and advances sync.
- Local event processing returns the error.

That difference explains why a contract-valid but node-invalid event becomes silently ignored during normal chain sync.

### 4. Contract accounting loss from node-ignored registration

Tested with a full network fixture.

Command:

```bash
npm test -- test/sanity/duplicate-validator-cross-owner.test.ts
```

Result: `2 passing`.

The added test registers a validator with `DEFAULT_SHARES`, which are node-invalid, and verifies:

- the contract accepts the registration;
- the cluster has `validatorCount == 1`;
- the cluster has a positive ETH balance;
- the owner can call `removeValidator`;
- the owner can withdraw the remaining ETH;
- the final cluster balance is zero.

This weakens an irreversible-loss claim. The validation mismatch can create a non-performing contract-active registration, but the direct owner recovery path works in the tested case.

## Updated Severity Assessment

Current evidence does not support slashing or third-party pre-registration griefing without the victim's BLS key.

The defensible issue is a contract/node validation inconsistency:

- contracts accept and account registrations without validating `sharesData`;
- nodes reject malformed or duplicate-owner shares offchain;
- normal node sync treats those contract-emitted events as malformed and continues.

The strongest provable impact is now:

- a node-invalid but contract-active registration accrues protocol/operator fees while it remains active;
- those accrued fees are not recoverable by the owner when they later remove and withdraw;
- if the owner leaves the node-invalid cluster underfunded near the liquidation threshold, it can become third-party liquidatable.

This is still not an external attacker trigger unless the attacker can produce valid `sharesData` for the victim key. The finding is therefore best framed as a contract accepting invalid registration material and charging/liquidating it according to normal accounting, while standard SSV nodes reject it as malformed.

## Repo-Wide Impact Gate Check

After broadening the search across the contracts and node repos, the remaining impact gates were checked directly:

### Forced liquidation

Provable only after the owner creates the node-invalid registration.

Added test:

- register a validator with node-invalid `DEFAULT_SHARES`;
- fund the cluster just above liquidation threshold;
- mine beyond the threshold window;
- `views.isLiquidatable(...)` becomes true;
- a third party can call `liquidate(...)`.

This is ordinary cluster accounting once the contract-active registration exists. The checked path does not give a third party a way to create the bad registration without the validator BLS signature.

### Unrecoverable fees

Provable for accrued protocol/operator fees.

Added tests:

- register a contract-active validator with `DEFAULT_SHARES`, which are node-invalid;
- mine 50 blocks;
- owner calls `removeValidator`;
- remaining withdrawable balance is lower than the initial deposit by exactly the expected fee burn;
- owner can withdraw the remainder, but the accrued fee delta is not recoverable.

The owner can still recover the remaining balance, so this is not total principal loss.

Added third-party boundary test:

- third party cannot remove the node-invalid validator;
- third party cannot withdraw the owner cluster's funds.

### Third-party trigger without victim BLS key

Falsified in the node eventhandler test.

An attacker can submit a contract-valid event with `publicKey = victimPK` and `sharesData` signed by a different BLS key, but the node rejects it before share creation because `handleValidatorAdded` verifies the signature against `event.PublicKey`.

### Signature-validation bypass

No bypass found in repo-wide node event ingestion paths checked.

- `processEvent` for live chain logs routes `ValidatorAdded` to `handleValidatorAdded`.
- `processLocalEvent` for local YAML events routes `ValidatorAdded` to `handleValidatorAdded`.
- `handleValidatorAdded` verifies `sharesData` signature before share lookup/creation.
- local key manager verifies decrypted share private key matches the advertised share public key.
- remote signer path delegates encrypted-share import to the signer client; `ssvsigner/ekm` unit tests passed.

## Broader Verification

Contract targeted suite:

```bash
npm test -- test/unit/SSVValidator/*.test.ts test/unit/SSVClusters/liquidate.test.ts test/unit/SSVClusters/withdraw.test.ts test/e2e/clusters-eth/cluster-reverts.test.ts test/e2e/clusters-eth/cluster-eth-lifecycle.test.ts
```

Result: `146 passing`.

Duplicate / node-invalid focused suite:

```bash
npm test -- test/sanity/duplicate-validator-cross-owner.test.ts
```

Result: `5 passing`.

Node targeted suite:

```bash
GOCACHE=/tmp/go-build-cache GOMODCACHE=/tmp/go-mod-cache go test ./eth/eventhandler ./eth/localevents ./operator/validator ./registry/storage
```

Result: passed.

Nested signer module:

```bash
cd ssvsigner
GOCACHE=/tmp/go-build-cache GOMODCACHE=/tmp/go-mod-cache go test ./ekm ./...
```

Relevant unit packages passed, including `github.com/ssvlabs/ssv/ssvsigner/ekm`, `github.com/ssvlabs/ssv/ssvsigner`, `keys`, `keystore`, `web3signer`, and command validation packages. Docker-backed signer e2e tests failed because Docker is unavailable in this environment (`Cannot connect to the Docker daemon`), not because of the duplicate-validator hypothesis.

## Final Three-Pass Closeout

The final closeout checked the three remaining attack surfaces before calling the SSV pass done: oracle proof validation, upgrade/storage layout, and live-state EB/migration edge cases.

### 1. Oracle proof validation

No reportable issue found.

Code-level gates checked:

- `commitRoot` only accepts registered oracle addresses and maps votes to stable `oracleId`.
- vote tracking is keyed by `keccak256(abi.encodePacked(blockNum, merkleRoot))`, so conflicting roots at the same block do not share weight.
- `blockNum` must be greater than `latestCommittedBlock` and not in the future.
- cSSV voting supply is frozen on the first vote for a `(blockNum, root)` round.
- `updateClusterBalance` validates the current cluster hash before using `(owner, operatorIds)` to derive `clusterId`.
- EB updates must use `latestCommittedBlock`, cannot replay an older root for the same cluster, and must prove `keccak256(abi.encodePacked(keccak256(abi.encode(clusterId, effectiveBalance))))` under the committed root.
- EB bounds enforce `validatorCount * 32 <= effectiveBalance <= validatorCount * 2048`.

Targeted verification:

```bash
npm test -- test/unit/SSVDAO/commitRoot.test.ts test/e2e/effective-balance/oracle-commits.test.ts test/e2e/effective-balance/eb-edge-cases.test.ts test/e2e/effective-balance/eb-updates.test.ts
```

Result: `59 passing`.

### 2. Upgrade and storage layout

No reportable issue found.

Storage uses separate EIP-7201-style namespaces:

- `ssv.network.storage.main`
- `ssv.network.storage.protocol`
- `ssv.network.storage.eb`
- `ssv.network.storage.staking`
- `ssv.network.storage.reentrancy`

The v2.0.0 staking initializer writes only the new staking namespace fields through `initializeSSVStaking(... reinitializer(3))`. Repeated initialization is blocked by the initializer versioning. The prior fork-state differential also confirmed live proxy implementation slots, module routing, and bytecode hashes matched the mainnet attestation.

Targeted verification:

```bash
npm test -- test/integration/SSVNetwork.test.ts --grep "Constructor, initializer and upgrades|initializeSSVStaking"
```

Result: `2 passing`.

### 3. EB and migration live-state edge cases

No reportable issue found.

The closeout focused on the areas most likely to hide state-specific accounting bugs:

- SSV to ETH migration refund settlement;
- liquidated-cluster migration;
- migration with removed operators;
- repeated migrations sharing operators;
- explicit EB vUnit increases and decreases;
- auto-liquidation after EB updates;
- removed-operator deviation cleanup;
- cross-cluster shared-operator accounting;
- cluster sizes of 4, 7, 10, and 13 operators.

Targeted verification:

```bash
npm test -- test/e2e/migration/*.test.ts test/e2e/effective-balance/*.test.ts test/sanity/vunits-cluster-size-matrix.test.ts test/sanity/precision-governance-boundaries.test.ts test/sanity/ssv3-stale-vunits-liquidation.test.ts test/sanity/removed-operator-with-deviated-cluster.test.ts
```

Result: `164 passing`.

## Final Status

The only concrete behavior proved in this thread remains the contract/node validation mismatch for duplicate or malformed validator share material. It is real behavior, and the added tests prove fee accrual and possible liquidation after an owner creates a node-invalid contract-active registration.

That still does not become a defensible SSV bounty finding under the available impact language because:

- no third-party path was found to create the bad registration without the victim validator BLS signature;
- node-side validation rejects duplicate-owner and wrong-signature share material;
- owner removal and withdrawal recovery paths work for the remaining balance;
- the final oracle, upgrade/storage, and EB/migration passes did not uncover a stronger exploit chain.
