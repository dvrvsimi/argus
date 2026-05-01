# SSV Fork-State Differential Pass

Date: 2026-04-29
Target proxy: `0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1`
Views proxy: `0xafE830B6Ee262ba11cce5F32fDCd760FFE6a66e4`
RPC: `https://ethereum-rpc.publicnode.com`
Latest checked block: `24987537`

## Result

No verified reportable finding survived the live-state differential pass.

The deployed proxy implementation, views implementation, module routing table, module bytecode hashes, token wiring, oracle set, quorum, cooldown, and core protocol parameters matched the mainnet deployment config/attestation where the repo provides expected values.

Two deployed-state fork tests failed, but both failures are test-harness drift rather than protocol bugs:

- `Configures SSVNetwork correctly` expects the old local constant `MINIMUM_LIQUIDATION_PERIOD_COLLATERAL = 1000000000000000`, while live mainnet and `deployments/mainnet/config.json` use `385795451000000000` for SSV collateral.
- `Processes only the first claim when two claims are mined in the same block` intentionally sends a second claim that reverts, but calls `secondClaim.wait()` directly. In ethers v6, waiting on a reverted transaction throws instead of returning a receipt for a later `status == 0` assertion.

## Live Routing And Bytecode

### ERC1967 implementation slots

- SSVNetwork proxy implementation: `0xa72a8F31163d74D708664493d09167dfa13008E9`
- SSVNetworkViews proxy implementation: `0xAdEb99eb2307F874D72b1F814fCa106f6BFaA8E9`
- ERC1967 admin slots for both proxies: zero, consistent with UUPS usage.

### SSV module table from raw storage

The `SSVStorage.load().ssvContracts` mapping was read directly from the proxy storage namespace:

- `SSV_OPERATORS`: `0x38DaA3fC4B1E5c02742b67F241B27Dceb8BFFA45`
- `SSV_CLUSTERS`: `0x5DD8980c3c8B48BAce3A2Ec481bD61f7dE1523a9`
- `SSV_DAO`: `0x94ef691dAa32cC2d31897aE8767e02988f1add4F`
- `SSV_VIEWS`: `0xf73954Ad8C96647c2238e6B7A435557Def23c19F`
- `SSV_OPERATORS_WHITELIST`: `0xE8CEac3f59EF0214c957Fd72F003bc9671a7196B`
- `SSV_STAKING`: `0x238C9C4f6026924c7B51400fa63452FAFF8e959A`
- `SSV_VALIDATORS`: `0xCFA765F971B1D10b7bf989aad80cab817b92Fe1e`

All match `deployments/mainnet/deploy-result.v2.0.0.json`.

### Live code hashes

All implementation/module code hashes matched `deployments/mainnet/deployment-attestation.json`:

- `SSVNetworkSSVStakingUpgrade`: `0xf518bf4bb8fa630874f0c6cc737b963750d3ce081575b508da337f2d740f076b`
- `SSVNetworkViews`: `0x17be0b90b7000e63338b7d5361038883ed7463f353d8579bd6f5193e61a15b9b`
- `CSSVToken`: `0x9d14ddbf6e0224f9863297ad56c10f06121aba20c32e2c5b3f62def709362861`
- `SSVOperators`: `0x0035847a1166dc0f4a1969768ee4e51364067dde0dc910f02864fb64c316fd2e`
- `SSVClusters`: `0xb5afe06362a4f0e1b5538a720b489a3a8fea3efc6bae3f43756e7b3b48e324db`
- `SSVDAO`: `0xd8d314f21c630ea5e35e8082dc307bb550bffc57c8003c18cbef0eb023379243`
- `SSVViews`: `0x7be703041ec8617d01aebe6079a64fbbc3a5de5875c9c1cc657891caadd906f3`
- `SSVOperatorsWhitelist`: `0x7c8400041759248263c5f791e1123b23cc760e77f5da9b46daca5ef4d2815fe6`
- `SSVStaking`: `0x2036caa06ba7cbcab9fb947944b43a8e307e3c525a14bfaf5acf18180c0797f7`
- `SSVValidators`: `0x7b381a0ae9014ff93fec90fa96ab9dd5ba3cc3e5501a5d6182e74e3b63bf0a34`

## Live Parameter Checks

- `owner()`: `0xb35096b074fdb9bBac63E3AdaE0Bbde512B2E6b6`
- `getVersion()`: `v2.0.0`
- `getActiveOracleIds()`: `[1, 2, 3, 4]`
- `getOracle(1..4)`: matched config oracles.
- `getQuorumBps()`: `7500`
- `cooldownDuration()`: `604800`
- `getNetworkFee()`: `3366600000`
- `getMaximumOperatorFee()`: `5336500000`
- `getMinimumOperatorEthFee()`: `10000000`
- `getMinimumLiquidationCollateral()`: `324862599900000`
- `getLiquidationThresholdPeriod()`: `42960`
- `getLiquidationThresholdPeriodSSV()`: `100240`
- `getMinimumLiquidationCollateralSSV()`: `385795451000000000`
- raw `minBlocksBetweenUpdates`: `0`
- raw `latestCommittedBlock`: `24986752`

The raw `minBlocksBetweenUpdates == 0` matches `deployments/mainnet/config.json`. It is not a standalone bug because EB updates still require the latest oracle-committed root and valid Merkle proof; incorrect oracle data is out of scope unless contract validation is bypassed.

## Live Accounting Snapshot

- SSV token stored in proxy storage: `0x9D65fF81a3c488d585bBfb0Bfe3c7707c7917f54`
- CSSV `ssvStaking()`: `0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1`
- `totalStaked()` / CSSV total supply: `1297740193435291878897412`
- SSV token balance held by proxy: `1537630723868500137224561`
- SSV backing surplus over CSSV supply: `239890530433208258327149`
- proxy ETH balance: `79172047527093862400`
- `stakingEthPoolBalance()`: `5167113895778600000`
- `getNetworkEarnings()`: `5189258476996300000`
- unsynced ETH fee delta: `22144581217700000`
- `accEthPerShare()`: `7017856984757`
- `getNetworkValidatorsCount()`: `39396`

The CSSV supply is covered by the proxy's SSV balance. The small delta between current network earnings and `stakingEthPoolBalance` is expected until `syncFees` or a staking action updates the pool index.

## Falsified Attack Paths

### Deployed module mismatch / selector misrouting

Falsified. The proxy storage module table matches the attested mainnet modules, and every module hash matches the attestation. No unexpected module or stale implementation was found.

### CSSV points to the wrong staking contract

Falsified. `CSSVToken.ssvStaking()` returns the SSVNetwork proxy, so CSSV mint/burn authority is the scoped proxy, not a stale implementation/module.

### cSSV is underbacked on live state

Falsified at the simple solvency layer. The proxy holds more SSV than CSSV total supply. This does not fully prove all legacy cluster balances are perfect, but it kills the low-hanging underbacked-share hypothesis.

### Mainnet parameter drift creates immediate exploitability

Falsified. The live parameters match the deployment config. The fork test failure is stale test expectation, not unannounced live drift.

## Commands

Representative commands used:

```bash
cast call --rpc-url https://ethereum-rpc.publicnode.com 0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1 "getVersion()(string)"
cast call --rpc-url https://ethereum-rpc.publicnode.com 0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1 "getActiveOracleIds()(uint32[4])"
cast codehash --rpc-url https://ethereum-rpc.publicnode.com <module-or-implementation-address>
curl -s https://ethereum-rpc.publicnode.com -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1","<slot>","latest"]}'
MAINNET_RPC_URL=https://ethereum-rpc.publicnode.com RUN_FORK=true FORK_USE_DEPLOYED_STATE=true FORK_STRICT_DEPLOYED_STATE=true FORK_CONFIG_PATH=deployments/mainnet/config.json npm test -- test/forked/v2.0.0/fullIntegrationForked.test.ts --grep "Configures SSVNetwork correctly|Function 'stake\\(\\)'|Function 'requestUnstake\\(\\)'|Function 'claimEthRewards\\(\\)'"
```

## Next Attack-Centric Direction

The next pass should stop spending time on deployment drift for SSV and instead sample real live clusters from events, reconstruct their current cluster structs, and try state-specific operations on a fork:

1. Find active ETH clusters with removed operators, explicit EB snapshots, and low balances.
2. Reconstruct exact `Cluster` structs from events/views.
3. Simulate `withdraw`, `updateClusterBalance`, `liquidate`, `removeValidator`, and `migrateClusterToETH` on those live clusters.
4. Look for state-specific failures not covered by synthetic tests.

That is the remaining area where mainnet reality can differ materially from the local model.
