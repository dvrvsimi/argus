# Aera live scoped-asset hunt notes

Date: 2026-04-29

## Live scope map checked

- `Provisioner`: `0x18CF8d963E1a727F9bbF3AEffa0Bd04FB4dBdA07`
- `PriceAndFeeCalculator`: `0x69dD4D44eed6BbC33B8A0bdFe17897Ab9044372e`
- `MultiDepositorVault` / gtUSDa: `0x000000000001CdB57E58Fa75Fe420a0f4D6640D5`
- `TransferBlacklistHook`: `0x6e5430C10fce10e5c6F67dC54506e4564dD7A6E5`
- core `Whitelist`: `0xdDfd960a7150520548dD1F6E53CC2f201b364692`

## Live config reads

- `Provisioner.depositRefundTimeout() = 86400` seconds.
- `Provisioner.tokensDetails(USDC) = (asyncDepositEnabled=true, asyncRedeemEnabled=true, syncDepositEnabled=false, depositMultiplier=10000, redeemMultiplier=10000)`.
- Initial `TokenDetailsSet` event at block `31061742` configured USDC with sync deposits disabled.
- `Provisioner.PRICE_FEE_CALCULATOR() = 0x69dD4D44eed6BbC33B8A0bdFe17897Ab9044372e`.
- `Provisioner.MULTI_DEPOSITOR_VAULT() = 0x000000000001CdB57E58Fa75Fe420a0f4D6640D5`.
- `MultiDepositorVault.beforeTransferHook() = 0x6e5430C10fce10e5c6F67dC54506e4564dD7A6E5`.
- `MultiDepositorVault.WHITELIST() = 0xdDfd960a7150520548dD1F6E53CC2f201b364692`.
- `PriceAndFeeCalculator.isVaultPaused(vault) = false`.
- `PriceAndFeeCalculator.getVaultsPriceAge(vault) ~= 2513` seconds during check.
- `getVaultState(vault)` showed `maxPriceAge=255`, `minUpdateIntervalMinutes=60`, `maxPriceToleranceRatio=10010`, `minPriceToleranceRatio=9990`, `maxUpdateDelayDays=7`, fees `(0,0,0,0)`.
- `MultiDepositorVault` ETH balance is zero.

## Falsified candidate: stale sync deposit over-mint

The code-level issue is real in the disabled sync path: `deposit()` and `mint()` would use `convert*IfActive()` without checking price age. A minimal harness reproduced over-minting. It is not reportable against the live USDC configuration because `syncDepositEnabled=false`, so `_requireSyncDepositsEnabled()` reverts before the vulnerable conversion path.

## Falsified candidate: stale unpaused price alone

The live vault can be unpaused with `priceAge > maxPriceAge`; this is acknowledged in Spearbit 5.3.16, which notes the vault is not automatically paused after max delay and that users should set appropriate `maxPriceAge` values in orders. Async vault solving compares the current age against the request's `maxPriceAge`; recent live request examples use `maxPriceAge=3600`.

This may be economically risky with stale prices, but without an unprivileged ability to force vault solving it depends on authorized solver behavior or user-chosen stale tolerance.

## Falsified candidate: TransferBlacklistHook blocks all direct transfers

A direct call to the hook from a random sender reverted, but simulating `beforeTransfer()` with `msg.sender` as the vault succeeds for ordinary user-to-user transfers. The earlier revert was not representative of `MultiDepositorVault._update()`, which calls the hook from the vault.

## Falsified candidate: direct solve state corruption

`solveRequestsDirect()` clears hashes before the value transfers, but failed token/unit transfers revert the hash clear. Successful fixed-price direct solves are atomic exchanges between the solver and the request user. Auto-price direct solves are rejected.

## Remaining areas

- Role-boundary review: whether `solveRequestsVault` authorization is narrow enough and whether authorized solvers can profitably settle self-owned requests against stale prices accepted by user-supplied `maxPriceAge`.
- Guardian-root review: `BaseVault.submit()` is inherited by the scoped vault, but concrete exploitability requires a live Merkle leaf/proof or a live approved operation class.
- Fee review: live fee rates are zero, making fee-accrual overcharge/loss paths non-impactful for this deployment.
