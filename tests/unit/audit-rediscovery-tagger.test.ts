import { describe, expect, it } from 'vitest';
import { matchesHistoricalExploitClass } from '../../src/verify/notabug-matcher.js';

describe('matchesHistoricalExploitClass — protocol-agnostic deterministic gate', () => {
  // Realistic historical-class entries from morpho-midnight.json.
  const MIDNIGHT_CLASSES = [
    '[Reentry class — protocol assumes no callback reentry] All Certora specs in /certora/specs/ explicitly assume external calls do not re-enter Midnight. Midnight.sol has ZERO nonReentrant modifiers — every callback (onBuy, onSell, onLiquidate, onRepay, onFlashLoan) is a re-entry surface.',
    '[Permissionless market creation class] Markets accept ANY collateral token + ANY oracle + ANY gate. A maliciously crafted market with a manipulable oracle, a fee-on-transfer collateral, or a self-referential gate could allow the market creator to drain liquidity.',
    'Sherlock M-1: lossIndex saturation zeros fresh principals — bad debt liquidations may inflate lossIndex toward type(uint128).max at which point newly-minted credit positions are immediately scaled to zero on withdraw.',
  ];

  it('flags a re-discovery of a known lossIndex saturation finding', () => {
    const match = matchesHistoricalExploitClass(
      {
        type: 'lossfactor-saturation',
        description: 'Attacker can inflate the lossIndex saturation by repeatedly triggering bad debt liquidations until fresh principal credit positions are zeroed on withdraw.',
        exploitScenario: 'create bad debt repeatedly, push lossIndex toward uint128 max, victim lenders see credit zeroed',
      },
      MIDNIGHT_CLASSES,
    );
    expect(match).not.toBeNull();
    expect(match!.class).toContain('lossIndex saturation');
  });

  it('does NOT flag a finding unrelated to any known class', () => {
    const match = matchesHistoricalExploitClass(
      {
        type: 'integer-overflow',
        description: 'Multicall delegatecall return-data length is not validated before abi.decode, allowing malformed inner calls to corrupt the outer caller frame.',
      },
      MIDNIGHT_CLASSES,
    );
    expect(match).toBeNull();
  });

  it('honors a preserved candidate historical-class annotation in finding references', () => {
    const historicalClass = MIDNIGHT_CLASSES[2];
    const match = matchesHistoricalExploitClass(
      {
        type: 'accounting',
        description: 'Sparse canonical candidate awaiting independent assessment.',
        references: [`Candidate intake matched historical class: ${historicalClass}`],
      },
      MIDNIGHT_CLASSES,
    );

    expect(match?.class).toBe(historicalClass);
  });

  it('returns null for empty class array (no protocol profile loaded)', () => {
    const match = matchesHistoricalExploitClass(
      { description: 'some attack' },
      [],
    );
    expect(match).toBeNull();
  });

  it('protocol-agnostic — works for non-lending corpus with realistic candidate text', () => {
    // 2026-06-03: rewritten matcher uses bigrams + IDF + anchor cross-check.
    // A single-sentence candidate against a single-class corpus won't share
    // enough discriminative bigrams. Real Argus candidates carry multi-
    // paragraph hypothesis + evidence + nextProbe, easily clearing the
    // 3-bigram floor. Test fixture mirrors that shape — without it, the
    // matcher correctly refuses to tag (too few signals).
    const POLYGON_CLASSES = [
      '[Hexens 2023 #1, CRITICAL — FIXED] bridge-erc777-reentrancy-deposit-amplification: A user supplies an ERC777 token (ERC20 with a registered tokensToSend hook). Inside bridgeAsset, the token transferFrom invokes the sender hook BEFORE settling balances. The hook re-enters bridgeAsset with the same approval intact, doubling the credited deposit while the protocol records the second deposit as a legitimate cross-chain transfer.',
      '[Spearbit zkEVM-bridge 5.1.2, MEDIUM — FIXED] bridge-fee-on-transfer-leaf-inflation: Bridge originally stored the parameter amount rather than the realized post-transfer balance delta in the leaf. Fee-on-transfer tokens cause the leaf to record more than was actually received, allowing a claimant to drain bridge inventory.',
      '[Sigma Prime LXLY-05] manager-rollup-overwrite-via-addExistingRollup: addExistingRollup overwrites rollup state without validating prior rollup id, causing collision between two adjacent rollup ids.',
    ];
    const match = matchesHistoricalExploitClass(
      {
        type: 'reentrancy',
        description:
          'An attacker supplies an ERC777 token whose tokensToSend hook calls back into bridgeAsset. ' +
          'Inside the hook, the attacker invokes bridgeAsset again with the same amount before the outer ' +
          'transferFrom has settled balances on the bridge contract. The second call re-credits the deposit ' +
          'against the same ERC777 token transfer, inflating the deposit leaf by a factor of two.',
        brokenAssumption: 'ERC20 tokensToSend hook does not re-enter bridgeAsset',
        exploitScenario: [
          'Deploy attacker ERC777 with tokensToSend that calls bridgeAsset again',
          'Approve bridge for X tokens, then call bridgeAsset(X) once',
          'Hook fires mid-transferFrom, calls bridgeAsset(X) recursively, deposit leaf doubled',
        ],
      },
      POLYGON_CLASSES,
    );
    expect(match).not.toBeNull();
    expect(match!.class).toContain('ERC777');
  });

  it('REJECTS the polygon-run4 false-positive: emergency-cascade matched against rollback class', () => {
    // Real candidates from polygon-run4 that wrongly got tagged. Verifies
    // the new matcher correctly rejects the over-match.
    const POLYGON_CLASSES = [
      '[Sigma Prime ZKEVM04-01, HIGH — FIXED commits 57f3184 + 5184e5b] manager-rollback-stale-pending-state-consolidation: rollbackBatches(targetBatch) on PolygonRollupManager fails to clear pendingStateTimestamp / lastPendingStateConsolidated, allowing a previously-consolidated state to remain consolidated after rollback. Operator can replay verifyBatchesTrustedAggregator on a rolled-back batch to lock funds in the original sequence.',
      '[Hexens 2023 #1, CRITICAL — FIXED] bridge-erc777-reentrancy-deposit-amplification: ERC777 tokens with registered tokensToSend hooks can re-enter bridgeAsset before balance settlement, doubling the deposit leaf credited to the attacker.',
      '[Spearbit zkEVM-bridge 5.2.4, LOW — ACKNOWLEDGED] bridge-vanity-wrapped-token-misleading-address: claimAsset deploys wrapped tokens via CREATE2 with salt derived from originNetwork/originAddress, allowing an attacker to pre-deploy a vanity wrapped-token address that resembles a legitimate token.',
    ];
    // The actual polygon-run4 candidate hypothesis that wrongly matched.
    const match = matchesHistoricalExploitClass(
      {
        type: 'access-control',
        description:
          'The protocol invariant requires that AgglayerManager.activateEmergencyState (callable by EMERGENCY_COUNCIL_ROLE) cascades to AgglayerBridge.activateEmergencyState via rollupManager→bridge call. AgglayerBridge.activateEmergencyState has onlyRollupManager guard. Concern: AgglayerManager.activateEmergencyState() body never makes the cascading call, leaving the bridge active during emergency.',
        brokenAssumption: 'emergency cascade from manager to bridge',
        exploitScenario: ['Emergency declared on manager, but bridge still accepts claims'],
      },
      POLYGON_CLASSES,
    );
    // The OLD matcher wrongly tagged this against ZKEVM04-01 because of
    // shared single tokens (manager, rollup, batch). The new matcher
    // should reject — different bug mechanism, no anchor overlap on the
    // emergency-state surface.
    expect(match).toBeNull();
  });
});
