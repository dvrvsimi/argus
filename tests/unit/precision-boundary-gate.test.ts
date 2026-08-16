import { describe, expect, it } from 'vitest';

import { isPrecisionBoundaryMisfit, parseDirectHunterFindings } from '../../src/agents/coordinator.js';

describe('precision-boundary gate', () => {
  it('rejects ERC20 return-value compatibility as a precision-boundary candidate', () => {
    expect(isPrecisionBoundaryMisfit(
      'If the configured token is a no-return ERC20, raw transferFrom bool checks can decode-fail and block staking.',
    )).toBe(true);
  });

  it('keeps concrete rounding, width, and accumulator boundary candidates', () => {
    expect(isPrecisionBoundaryMisfit(
      'Protocol floors (idx * fee * vUnits) / BPS_DENOMINATOR and stores the rounded accumulator before withdraw.',
    )).toBe(false);
    expect(isPrecisionBoundaryMisfit(
      'Bridge encodes uint256 amount into uint64 action payload using SafeCast.toUint64 after decimal rescale.',
    )).toBe(false);
  });

  it('keeps zero-denominator public preview/max arithmetic boundaries', () => {
    expect(isPrecisionBoundaryMisfit(
      '_simulateWithdraw calls Math.mulDiv with maxWithdraw_ as denominator after previewWithdraw/maxWithdraw returns zero, causing Panic(0x12).',
    )).toBe(false);
  });

  it('repairs descriptive attackerControlAtSink strings instead of dropping exact findings', () => {
    const parsed = parseDirectHunterFindings(JSON.stringify({
      findings: [{
        id: 'VB-LOW-ZERO-MAXWITHDRAW-MULDIV',
        type: 'precision-boundaries',
        severity: 'low',
        location: { file: 'src/VaultBridgeToken.sol', function: '_simulateWithdraw', line: 621 },
        evidence: {
          description: '_simulateWithdraw calls Math.mulDiv(..., maxWithdraw_) when maxWithdraw_ can be zero.',
          codeSnippet: 'Math.mulDiv(assets - reserve, previewWithdraw, maxWithdraw_);',
          brokenAssumption: 'Public preview/max view paths must not panic on zero-capacity boundaries.',
          exploitScenario: ['Set reserve below requested assets while the external yield vault returns maxWithdraw == 0.'],
          prerequisites: ['Reachable reserve-insufficient preview path.'],
        },
        exploitPath: {
          entryPoint: 'simulateWithdraw(uint256)',
          sinkOperation: 'Math.mulDiv denominator maxWithdraw_',
          attackerControlAtSink: 'attacker controls requested assets and can encounter a zero-capacity downstream vault state',
        },
        recommendation: 'Guard maxWithdraw_ > 0 before denominator-sensitive arithmetic.',
        references: [],
      }],
      candidates: [],
    }), 'precision-boundaries');

    expect(parsed.outputStatus).toBe('ok');
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0].exploitPath?.attackerControlAtSink).toBe('partial');
  });
});
