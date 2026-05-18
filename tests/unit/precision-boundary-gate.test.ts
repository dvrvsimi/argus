import { describe, expect, it } from 'vitest';

import { isPrecisionBoundaryMisfit } from '../../src/agents/coordinator.js';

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
});
