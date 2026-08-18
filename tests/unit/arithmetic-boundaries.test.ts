import { describe, expect, it } from 'vitest';

import { analyzeArithmeticBoundaryFacts } from '../../src/static-analysis/arithmetic-boundaries.js';

function file(content: string) {
  return { path: 'src/Adapter.sol', content, chars: content.length };
}

describe('structured arithmetic boundary analysis', () => {
  it('emits stable tiered facts with target-bound probe metadata', () => {
    const source = [
      'contract Adapter {',
      '  function preview(uint256 amount) external view returns (uint256) {',
      '    uint256 capacity = vault.maxWithdraw(address(this));',
      '    return FullMath.mulDiv(amount, 1e18, (capacity - reserved));',
      '  }',
      '}',
    ].join('\n');
    const [fact] = analyzeArithmeticBoundaryFacts([file(source)]);
    expect(fact).toMatchObject({
      file: 'src/Adapter.sol',
      function: 'preview',
      operation: 'muldiv-denominator',
      denominator: '(capacity - reserved)',
      analysisTier: 'bounded-def-use',
      guardAnalysisTier: 'bounded-control-flow',
      guardStatus: 'unguarded',
      actionable: true,
    });
    expect(fact.id).toMatch(/^arithmetic-[a-f0-9]{20}$/);
    expect(fact.probeBinding).toMatchObject({
      targetFile: 'src/Adapter.sol',
      targetFunction: 'preview',
      boundary: 'zero-denominator',
    });
  });

  it('retains guarded facts for coverage but does not mark them actionable', () => {
    const source = [
      'contract Adapter {',
      '  function preview(uint256 amount) external view returns (uint256) {',
      '    uint256 capacity = vault.maxWithdraw(address(this));',
      '    require(capacity > 0, "capacity");',
      '    return amount / capacity;',
      '  }',
      '}',
    ].join('\n');
    const [fact] = analyzeArithmeticBoundaryFacts([file(source)]);
    expect(fact.guardStatus).toBe('guarded');
    expect(fact.actionable).toBe(false);
    expect(fact.evidence.guard).toContain('require');
  });

  it('does not parse comment or string examples as arithmetic facts', () => {
    const source = [
      'contract Adapter {',
      '  // return amount / vault.maxWithdraw(owner);',
      '  function label() external pure returns (string memory) {',
      '    return "Math.mulDiv(amount, 1, vault.maxWithdraw(owner))";',
      '  }',
      '}',
    ].join('\n');
    expect(analyzeArithmeticBoundaryFacts([file(source)])).toEqual([]);
  });

  it('reports the exact line and outer read-only entrypoint through unique local helpers', () => {
    const source = [
      'contract Adapter {',
      '  function preview(',
      '    uint256 amount',
      '  ) external view returns (uint256) {',
      '    return _quote(amount);',
      '  }',
      '  function _quote(uint256 amount) internal view returns (uint256) {',
      '    uint256 capacity = maxWithdraw(address(this));',
      '    return amount / capacity;',
      '  }',
      '  function maxWithdraw(address) public view returns (uint256) { return 0; }',
      '}',
    ].join('\n');
    const [fact] = analyzeArithmeticBoundaryFacts([file(source)]);
    expect(fact).toMatchObject({
      function: '_quote',
      line: 9,
      analysisTier: 'bounded-def-use',
      reachability: { entrypoints: ['preview'] },
    });
  });
});
