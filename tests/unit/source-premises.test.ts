import { describe, expect, it } from 'vitest';

import type { CallGraph, FunctionScope, GuardInfo } from '../../src/context/deterministic.js';
import { validateSourcePremises, type SourcePremise } from '../../src/verify/source-premises.js';

function fixture() {
  const files = new Map([['src/Synthetic.sol', Array.from({ length: 24 }, () => 'synthetic operation').join('\n')]]);
  const premise: SourcePremise = {
    kind: 'guard-presence', file: 'src/Synthetic.sol', line: 6, endLine: 8,
    subject: 'authorized', expectation: 'absent',
  };
  const fn: FunctionScope = {
    name: 'selected', file: premise.file, startLine: 2, endLine: 10,
    containingType: 'Synthetic', visibility: 'public', params: [],
  };
  const guard: GuardInfo = { file: premise.file, function: fn.name, line: 3, condition: 'authorized', protectedRange: [3, 10] };
  const graph: CallGraph = { edges: [], stateAccesses: [], functions: [fn], guards: [guard] };
  return { files, premise, fn, guard, graph };
}

describe('bounded guard source premises', () => {
  it('accepts a guard only when its function and protected range cover the full premise', () => {
    const { files, premise, graph } = fixture();
    expect(validateSourcePremises([premise], files, graph).verdict).toBe('contradicted');
    expect(validateSourcePremises([{ ...premise, expectation: 'present' }], files, graph).verdict).toBe('verified');
  });

  it.each(['other-function', 'overloaded-function', 'after-span', 'partial-range', 'disjoint-range', 'outside-function'] as const)(
    'does not contradict absence using a guard from %s', (change) => {
      const { files, premise, fn, guard, graph } = fixture();
      if (change === 'other-function' || change === 'overloaded-function') {
        graph.functions.push({ ...fn, name: change === 'other-function' ? 'other' : fn.name, startLine: 12, endLine: 22 });
        guard.function = graph.functions[1]!.name;
        guard.line = 13;
        guard.protectedRange = [13, 22];
      } else if (change === 'after-span') { guard.line = 9; guard.protectedRange = [9, 10]; }
      else if (change === 'partial-range') guard.protectedRange = [3, 7];
      else if (change === 'disjoint-range') guard.protectedRange = [3, 5];
      else guard.line = 1;
      expect(validateSourcePremises([premise], files, graph).verdict).toBe('verified');
    },
  );

  it('keeps missing coverage metadata and ambiguous enclosing functions unresolved', () => {
    for (const mode of ['missing-range', 'ambiguous-function', 'reversed-range', 'invalid-line', 'zero-line', 'past-source-line', 'range-before-guard', 'range-past-function']) {
      const { files, premise, fn, guard, graph } = fixture();
      if (mode === 'missing-range') delete (guard as Partial<GuardInfo>).protectedRange;
      else if (mode === 'reversed-range') guard.protectedRange = [9, 3];
      else if (mode === 'invalid-line') guard.line = Number.NaN;
      else if (mode === 'zero-line') guard.line = 0;
      else if (mode === 'past-source-line') guard.line = 25;
      else if (mode === 'range-before-guard') guard.protectedRange = [1, 10];
      else if (mode === 'range-past-function') guard.protectedRange = [3, 20];
      else graph.functions.push({ ...fn, params: ['overloaded'] });
      expect(validateSourcePremises([premise], files, graph).verdict).toBe('unresolved');
    }
  });

  it('preserves exact bounded evidence without graph function metadata', () => {
    const { files, premise, graph } = fixture();
    graph.functions = [];
    expect(validateSourcePremises([premise], files, graph).verdict).toBe('verified');
    files.set(premise.file, Array.from({ length: 24 }, (_, index) => index === 6 ? 'authorized' : 'synthetic operation').join('\n'));
    expect(validateSourcePremises([premise], files, graph).verdict).toBe('contradicted');
  });
});
