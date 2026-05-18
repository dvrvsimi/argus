import { describe, expect, it } from 'vitest';
import { batchFilesSemantically } from '../../src/agents/hunters.js';

describe('semantic source batching', () => {
  it('keeps files connected by call graph edges adjacent in batch order', () => {
    const files = [
      { path: 'Entry.sol', content: 'contract Entry {}', chars: 20 },
      { path: 'Unrelated.sol', content: 'contract Unrelated {}', chars: 24 },
      { path: 'Sink.sol', content: 'contract Sink {}', chars: 19 },
    ];

    const batches = batchFilesSemantically(files, {
      functions: [
        { file: 'Entry.sol', name: 'withdraw' },
        { file: 'Sink.sol', name: 'transferOut' },
      ],
      edges: [{
        caller: { file: 'Entry.sol', function: 'withdraw' },
        callee: 'transferOut',
      }],
      stateAccesses: [],
    });

    const ordered = batches.flat().map((file) => file.path);
    expect(Math.abs(ordered.indexOf('Entry.sol') - ordered.indexOf('Sink.sol'))).toBe(1);
  });
});
