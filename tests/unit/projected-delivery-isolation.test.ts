import { describe, expect, it, vi } from 'vitest';
import { projectedCompleteSourcePaths, recordProjectedSourceDelivery } from '../../src/agents/coordinator.js';
import { promptSourceRange, splitPromptSourceFile, type PromptSourceFile } from '../../src/agents/hunters.js';
import type { AuditContext, FileContent } from '../../src/types/index.js';

function fixture() {
  const failure = new Error('synthetic-accounting-secret-SENTINEL');
  const recordBudgetWorkDelivered = vi.fn();
  const recordAccountingFailure = vi.fn();
  const context = { protocolContextRouting: { tracker: {
    recordBudgetWorkDelivered, recordAccountingFailure,
  } } } as unknown as AuditContext;
  const files: FileContent[] = [
    { path: 'A.sol', content: 'synthetic A', chars: 11 },
    { path: 'B.sol', content: 'synthetic B', chars: 11 },
  ];
  return { failure, context, files, recordBudgetWorkDelivered, recordAccountingFailure };
}

describe('parsed source delivery is isolated from local accounting failures', () => {
  it('only declares a whole source view complete, not matching paths or disjoint fragments', () => {
    const state = fixture();
    const file = state.files[0];
    const parts = splitPromptSourceFile(file)!;
    expect(projectedCompleteSourcePaths(parts)).toEqual([]);
    expect(projectedCompleteSourcePaths([...parts, state.files[1]])).toEqual(['B.sol']);
    const complete: PromptSourceFile = { ...file, promptSourceRange: promptSourceRange(file) };
    expect(projectedCompleteSourcePaths([file, complete])).toEqual(['A.sol']);
    expect(projectedCompleteSourcePaths([{ ...complete, content: 'x' }])).toEqual([]);
  });
  it.each(['ok', 'partial-invalid', 'provider-failure', 'content-filter'])(
    'preserves consumable %s output and continues accounting for sibling source', (status) => {
      const state = fixture();
      state.recordBudgetWorkDelivered.mockImplementationOnce(() => { throw state.failure; });
      expect(() => recordProjectedSourceDelivery(state.context, state.files, 'hunter-synthetic', status, 1)).not.toThrow();
      expect(state.recordBudgetWorkDelivered).toHaveBeenCalledTimes(2);
      expect(state.recordAccountingFailure.mock.calls).toEqual([[{
        code: 'invalid-metadata', resource: 'delivered-source-intervals',
      }]]);
      expect(JSON.stringify(state.recordAccountingFailure.mock.calls)).not.toContain(state.failure.message);
    },
  );

  it('retains valid empty completion and separates complete-check bookkeeping failures', () => {
    const state = fixture();
    state.recordBudgetWorkDelivered.mockImplementationOnce(() => { throw state.failure; });
    expect(() => recordProjectedSourceDelivery(state.context, state.files, 'hunter-synthetic', 'ok', 0, ['check-A'])).not.toThrow();
    expect(state.recordBudgetWorkDelivered).toHaveBeenCalledTimes(4);
    const lanes = state.recordBudgetWorkDelivered.mock.calls.map(([identity]) => identity.lane as string);
    expect(lanes.slice(0, 2).every((lane) => lane.startsWith('hunter-synthetic-checks-'))).toBe(true);
    expect(lanes.slice(2)).toEqual(['hunter-synthetic', 'hunter-synthetic']);
    expect(state.recordAccountingFailure).toHaveBeenCalledTimes(1);
  });

  it.each(['provider-failure', 'content-filter', 'partial-invalid', 'empty-suspicious', 'parse-failed'])(
    'does not record source delivery for unconsumed %s output', (status) => {
      const state = fixture();
      recordProjectedSourceDelivery(state.context, state.files, 'hunter-synthetic', status, 0);
      expect(state.recordBudgetWorkDelivered).not.toHaveBeenCalled();
      expect(state.recordAccountingFailure).not.toHaveBeenCalled();
    },
  );
});
