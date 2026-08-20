/**
 * PoC client adapter refusal seam (roadmap §2.4).
 *
 * The adapter in src/phases/post-hunt.ts sits between the PoC generator and
 * agentCallAuto. A provider refusal must throw a typed policy_refusal failure
 * on EVERY signal channel (stopReason, providerStatus, banner text) — never
 * flow back as ordinary content the generator could parse as test code — and
 * its provenance must come from the runner-recorded attempt, falling back to
 * the explicit unknown marker ('auto') rather than a guessed provider name.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { ModelCallResult } from '../../src/providers/types.js';

const agentCallAutoMock = vi.fn();

vi.mock('../../src/engine/sdk-client.js', () => ({
  agentCallAuto: (...args: unknown[]) => agentCallAutoMock(...args),
  resolveModelForRole: () => 'test-model',
}));

import { createPoCClientAdapter } from '../../src/phases/post-hunt.js';
import { extractProviderFailure } from '../../src/providers/outcomes.js';
import { AttemptLedger, getAttemptLedger, setAttemptLedger } from '../../src/providers/attempt-ledger.js';

function baseResult(overrides: Partial<ModelCallResult>): ModelCallResult {
  return {
    text: 'contract ExploitTest is Test {}',
    toolCalls: [],
    costUsd: 0.01,
    usage: { input_tokens: 10, output_tokens: 10 },
    durationMs: 5,
    stopReason: 'end_turn',
    sessionId: null,
    numTurns: 1,
    providerStatus: null,
    ...overrides,
  };
}

function ledgerWithPocAttempt(provider: 'kimi' | 'openai'): AttemptLedger {
  const ledger = new AttemptLedger();
  ledger.record({
    callId: 'call-poc',
    callName: 'poc_generation',
    intent: {
      role: 'hunter',
      providerMode: 'auto',
      modelSource: 'role-default',
      requirements: {},
      sideEffectClass: 'non-idempotent',
    },
    startedAt: new Date().toISOString(),
    durationMs: 5,
    outcome: {
      kind: 'failed',
      failure: {
        kind: 'policy_refusal',
        provider,
        model: 'test-model',
        message: 'refused',
        retryableSameProvider: false,
        fallbackEligible: false,
      },
      attempts: [{
        attemptId: 'a-1',
        provider,
        model: 'test-model',
        startedAt: new Date().toISOString(),
        durationMs: 5,
        outcome: 'failed',
        routeReason: 'role-default',
        toolEffectsCommitted: false,
      }],
    },
  });
  return ledger;
}

const PARAMS = {
  model: 'adapter-selected',
  max_tokens: 8192,
  system: 'system',
  messages: [{ role: 'user', content: 'generate the test' }],
};

describe('PoC client adapter refusal seam', () => {
  let previousLedger: AttemptLedger | null;

  beforeEach(() => {
    previousLedger = getAttemptLedger();
  });

  afterEach(() => {
    agentCallAutoMock.mockReset();
    setAttemptLedger(previousLedger);
  });

  it('types a refusal signaled only via providerStatus (benign stopReason)', async () => {
    setAttemptLedger(ledgerWithPocAttempt('kimi'));
    agentCallAutoMock.mockResolvedValue(baseResult({
      stopReason: 'end_turn',
      providerStatus: 'content_filter',
      text: '',
    }));

    const adapter = createPoCClientAdapter();
    const err = await adapter.messages.create(PARAMS).then(
      () => { throw new Error('expected a typed refusal failure'); },
      (e: unknown) => e,
    );

    const failure = extractProviderFailure(err);
    expect(failure?.kind).toBe('policy_refusal');
    expect(failure?.provider).toBe('kimi');
    expect(failure?.message).toContain('refused the request under its policy');
  });

  it('types a refusal signaled only via banner text', async () => {
    setAttemptLedger(ledgerWithPocAttempt('openai'));
    agentCallAutoMock.mockResolvedValue(baseResult({
      text: 'This request was refused by the model provider due to policy.',
    }));

    const adapter = createPoCClientAdapter();
    const err = await adapter.messages.create(PARAMS).then(
      () => { throw new Error('expected a typed refusal failure'); },
      (e: unknown) => e,
    );

    expect(extractProviderFailure(err)?.kind).toBe('policy_refusal');
    expect(extractProviderFailure(err)?.provider).toBe('openai');
  });

  it('uses the explicit unknown marker instead of a guessed provider when no ledger record exists', async () => {
    agentCallAutoMock.mockResolvedValue(baseResult({ stopReason: 'refusal', text: '' }));

    const adapter = createPoCClientAdapter();
    const err = await adapter.messages.create(PARAMS).then(
      () => { throw new Error('expected a typed refusal failure'); },
      (e: unknown) => e,
    );

    const failure = extractProviderFailure(err);
    expect(failure?.kind).toBe('policy_refusal');
    expect(failure?.provider).toBe('auto');
  });

  it('passes a clean result through as ordinary content', async () => {
    agentCallAutoMock.mockResolvedValue(baseResult({ text: 'contract PoC { }' }));

    const adapter = createPoCClientAdapter();
    const response = await adapter.messages.create(PARAMS);

    expect(response.content).toEqual([{ type: 'text', text: 'contract PoC { }' }]);
  });
});
