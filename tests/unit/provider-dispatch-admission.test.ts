import { describe, expect, it, vi } from 'vitest';
import { ProviderDispatchAdmission, attachDispatchFailureSummary } from '../../src/providers/dispatch-admission.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import { extractProviderFailure } from '../../src/providers/outcomes.js';
import type { ModelRouter } from '../../src/providers/router.js';
import type { ModelProvider, ProviderRequestRecord, CallIntent, ModelCallOptions } from '../../src/providers/types.js';

function fixture(options: { trusted?: boolean; maxRequests?: number; signal?: AbortSignal } = {}) {
  const records: ProviderRequestRecord[] = [];
  const gate = new ProviderDispatchAdmission({
    provider: 'codex', model: 'gpt-5.5', callName: 'synthetic-dispatch',
    context: { callId: 'synthetic-call', attemptId: 'synthetic-attempt', routeReason: 'strict', promptManifestId: 'synthetic-manifest', record: (record) => records.push(record) },
    maxRequests: options.maxRequests ?? 3, contextCapacityTrusted: options.trusted ?? true, signal: options.signal,
  });
  const request = (input = 'synthetic') => ({ model: 'gpt-5.5', operation: 'responses.create', payload: JSON.stringify({ model: 'gpt-5.5', input, max_output_tokens: 1000 }) });
  return { gate, records, request };
}

describe('runner-owned physical dispatch permits', () => {
  it('observes each actual request and admits complete serialized continuation history', async () => {
    const { gate, records, request } = fixture();
    const first = gate.initialPermit;
    await gate.dispatch(first, request(), async () => 'response-1', () => ({ providerRequestId: 'upstream-1', toolCallIds: ['call-1', 'call-2'], usage: { input_tokens: 12, output_tokens: 4 } }));
    const next = gate.continuationPermit(first, ['call-2', 'call-1']);
    await gate.dispatch(next, request('synthetic complete history with both tool results'), async () => 'response-2');
    expect(records).toHaveLength(2);
    expect(records.map((record) => record.requestId)).toEqual([first.requestId, next.requestId]);
    expect(records.every((record) => record.visibility === 'direct' && record.admission?.budget.admitted)).toBe(true);
    expect(records[1].admission!.payloadBytes).toBeGreaterThan(records[0].admission!.payloadBytes);
    expect(JSON.stringify(records)).not.toContain('synthetic complete history');
    await gate.close();
  });

  it('rejects forged, reused, cross-attempt and simultaneous grants before sending', async () => {
    const { gate, records, request } = fixture();
    const other = fixture();
    const send = vi.fn(async () => 'ok');
    await expect(gate.dispatch({ requestId: gate.initialPermit.requestId }, request(), send)).rejects.toThrow('permit');
    await expect(gate.dispatch(other.gate.initialPermit, request(), send)).rejects.toThrow('permit');
    let finish!: () => void;
    const active = gate.dispatch(gate.initialPermit, request(), () => new Promise<void>((resolve) => { finish = resolve; }));
    await expect(gate.dispatch(gate.initialPermit, request(), send)).rejects.toThrow('permit');
    finish(); await active;
    await expect(gate.dispatch(gate.initialPermit, request(), send)).rejects.toThrow('permit');
    expect(send).not.toHaveBeenCalled(); expect(records).toHaveLength(1);
    await gate.close(); await other.gate.close();
  });

  it('requires exact verified output IDs once and respects the turn ceiling', async () => {
    const { gate, request } = fixture({ maxRequests: 2 });
    await gate.dispatch(gate.initialPermit, request(), async () => 'ok', () => ({ toolCallIds: ['one', 'two'] }));
    expect(() => gate.continuationPermit(gate.initialPermit, ['one'])).toThrow('incomplete');
    expect(() => gate.continuationPermit(gate.initialPermit, ['one', 'other'])).toThrow('incomplete');
    const next = gate.continuationPermit(gate.initialPermit, ['one', 'two']);
    expect(() => gate.continuationPermit(gate.initialPermit, ['one', 'two'])).toThrow('not authorized');
    await gate.dispatch(next, request(), async () => 'ok', () => ({ toolCallIds: ['three'] }));
    expect(() => gate.continuationPermit(next, ['three'])).toThrow('turn limit');
    await gate.close();
  });

  it.each(['terminal', 'failure'] as const)('does not authorize continuation after %s', async (mode) => {
    const { gate, request } = fixture();
    if (mode === 'terminal') await gate.dispatch(gate.initialPermit, request(), async () => 'ok');
    else await expect(gate.dispatch(gate.initialPermit, request(), async () => { throw new Error('synthetic transport'); })).rejects.toThrow();
    expect(() => gate.continuationPermit(gate.initialPermit, ['invented'])).toThrow('not authorized');
    await gate.close();
  });

  it('rejects changed models and oversized outgoing history with no physical record or raw diagnostics', async () => {
    for (const changedModel of [true, false]) {
      const { gate, records, request } = fixture();
      const send = vi.fn(async () => 'ok');
      const body = changedModel ? { ...request(), payload: JSON.stringify({ model: 'other', input: 'SYNTHETIC_SECRET' }) } : request('SYNTHETIC_SECRET'.repeat(200_000));
      const error = await gate.dispatch(gate.initialPermit, body, send).catch((value: unknown) => value);
      expect(extractProviderFailure(error)?.kind).toBe(changedModel ? 'capability_mismatch' : 'context_length');
      expect(String(error)).not.toContain('SYNTHETIC_SECRET');
      expect(JSON.stringify(extractProviderFailure(error))).not.toContain('SYNTHETIC_SECRET');
      if (!changedModel) expect(extractProviderFailure(error)?.diagnostics).toMatchObject({ dispatchAdmission: {
        reason: 'input-budget-exceeded', requestNumber: 1, payloadBytes: Buffer.byteLength(body.payload),
        admissionTargetTokens: 1_029_000, outputReserveTokens: 1000, safetyMarginTokens: 20_000,
      } });
      expect(records).toEqual([]); expect(send).not.toHaveBeenCalled();
      await gate.close();
    }
  });

  it('uses conservative capacity for untrusted runtimes and tightens later admissions from actual usage', async () => {
    const unknown = fixture({ trusted: false });
    await expect(unknown.gate.dispatch(unknown.gate.initialPermit, unknown.request('s'.repeat(300_000)), async () => 'ok')).rejects.toThrow('budget');
    await unknown.gate.close();
    const known = fixture();
    const knownRequest = { ...known.request('s'.repeat(300_000)), contextWindowTokens: 240_000 };
    await known.gate.dispatch(known.gate.initialPermit, knownRequest, async () => 'ok', () => ({ toolCallIds: ['one'], usage: { input_tokens: 225_000, output_tokens: 1 } }));
    const next = known.gate.continuationPermit(known.gate.initialPermit, ['one']);
    await expect(known.gate.dispatch(next, knownRequest, async () => 'not sent')).rejects.toThrow('budget');
    expect(known.records).toHaveLength(1);
    await known.gate.close();
  });

  it('only tightens admission for a native context bound and rejects exhausted reserves', async () => {
    const lowered = fixture();
    await expect(lowered.gate.dispatch(lowered.gate.initialPermit, { ...lowered.request(), contextWindowTokens: 20_000 }, async () => 'not sent')).rejects.toThrow('budget');
    expect(lowered.records).toEqual([]); await lowered.gate.close();
    const enlarged = fixture();
    await enlarged.gate.dispatch(enlarged.gate.initialPermit, { ...enlarged.request(), contextWindowTokens: 10_000_000 }, async () => 'ok');
    expect(enlarged.records[0].admission!.budget.logicalCeilingTokens).toBe(1_050_000);
    expect(enlarged.records[0].admission!.budget.admissionTargetTokens).toBe(1_029_000);
    await enlarged.gate.close();
  });

  it('admits serialized overhead and growing tool history above the projected planning cap', async () => {
    const { gate, records, request } = fixture();
    const initial = gate.initialPermit;
    await gate.dispatch(initial, request('s'.repeat(480_000)), async () => 'tools', () => ({ toolCallIds: ['one'] }));
    const next = gate.continuationPermit(initial, ['one']);
    await gate.dispatch(next, request('s'.repeat(600_000)), async () => 'done');
    expect(records).toHaveLength(2);
    expect(records.every(record => record.admission!.budget.estimatedTokens > 160_000)).toBe(true);
    expect(records.every(record => record.admission!.budget.admitted)).toBe(true);
    await gate.close();
  });

  it('respects both wire and transport output reserves and the smaller native context', async () => {
    for (const outputReserveTokens of [500, 30_000]) {
      const { gate, records, request } = fixture();
      const body = { ...request('s'.repeat(480_000)), contextWindowTokens: 200_000, outputReserveTokens };
      const send = vi.fn(async () => 'done');
      if (outputReserveTokens === 500) {
        await gate.dispatch(gate.initialPermit, body, send);
        expect(records[0].admission!.budget).toMatchObject({ logicalCeilingTokens: 200_000, admissionTargetTokens: 179_000 });
        expect(records[0].admission!.budget.policy?.outputReserveTokens).toBe(1000);
      } else {
        const failure = await gate.dispatch(gate.initialPermit, body, send).catch((error: unknown) => extractProviderFailure(error));
        expect(failure).toMatchObject({ kind: 'context_length', diagnostics: { dispatchAdmission: {
          admissionTargetTokens: 150_000, outputReserveTokens: 30_000, logicalCeilingTokens: 200_000,
        } } });
        expect(send).not.toHaveBeenCalled();
        expect(records).toEqual([]);
      }
      await gate.close();
    }
  });

  it('revokes on abort/close, drains active work and forbids late dispatch', async () => {
    const { gate, records, request } = fixture();
    let cancelled = false;
    const active = gate.dispatch(gate.initialPermit, request(), (signal) => new Promise((_, reject) => {
      signal.addEventListener('abort', () => { cancelled = true; reject(new DOMException('cancelled', 'AbortError')); }, { once: true });
    }));
    const rejected = expect(active).rejects.toThrow('cancelled');
    await gate.close(); await rejected;
    expect(cancelled).toBe(true);
    expect(records).toHaveLength(1); expect(records[0].outcome).toBe('cancelled');
    await expect(gate.dispatch(gate.initialPermit, request(), async () => 'late')).rejects.toThrow('cancelled');
  });

  it('fails closed when the trusted request sink rejects, without duplicate accounting', async () => {
    const record = vi.fn(() => { throw new Error('SYNTHETIC_SECRET_SINK'); });
    const gate = new ProviderDispatchAdmission({ provider: 'codex', model: 'gpt-5', callName: 'synthetic', maxRequests: 1, contextCapacityTrusted: true,
      context: { callId: 'call', attemptId: 'attempt', routeReason: 'strict', promptManifestId: 'manifest', record } });
    const failure = await gate.dispatch(gate.initialPermit, { model: 'gpt-5', operation: 'responses.create', payload: JSON.stringify({ model: 'gpt-5', input: 'synthetic' }) }, async () => 'done').catch((error: unknown) => error);
    expect(extractProviderFailure(failure)).toMatchObject({ kind: 'provider_internal', fallbackEligible: false });
    expect(String(failure)).not.toContain('SYNTHETIC_SECRET_SINK');
    expect(record).toHaveBeenCalledOnce(); await gate.close();
  });

  it('retains trusted partial usage/request identity on failure, while unknown usage stays absent', async () => {
    for (const known of [true, false]) {
      const { gate, records, request } = fixture();
      await expect(gate.dispatch(gate.initialPermit, request(), async () => {
        throw attachDispatchFailureSummary(new Error('synthetic response rejected'), { providerRequestId: 'upstream-partial',
          ...(known ? { usage: { input_tokens: 123, output_tokens: 45 } } : {}) });
      })).rejects.toThrow('synthetic response rejected');
      expect(records).toHaveLength(1);
      expect(records[0]).toMatchObject({ outcome: 'failed', providerRequestId: 'upstream-partial' });
      if (known) expect(records[0].usage).toEqual({ input_tokens: 123, output_tokens: 45 });
      else expect(records[0]).not.toHaveProperty('usage');
      expect(records[0]).not.toHaveProperty('costUsd');
      await gate.close();
    }
  });

  it('runner closes a gateway after success and runs asynchronous preflight before any attempt', async () => {
    let saved: ProviderDispatchAdmission | undefined;
    const preflight = vi.fn(async () => {});
    const provider: ModelProvider = {
      name: 'codex', supportsModel: () => true, supportsEffort: () => false, supportsBuiltInTools: () => false,
      supportsInspectionAuthority: () => true, usesDispatchAdmission: () => true,
      prepareConfiguration: preflight,
      call: async (options) => {
        expect(preflight).toHaveBeenCalledOnce();
        saved = options.providerRequestContext!.dispatchAdmission!;
        await saved.dispatch(saved.initialPermit, { model: options.model, payload: JSON.stringify({ model: options.model, input: 'synthetic' }), operation: 'responses.create' }, async () => 'done');
        return { text: 'done', toolCalls: [], costUsd: 0, usage: { input_tokens: 0, output_tokens: 0 }, diagnostics: { usageKnown: false, costKnown: false }, durationMs: 1, stopReason: 'stop', sessionId: null, numTurns: 1 };
      },
    };
    const router = { getConfig: () => ({ defaultProvider: 'codex' }), getProvider: () => provider, getProviderForRole: () => provider, listProviders: () => ['codex'] } as unknown as ModelRouter;
    const intent: CallIntent = { role: 'hunter', providerMode: 'strict', requestedProvider: 'codex', requestedModel: 'gpt-5.5', modelSource: 'explicit', requirements: { inspectionAuthority: true }, sideEffectClass: 'none' };
    const options: ModelCallOptions = { model: 'gpt-5.5', prompt: 'synthetic', systemPrompt: 'synthetic', callName: 'synthetic', inspection: { mode: 'supplied-source-only' } };
    const outcome = await new ProviderCallRunner(router).run(intent, options);
    expect(outcome.kind).toBe('completed'); expect(outcome.attempts[0].requests).toHaveLength(1);
    expect(outcome.attempts[0]).not.toHaveProperty('usage');
    expect(outcome.attempts[0]).not.toHaveProperty('costUsd');
    await expect(saved!.dispatch(saved!.initialPermit, { model: options.model, payload: '{}', operation: 'responses.create' }, async () => 'late')).rejects.toThrow();
    preflight.mockRejectedValueOnce(new Error('synthetic preflight failure'));
    const rejected = await new ProviderCallRunner(router).run(intent, options);
    expect(rejected.kind).toBe('failed'); expect(rejected.attempts).toEqual([]);
    const controller = new AbortController();
    preflight.mockImplementationOnce(async () => { controller.abort(); throw new Error('synthetic cancelled probe'); });
    const cancelled = await new ProviderCallRunner(router).run(intent, { ...options, signal: controller.signal });
    expect(cancelled).toMatchObject({ kind: 'failed', failure: { kind: 'cancelled' }, attempts: [] });
  });
});
