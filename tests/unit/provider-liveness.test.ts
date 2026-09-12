import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  LIVENESS_MAX_DETAIL_CALLS,
  UNSCOPED_LIVENESS_KEY,
  formatProviderLiveness,
  providerLivenessSnapshot,
  registerLogicalCall,
  resetProviderLiveness,
  startProviderLivenessMonitor,
  touchLogicalCall,
  unregisterLogicalCall,
  updateLogicalCallPhase,
  clearProviderLivenessScope,
  type InFlightLogicalCall,
  type ProviderLivenessSnapshot,
} from '../../src/providers/liveness.js';
import { ModelRouter } from '../../src/providers/router.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import { runWithAuditRuntimeState } from '../../src/runtime/audit-runtime-state.js';
import type { CallIntent, ModelCallOptions, ModelCallResult, ModelProvider } from '../../src/providers/types.js';

function entry(partial: Partial<InFlightLogicalCall>): InFlightLogicalCall {
  return {
    callId: 'call_x',
    callName: 'hunter:reentrancy',
    role: 'hunter',
    phase: 'route',
    startedMs: 0,
    updatedMs: 0,
    ...partial,
  };
}

function snapshot(partial: Partial<ProviderLivenessSnapshot>): ProviderLivenessSnapshot {
  return { nowMs: 0, quietMs: 0, inFlight: [], stale: [], ...partial };
}

const callResult = (): ModelCallResult => ({ text: '{}', toolCalls: [], costUsd: 0,
  usage: { input_tokens: 1, output_tokens: 1 }, durationMs: 0, stopReason: 'stop', sessionId: null, numTurns: 1 });
const callOptions = (): ModelCallOptions => ({ prompt: 'synthetic', systemPrompt: 'synthetic', model: 'synthetic', callName: 'synthetic_hunter' });
const callIntent = (): CallIntent => ({ role: 'hunter', providerMode: 'strict', requestedProvider: 'codex',
  modelSource: 'role-default', requirements: {}, sideEffectClass: 'idempotent' });
function fakeProvider(name: 'codex' | 'kimi'): ModelProvider {
  return { name, isAvailable: () => true, supportsModel: () => true, supportsEffort: () => true,
    supportsBuiltInTools: () => false, defaultModelForRole: () => 'synthetic', call: vi.fn(async () => callResult()) };
}
function deferred<T>() { let resolve!: (value: T) => void; const promise = new Promise<T>(r => { resolve = r; }); return { promise, resolve }; }
async function flush() { for (let i = 0; i < 30; i++) await Promise.resolve(); }

afterEach(() => {
  vi.unstubAllEnvs();
  vi.useRealTimers();
  resetProviderLiveness();
});

describe('provider liveness registry', () => {
  it('tracks in-flight logical calls and their phases', () => {
    registerLogicalCall('call_1', 'hunter:reentrancy', 'hunter');
    let snap = providerLivenessSnapshot();
    expect(snap.inFlight).toHaveLength(1);
    expect(snap.inFlight[0]).toMatchObject({ callName: 'hunter:reentrancy', role: 'hunter', phase: 'route' });

    updateLogicalCallPhase('call_1', 'attempt:codex/gpt-5.5', 'codex', 'gpt-5.5');
    snap = providerLivenessSnapshot();
    expect(snap.inFlight[0]).toMatchObject({ phase: 'attempt:codex/gpt-5.5', provider: 'codex', model: 'gpt-5.5' });

    unregisterLogicalCall('call_1');
    expect(providerLivenessSnapshot().inFlight).toHaveLength(0);
  });

  it('ignores phase updates and heartbeats for unknown call ids', () => {
    expect(() => updateLogicalCallPhase('call_missing', 'attempt:kimi/k2')).not.toThrow();
    expect(() => touchLogicalCall('call_missing')).not.toThrow();
    expect(() => unregisterLogicalCall('call_missing')).not.toThrow();
  });

  it('judges staleness per call: a fresh call never masks a stalled one', () => {
    vi.useFakeTimers();
    registerLogicalCall('call_stale', 'hunter:stalled', 'hunter');
    vi.advanceTimersByTime(10 * 60_000);
    registerLogicalCall('call_fresh', 'hunter:fresh', 'hunter');
    const snap = providerLivenessSnapshot(Date.now(), undefined, 5 * 60_000);
    expect(snap.inFlight).toHaveLength(2);
    expect(snap.stale.map(c => c.callId)).toEqual(['call_stale']);
    // The registry just saw an event (registration), yet the stale call must
    // still be reported — global-activity masking is the bug being regressed.
    expect(snap.quietMs).toBeLessThan(5 * 60_000);
    const line = formatProviderLiveness(snap);
    expect(line).toContain('STALL-SUSPECT');
    expect(line).toContain('2 logical call(s) in flight (1 stale)');
    expect(line).toContain('hunter:stalled');
    expect(line).not.toContain('stale: hunter:fresh');
  });

  it('treats a heartbeat as activity without changing the phase', () => {
    vi.useFakeTimers();
    registerLogicalCall('call_1', 'hunter:stream', 'hunter');
    updateLogicalCallPhase('call_1', 'attempt:codex/gpt-5.5', 'codex', 'gpt-5.5');
    vi.advanceTimersByTime(10 * 60_000);
    touchLogicalCall('call_1');
    const snap = providerLivenessSnapshot(Date.now(), undefined, 5 * 60_000);
    expect(snap.stale).toHaveLength(0);
    expect(snap.inFlight[0].phase).toBe('attempt:codex/gpt-5.5');
  });

});

describe('audit-scoped isolation', () => {
  const auditState = (auditId: string) => ({ auditId, routerEnabled: true, accessPolicy: null, attemptLedger: null });

  it('keeps concurrent audits out of each other’s snapshots', async () => {
    await runWithAuditRuntimeState(auditState('audit-aaaaaaaa-0000-0000-0000-000000000000'), async () => {
      registerLogicalCall('call_a', 'hunter:a', 'hunter');
    });
    registerLogicalCall('call_b', 'hunter:b', 'hunter');

    const scoped = providerLivenessSnapshot(Date.now(), 'audit-aaaaaaaa-0000-0000-0000-000000000000');
    expect(scoped.inFlight.map(c => c.callId)).toEqual(['call_a']);

    const unscoped = providerLivenessSnapshot(Date.now(), UNSCOPED_LIVENESS_KEY);
    expect(unscoped.inFlight.map(c => c.callId)).toEqual(['call_b']);

    expect(providerLivenessSnapshot().inFlight).toHaveLength(2);
  });

  it('clears one audit’s entries without disturbing another scope', async () => {
    await runWithAuditRuntimeState(auditState('audit-bbbbbbbb-0000-0000-0000-000000000000'), async () => {
      registerLogicalCall('call_scoped', 'hunter:scoped', 'hunter');
    });
    registerLogicalCall('call_unscoped', 'hunter:unscoped', 'hunter');
    clearProviderLivenessScope('audit-bbbbbbbb-0000-0000-0000-000000000000');
    const snap = providerLivenessSnapshot();
    expect(snap.inFlight.map(c => c.callId)).toEqual(['call_unscoped']);
  });

  it('lets cross-context heartbeats find a call regardless of the current async scope', async () => {
    vi.useFakeTimers();
    await runWithAuditRuntimeState(auditState('audit-cccccccc-0000-0000-0000-000000000000'), async () => {
      registerLogicalCall('call_scoped', 'hunter:scoped', 'hunter');
    });
    vi.advanceTimersByTime(10 * 60_000);
    // Heartbeat arriving outside the audit's async context must still land.
    touchLogicalCall('call_scoped');
    const snap = providerLivenessSnapshot(Date.now(), 'audit-cccccccc-0000-0000-0000-000000000000', 5 * 60_000);
    expect(snap.stale).toHaveLength(0);
  });
});

describe('formatProviderLiveness', () => {
  it('renders the idle state', () => {
    const line = formatProviderLiveness(snapshot({ quietMs: 300_000 }));
    expect(line).toContain('[LIVENESS] no provider calls in flight');
    expect(line).toContain('5.0m ago');
    expect(line).not.toContain('STALL-SUSPECT');
  });

  it('renders a healthy in-flight summary without the stale list', () => {
    const line = formatProviderLiveness(snapshot({
      nowMs: 120_000,
      inFlight: [entry({ startedMs: 0, updatedMs: 100_000, phase: 'attempt:codex/gpt-5.5' })],
    }));
    expect(line).toContain('1 logical call(s) in flight (0 stale)');
    expect(line).toContain('oldest: hunter:reentrancy');
    expect(line).not.toContain('STALL-SUSPECT');
    expect(line).not.toContain('stale:');
  });

  it('renders STALL-SUSPECT with per-call idle ages and provider identity', () => {
    const line = formatProviderLiveness(snapshot({
      nowMs: 600_000,
      quietMs: 600_000,
      inFlight: [
        entry({ callId: 'call_1', callName: 'hunter:a', startedMs: 0, updatedMs: 0, phase: 'attempt:codex/gpt-5.5', provider: 'codex', model: 'gpt-5.5' }),
        entry({ callId: 'call_2', callName: 'hunter:b', startedMs: 300_000, updatedMs: 550_000, phase: 'retry-wait:kimi', provider: 'kimi' }),
      ],
      stale: [entry({ callId: 'call_1', callName: 'hunter:a', startedMs: 0, updatedMs: 0, phase: 'attempt:codex/gpt-5.5', provider: 'codex', model: 'gpt-5.5' })],
    }));
    expect(line).toContain('[LIVENESS] STALL-SUSPECT: 2 logical call(s) in flight (1 stale)');
    expect(line).toContain('hunter:a age=10.0m idle=10.0m phase=attempt:codex/gpt-5.5 provider=codex model=gpt-5.5');
    expect(line).not.toContain('stale: hunter:b');
  });

  it('bounds the stale list and aggregates the remainder', () => {
    const many = Array.from({ length: LIVENESS_MAX_DETAIL_CALLS + 3 }, (_, i) =>
      entry({ callId: `call_${i}`, callName: `hunter:${i}`, startedMs: 0, updatedMs: 0 }));
    const line = formatProviderLiveness(snapshot({ nowMs: 600_000, inFlight: many, stale: many }));
    expect(line).toContain('hunter:0');
    expect(line).toContain(`hunter:${LIVENESS_MAX_DETAIL_CALLS - 1}`);
    expect(line).not.toContain(`hunter:${LIVENESS_MAX_DETAIL_CALLS} `);
    expect(line).toContain(`…and 3 more stale call(s)`);
  });

  it('labels lines with the audit scope', () => {
    const line = formatProviderLiveness(snapshot({
      scopeKey: 'audit-12345678-abcd-0000-0000-000000000000',
      quietMs: null,
    }));
    expect(line).toContain('[LIVENESS audit=audit-12]');
    expect(line).toContain('no provider events yet');
  });
});

describe('startProviderLivenessMonitor', () => {
  beforeEach(() => vi.useFakeTimers());

  it('emits a healthy line while registry events are fresh', () => {
    const log = vi.fn();
    const stop = startProviderLivenessMonitor({ intervalMs: 60_000, log });
    registerLogicalCall('call_1', 'hunter:reentrancy', 'hunter');
    vi.advanceTimersByTime(30_000);
    updateLogicalCallPhase('call_1', 'attempt:codex/gpt-5.5');
    vi.advanceTimersByTime(30_000);
    expect(log).toHaveBeenCalledTimes(1);
    expect(log.mock.calls[0][0]).toContain('1 logical call(s) in flight (0 stale)');
    expect(log.mock.calls[0][0]).not.toContain('STALL-SUSPECT');
    stop();
  });

  it('flags STALL-SUSPECT for a stale call even while other calls keep registering', () => {
    const log = vi.fn();
    const stop = startProviderLivenessMonitor({ intervalMs: 60_000, log });
    registerLogicalCall('call_stuck', 'falsifier:candidate-7', 'falsifier');
    vi.advanceTimersByTime(120_000);
    // Two intervals of silence: both ticks must suspect the stuck call.
    expect(log.mock.calls.map(([line]) => line).filter(line => line.includes('STALL-SUSPECT'))).toHaveLength(2);
    // A fresh registration must not mask the stuck call on the next tick.
    registerLogicalCall('call_new', 'hunter:new', 'hunter');
    vi.advanceTimersByTime(30_000);
    updateLogicalCallPhase('call_new', 'attempt:kimi/k2');
    vi.advanceTimersByTime(30_000);
    const last = log.mock.calls.at(-1)![0] as string;
    expect(last).toContain('STALL-SUSPECT');
    expect(last).toContain('2 logical call(s) in flight (1 stale)');
    expect(last).toContain('falsifier:candidate-7');
    stop();
  });

  it('never flags a stall when nothing is in flight', () => {
    const log = vi.fn();
    const stop = startProviderLivenessMonitor({ intervalMs: 60_000, log });
    vi.advanceTimersByTime(180_000);
    expect(log).toHaveBeenCalledTimes(3);
    for (const [line] of log.mock.calls) {
      expect(line).toContain('no provider calls in flight');
      expect(line).not.toContain('STALL-SUSPECT');
    }
    stop();
  });

  it('reports only its own audit scope when scoped', async () => {
    const log = vi.fn();
    const stop = startProviderLivenessMonitor({ intervalMs: 60_000, log, scopeKey: 'audit-dddddddd-0000-0000-0000-000000000000' });
    registerLogicalCall('call_other', 'hunter:other-audit', 'hunter');
    vi.advanceTimersByTime(60_000);
    expect(log).toHaveBeenCalledTimes(1);
    expect(log.mock.calls[0][0]).toContain('audit=audit-dd');
    expect(log.mock.calls[0][0]).toContain('no provider calls in flight');
    expect(log.mock.calls[0][0]).not.toContain('hunter:other-audit');
    stop();
  });

  it('stops emitting after stop()', () => {
    const log = vi.fn();
    const stop = startProviderLivenessMonitor({ intervalMs: 60_000, log });
    stop();
    vi.advanceTimersByTime(300_000);
    expect(log).not.toHaveBeenCalled();
  });

  it('honours ARGUS_LIVENESS_INTERVAL_MS and treats non-positive values as disabled', () => {
    vi.stubEnv('ARGUS_LIVENESS_INTERVAL_MS', '30000');
    const log = vi.fn();
    const stop = startProviderLivenessMonitor({ log });
    vi.advanceTimersByTime(30_000);
    expect(log).toHaveBeenCalledTimes(1);
    stop();

    vi.stubEnv('ARGUS_LIVENESS_INTERVAL_MS', '0');
    const silentLog = vi.fn();
    const noopStop = startProviderLivenessMonitor({ log: silentLog });
    vi.advanceTimersByTime(600_000);
    expect(silentLog).not.toHaveBeenCalled();
    noopStop();
  });
});

describe('runner integration', () => {
  it('unregisters the call even when the runner body throws unexpectedly', async () => {
    const codex = fakeProvider('codex');
    const router = new ModelRouter({ defaultProvider: 'codex' });
    router.register(codex);
    vi.spyOn(router, 'getConfig').mockImplementation(() => { throw new Error('synthetic internal failure'); });
    await expect(new ProviderCallRunner(router).runForResult(callIntent(), callOptions()))
      .rejects.toThrow('synthetic internal failure');
    expect(providerLivenessSnapshot().inFlight).toHaveLength(0);
  });

  it('tracks concurrent calls without imposing a runner-global provider queue', async () => {
    const firstGate = deferred<ModelCallResult>();
    const secondGate = deferred<ModelCallResult>();
    const codex = fakeProvider('codex');
    vi.mocked(codex.call)
      .mockImplementationOnce(() => firstGate.promise)
      .mockImplementationOnce(() => secondGate.promise);
    const router = new ModelRouter({ defaultProvider: 'codex', maxConcurrentAttemptsByProvider: { codex: 1 } });
    router.register(codex);

    const first = new ProviderCallRunner(router).run(callIntent(), callOptions());
    await flush();
    const second = new ProviderCallRunner(router).run(callIntent(), callOptions());
    await flush();

    const snap = providerLivenessSnapshot();
    expect(snap.inFlight).toHaveLength(2);
    expect(codex.call).toHaveBeenCalledTimes(2);
    expect(snap.inFlight.every(call => call.phase === 'attempt:codex/synthetic')).toBe(true);

    firstGate.resolve(callResult());
    secondGate.resolve(callResult());
    await Promise.all([first, second]);
    expect(providerLivenessSnapshot().inFlight).toHaveLength(0);
  });

  it('injects a content-free heartbeat that refreshes activity without changing the phase', async () => {
    vi.useFakeTimers();
    const gate = deferred<ModelCallResult>();
    const codex = fakeProvider('codex');
    let seenOnActivity: (() => void) | undefined;
    vi.mocked(codex.call).mockImplementationOnce((opts: ModelCallOptions) => {
      seenOnActivity = opts.onActivity;
      return gate.promise;
    });
    const router = new ModelRouter({ defaultProvider: 'codex' });
    router.register(codex);

    const run = new ProviderCallRunner(router).run(callIntent(), callOptions());
    await flush();
    expect(seenOnActivity).toBeTypeOf('function');
    vi.advanceTimersByTime(10 * 60_000);
    seenOnActivity!();
    const snap = providerLivenessSnapshot(Date.now(), undefined, 5 * 60_000);
    expect(snap.inFlight).toHaveLength(1);
    expect(snap.stale).toHaveLength(0);
    expect(snap.inFlight[0].phase).toBe('attempt:codex/synthetic');

    gate.resolve(callResult());
    await run;
    expect(providerLivenessSnapshot().inFlight).toHaveLength(0);
  });
});
