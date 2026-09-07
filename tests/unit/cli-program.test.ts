import { describe, expect, it, vi } from 'vitest';
import { resolve } from 'node:path';

import { runAuditWithInterrupts, runCli, type CliDependencies } from '../../src/cli-program.js';
import { AuditCancelledError } from '../../src/runtime/cancellation.js';
import { CliConfigurationError } from '../../src/cli-errors.js';

function dependencies(overrides: Partial<CliDependencies> = {}): CliDependencies {
  return {
    loadOrchestrator: vi.fn(async () => ({ verdictCommand: vi.fn(), breakerCommand: vi.fn() }) as never),
    startMcpServer: vi.fn(),
    statPath: vi.fn() as never,
    onSignal: vi.fn(),
    offSignal: vi.fn(),
    forceExit: vi.fn(),
    error: vi.fn(),
    ...overrides,
  };
}

describe('CLI exit taxonomy and verdict wiring', () => {
  it('passes fresh source-audit scope, projected context and refusal fallback to an injected audit', async () => {
    const audit = vi.fn(async () => undefined);
    const deps = dependencies({
      statPath: vi.fn(async () => ({ isDirectory: () => true })) as never,
      loadOrchestrator: vi.fn(async () => ({ audit }) as never),
    });
    const target = resolve('/synthetic/argus/aerodrome');
    const scope = resolve('/synthetic/argus/aerodrome-v2.scope');
    const output = resolve('/synthetic/fresh-aerodrome/report.md');
    const verdicts = resolve('/synthetic/fresh-aerodrome/verdicts.json');
    expect(await runCli([
      'node', 'argus', 'audit', target,
      '--scope', scope, '--provider', 'auto', '--effort', 'thorough',
      '--protocol-context-mode', 'projected', '--refusal-fallback',
      '--no-memory', '--slot-graph-refresh', '--verdict-store', verdicts, '--output', output,
    ], deps)).toBe(0);
    expect(audit).toHaveBeenCalledExactlyOnceWith(target, output, {
      scopeFile: scope, provider: 'auto', effortProfile: 'thorough', protocolContextMode: 'projected',
      providerRouting: { refusalFallback: true }, memoryMode: 'off', slotGraphRefresh: true,
      verdictStorePath: verdicts, signal: expect.any(AbortSignal),
    });
    expect(deps.error).not.toHaveBeenCalled();
    expect(deps.startMcpServer).not.toHaveBeenCalled();
  });

  it('maps Commander usage errors and incompatible verdict modes to exit 2', async () => {
    const deps = dependencies();
    expect(await runCli(['node', 'argus', 'unknown'], deps)).toBe(2);
    expect(deps.error).toHaveBeenCalledTimes(1);
    expect(await runCli(['node', 'argus', 'verdict', 'report.json', '--stats'], dependencies())).toBe(2);
  });

  it('maps typed configuration failures to exit 2 and runtime failures to exit 1', async () => {
    const configDeps = dependencies({ startMcpServer: vi.fn(async () => { throw new CliConfigurationError('bad config'); }) });
    expect(await runCli(['node', 'argus', 'mcp'], configDeps)).toBe(2);
    const runtimeDeps = dependencies({ startMcpServer: vi.fn(async () => { throw new Error('runtime failed'); }) });
    expect(await runCli(['node', 'argus', 'mcp'], runtimeDeps)).toBe(1);
  });

  it.each(['verdict', 'stats', 'breaker'] as const)('passes --verdict-store through %s', async (command) => {
    const verdictCommand = vi.fn();
    const breakerCommand = vi.fn();
    const deps = dependencies({
      loadOrchestrator: vi.fn(async () => ({ verdictCommand, breakerCommand }) as never),
    });
    const argv = command === 'verdict'
      ? ['node', 'argus', 'verdict', '--stats', '--verdict-store', 'custom.json']
      : ['node', 'argus', command, '--verdict-store', 'custom.json'];
    expect(await runCli(argv, deps)).toBe(0);
    const call = command === 'breaker' ? breakerCommand.mock.calls[0] : verdictCommand.mock.calls[0];
    expect(call.at(-1)).toMatch(/custom\.json$/u);
  });

  it('passes --verdict-store through verdict repair', async () => {
    const verdictCommand = vi.fn();
    const deps = dependencies({ loadOrchestrator: vi.fn(async () => ({ verdictCommand, breakerCommand: vi.fn() }) as never) });
    expect(await runCli(['node', 'argus', 'verdict', '--repair', '--verdict-store', 'repair.json'], deps)).toBe(0);
    expect(verdictCommand).toHaveBeenCalledWith(['repair'], expect.stringMatching(/repair\.json$/u));
  });

  it('aborts on the first interrupt, exits on the second, and removes listeners', async () => {
    const listeners = new Map<NodeJS.Signals, () => void>();
    const forceExit = vi.fn();
    const deps = dependencies({
      onSignal: (signal, listener) => listeners.set(signal, listener),
      offSignal: (signal) => listeners.delete(signal),
      forceExit,
    });
    const pending = runAuditWithInterrupts(
      (signal) => new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason))),
      deps,
    );
    listeners.get('SIGINT')?.();
    await expect(pending).rejects.toBeInstanceOf(AuditCancelledError);
    expect(forceExit).not.toHaveBeenCalled();
    expect(listeners.size).toBe(0);

    const secondRun = runAuditWithInterrupts(
      (signal) => new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason))),
      deps,
    );
    listeners.get('SIGINT')?.();
    listeners.get('SIGINT')?.();
    expect(forceExit).toHaveBeenCalledWith(130);
    await expect(secondRun).rejects.toBeInstanceOf(AuditCancelledError);
    expect(listeners.size).toBe(0);
  });
});
