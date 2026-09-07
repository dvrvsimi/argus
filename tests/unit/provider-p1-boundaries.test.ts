import { afterEach, describe, expect, it, vi } from 'vitest';
import { spawn } from 'node:child_process';
import { OpenAIProvider } from '../../src/providers/openai.js';
import { ClaudeDirectProvider } from '../../src/providers/claude-direct.js';
import { KimiProvider } from '../../src/providers/kimi.js';
import { CodexProvider } from '../../src/providers/codex.js';
import { ModelRouter } from '../../src/providers/router.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import { attachProviderFailure, extractProviderFailure } from '../../src/providers/outcomes.js';
import type { CallIntent, ModelCallOptions, ModelCallResult, ModelProvider, RouterConfig } from '../../src/providers/types.js';

vi.mock('child_process', async (original) => ({
  ...await original<typeof import('node:child_process')>(),
  spawn: vi.fn(() => { throw new Error('unexpected subprocess'); }),
}));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.clearAllMocks();
  vi.restoreAllMocks();
});

function options(model = 'gpt-synthetic'): ModelCallOptions {
  return {
    prompt: 'synthetic request', systemPrompt: 'synthetic system',
    model, callName: 'synthetic-turn-limit', maxTurns: 1,
    tools: [{
      name: 'Inspect', description: 'synthetic inspection',
      inputSchema: { type: 'object' }, effect: 'read-only',
      handler: vi.fn(async () => ({ content: [{ type: 'text' as const, text: 'synthetic result' }] })),
    }],
  };
}

function intent(provider: string, model = 'gpt-synthetic'): CallIntent {
  return {
    role: 'hunter', providerMode: 'strict',
    requestedProvider: provider as CallIntent['requestedProvider'],
    requestedModel: model, modelSource: 'explicit', requirements: {}, sideEffectClass: 'idempotent',
  };
}

function router(providers: ModelProvider[], config: Partial<RouterConfig> = {}): ModelRouter {
  const byName = new Map(providers.map((provider) => [provider.name, provider]));
  return {
    getConfig: () => ({ defaultProvider: providers[0].name, maxAttemptsPerProvider: 1, ...config }),
    getProvider: (name: string) => byName.get(name),
    getProviderForRole: () => providers[0],
    listProviders: () => [...byName.keys()],
  } as unknown as ModelRouter;
}

function successfulResult(): ModelCallResult {
  return { text: 'complete', toolCalls: [], costUsd: 0, usage: { input_tokens: 1, output_tokens: 1 },
    durationMs: 0, stopReason: 'stop', sessionId: null, numTurns: 1 };
}

function fakeProvider(name: string): ModelProvider {
  return {
    name, supportsModel: () => true, supportsEffort: () => false, supportsBuiltInTools: () => false,
    isAvailable: () => true, defaultModelForRole: () => 'synthetic', call: vi.fn(async () => successfulResult()),
  };
}

async function expectExhausted(provider: ModelProvider, call: ModelCallOptions): Promise<void> {
  const fallback = fakeProvider('anthropic');
  const result = await new ProviderCallRunner(router([provider, fallback], {
    providerFallback: true, providerFallbackProvider: 'anthropic',
  })).runForResult(intent(provider.name, call.model), call);
  expect(result.outcome).toMatchObject({ kind: 'failed', failure: {
    kind: 'output_parse', rawStopReason: 'max_turns', fallbackEligible: false,
  } });
  expect(result.outcome.attempts).toHaveLength(1);
  expect(result.result).toMatchObject({ text: '', stopReason: 'max_turns', numTurns: 1 });
  expect(result.result?.toolCalls).toHaveLength(1);
  expect(call.tools![0].handler).toHaveBeenCalledTimes(1);
  expect(fallback.call).not.toHaveBeenCalled();
}

describe('provider turn exhaustion', () => {
  it.each(['responses', 'chat'] as const)('does not complete an OpenAI %s inspection-only final turn', async (mode) => {
    if (mode === 'chat') vi.stubEnv('ARGUS_OPENAI_API_MODE', 'chat');
    else vi.stubEnv('ARGUS_OPENAI_API_MODE', 'responses');
    const create = vi.fn(async () => mode === 'responses'
      ? { id: 'synthetic-response', status: 'completed', output: [{
        type: 'function_call', call_id: 'synthetic-tool', name: 'Inspect', arguments: '{}',
      }], usage: { input_tokens: 1, output_tokens: 1 } }
      : { choices: [{ finish_reason: 'tool_calls', message: { content: null, tool_calls: [{
        id: 'synthetic-tool', type: 'function', function: { name: 'Inspect', arguments: '{}' },
      }] } }], usage: { prompt_tokens: 1, completion_tokens: 1 } });
    const provider = new OpenAIProvider();
    (provider as unknown as { clientPromise: Promise<unknown> }).clientPromise = Promise.resolve({
      responses: { create }, chat: { completions: { create } },
    });
    await expectExhausted(provider, options());
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('does not complete a Claude Direct inspection-only final turn', async () => {
    vi.stubEnv('ANTHROPIC_API_KEY', 'synthetic-key');
    const create = vi.fn(async () => ({ content: [{ type: 'tool_use', id: 'synthetic-tool',
      name: 'Inspect', input: {} }], stop_reason: 'tool_use', usage: { input_tokens: 1, output_tokens: 1 } }));
    const provider = new ClaudeDirectProvider();
    (provider as unknown as { client: unknown }).client = { messages: { create } };
    await expectExhausted(provider, options('claude-sonnet-4-6'));
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('does not complete a Kimi inspection-only final turn', async () => {
    const create = vi.fn(async () => ({ id: 'synthetic-response', choices: [{
      finish_reason: 'tool_calls', message: { content: '', tool_calls: [{
        id: 'synthetic-tool', type: 'function', function: { name: 'Inspect', arguments: '{}' },
      }] },
    }], usage: { prompt_tokens: 1, completion_tokens: 1 } }));
    const provider = new KimiProvider({
      loadConfig: () => ({ surface: 'kimi-code', apiKey: 'synthetic-key', baseUrl: 'https://api.kimi.com/coding/v1',
        model: 'k3', streaming: false, maxCompletionTokens: 100, idleTimeoutMs: 1000,
        absoluteTimeoutMs: 5000, toolResultMaxBytes: 1000, historyWarningBytes: 10000 }),
      createClient: () => ({ chat: { completions: { create } } }),
    });
    await expectExhausted(provider, options('k3'));
    expect(create).toHaveBeenCalledTimes(1);
  });
});

describe('explicit Kimi fallback', () => {
  it.each([false, true])('does not infer Kimi opt-in from generic fallback=%s', async (providerFallback) => {
    const primary = fakeProvider('anthropic');
    primary.call = vi.fn(async () => { throw new Error('synthetic transport failure'); });
    primary.classifyError = () => ({ kind: 'transport', provider: 'anthropic', model: 'synthetic',
      message: 'synthetic failure', retryableSameProvider: false, fallbackEligible: true });
    const kimi = fakeProvider('kimi');
    const outcome = await new ProviderCallRunner(router([primary, kimi], { defaultProvider: 'auto', providerFallback }))
      .run({ ...intent('anthropic'), providerMode: 'auto', modelSource: 'role-default' }, options());
    expect(outcome.kind).toBe('failed');
    expect(kimi.call).not.toHaveBeenCalled();
  });

  it('retains an explicitly pinned Kimi fallback', async () => {
    const primary = fakeProvider('anthropic');
    primary.call = vi.fn(async () => { throw new Error('synthetic transport failure'); });
    primary.classifyError = () => ({ kind: 'transport', provider: 'anthropic', model: 'synthetic',
      message: 'synthetic failure', retryableSameProvider: false, fallbackEligible: true });
    const kimi = fakeProvider('kimi');
    const outcome = await new ProviderCallRunner(router([primary, kimi], {
      providerFallback: true, providerFallbackProvider: 'kimi',
    })).run({ ...intent('anthropic'), modelSource: 'role-default' }, options());
    expect(outcome.kind).toBe('completed');
    expect(kimi.call).toHaveBeenCalledTimes(1);
  });
});

describe('provider configuration failure classification', () => {
  it.each(['authentication', 'invalid_request'] as const)('preserves attached %s failure before dispatch', async (kind) => {
    const provider = fakeProvider('kimi');
    provider.validateConfiguration = () => {
      throw attachProviderFailure(new Error('synthetic configuration error'), {
        kind, provider: 'kimi', model: 'k3', message: 'synthetic typed failure',
        retryableSameProvider: false, fallbackEligible: false,
        diagnostics: { request_id: 'synthetic-request', api_key: 'synthetic-secret' },
      });
    };
    const outcome = await new ProviderCallRunner(router([provider])).run(intent('kimi', 'k3'), options('k3'));
    expect(outcome).toMatchObject({
      kind: 'failed', attempts: [], failure: {
        kind, provider: 'kimi', model: 'k3', message: 'synthetic typed failure',
        retryableSameProvider: false, fallbackEligible: false,
        diagnostics: { request_id: 'synthetic-request', api_key: '[redacted]' },
      },
    });
    expect(provider.call).not.toHaveBeenCalled();
  });
});

describe('Codex containment capability', () => {
  it.each([undefined, '/synthetic/checkout'])('rejects before spawning with cwd=%s', async (cwd) => {
    const provider = new CodexProvider();
    const result = await provider.call({ ...options(), cwd }).catch((error: unknown) => error);
    expect(extractProviderFailure(result)).toMatchObject({ kind: 'capability_mismatch', provider: 'codex' });
    expect(String(result)).toContain('preventive transport boundary');
    expect(spawn).not.toHaveBeenCalled();
  });

  it('fails runner and audit preflight when the selected login is unavailable, without a physical attempt', async () => {
    vi.spyOn(CodexProvider, 'hasCredentials').mockReturnValue(false);
    const provider = new CodexProvider();
    expect(provider.isAvailable()).toBe(false);
    const outcome = await new ProviderCallRunner(router([provider]))
      .run(intent('codex'), options());
    expect(outcome).toMatchObject({ kind: 'failed', failure: { kind: process.platform === 'darwin' ? 'authentication' : 'capability_mismatch' }, attempts: [] });
    expect(() => ModelRouter.prototype.preflightProvider.call({
      providers: new Map([['codex', provider]]),
    }, 'codex', 'hunter', 'gpt-synthetic')).toThrow(/Codex requires|macOS sandbox/);
    expect(spawn).not.toHaveBeenCalled();
  });
});
