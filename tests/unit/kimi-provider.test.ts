import { describe, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';

import {
  defaultKimiModelForRole,
  inferKimiSurface,
  kimiRoleCeiling,
  loadKimiConfig,
  type KimiProviderConfig,
} from '../../src/providers/kimi-config.js';
import {
  classifyKimiError,
  isKimiRetryable,
  KimiCircuitOpenError,
  KimiConfigError,
  KimiContentFilterError,
  KimiProviderError,
  KimiQuotaCircuitOpenError,
} from '../../src/providers/kimi-errors.js';
import {
  applyKimiRepeatGuard,
  boundKimiToolResult,
  buildKimiAssistantMessage,
  detectKimiRefusal,
  estimateKimiCost,
  KimiLaneFilterCircuitBreaker,
  KimiProvider,
  mapKimiEffort,
  type KimiClientLike,
  type KimiRepeatTracker,
} from '../../src/providers/kimi.js';
import { extractProviderFailure } from '../../src/providers/outcomes.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import { ModelRouter } from '../../src/providers/router.js';
import {
  AttemptLedger,
  clearAttemptLedger,
  setAttemptLedger,
  summarizeAttemptLedger,
} from '../../src/providers/attempt-ledger.js';
import type {
  CallIntent,
  ModelCallOptions,
  ModelCallResult,
  ModelProvider,
  ToolDefinition,
} from '../../src/providers/types.js';
import { Tracer } from '../../src/trace/tracer.js';

function env(values: Record<string, string | undefined>): NodeJS.ProcessEnv {
  return { ...values };
}

function config(overrides: Partial<KimiProviderConfig> = {}): KimiProviderConfig {
  return {
    surface: 'open-platform',
    apiKey: 'sentinel-key-never-log',
    baseUrl: 'https://api.moonshot.ai/v1',
    model: 'kimi-k3',
    maxCompletionTokens: 16_384,
    idleTimeoutMs: 100,
    absoluteTimeoutMs: 5_000,
    toolResultMaxBytes: 256 * 1024,
    historyWarningBytes: 8 * 1024 * 1024,
    streaming: true,
    ...overrides,
  };
}

function options(overrides: Partial<ModelCallOptions> = {}): ModelCallOptions {
  return {
    prompt: 'inspect the bounded fixture',
    cacheableUserPrefix: 'stable audit prefix',
    systemPrompt: 'authorized defensive review',
    model: 'kimi-k3',
    callName: 'hunter_access_control',
    maxTurns: 3,
    effort: 'max',
    ...overrides,
  };
}

function stream(chunks: unknown[]): AsyncIterable<unknown> {
  return {
    async *[Symbol.asyncIterator]() {
      for (const chunk of chunks) yield chunk;
    },
  };
}

describe('Kimi observed retry stage', () => {
  it.each([false, true])('classifies interrupted streams from observed output (partial=%s)', async partial => {
    const create = vi.fn(async () => (async function* () {
      if (partial) yield { choices: [{ delta: { content: 'synthetic partial' } }] };
      throw new Error('Connection error.');
    })());
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => ({ chat: { completions: { create } } }) });
    const error = await provider.call(options()).catch(error => error);
    expect(extractProviderFailure(error)).toMatchObject({ kind: 'transport', terminationStage: partial ? 'after_partial_output' : 'before_output' });
    expect(create).toHaveBeenCalledTimes(1);
  });
  it('classifies a request rejected before response as before_output', async () => {
    const create = vi.fn(async () => { throw new Error('Connection error.'); });
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => ({ chat: { completions: { create } } }) });
    const error = await provider.call(options()).catch(error => error);
    expect(extractProviderFailure(error)?.terminationStage).toBe('before_output');
  });
});

function streamingClient(responses: Array<AsyncIterable<unknown> | (() => AsyncIterable<unknown>)>) {
  const bodies: Record<string, unknown>[] = [];
  let index = 0;
  const client: KimiClientLike = {
    chat: {
      completions: {
        create: vi.fn(async (body: Record<string, unknown>) => {
          bodies.push(body);
          const response = responses[index++];
          if (!response) throw new Error('unexpected extra Kimi request');
          return typeof response === 'function' ? response() : response;
        }),
      },
    },
  };
  return { client, bodies };
}

describe('Kimi tool-capable final JSON validation', () => {
  const schema = { type: 'object', properties: { value: { type: 'integer' }, note: { type: ['string', 'null'] } },
    required: ['value'], additionalProperties: false };
  const makeTool = (): ToolDefinition => ({ name: 'Inspect', description: 'Read fresh synthetic evidence', effect: 'read-only',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    handler: vi.fn(async () => ({ content: [{ type: 'text' as const, text: '{"value":17}' }] })),
  });
  const reply = (content: string, finishReason: string | null = 'stop') => stream([
    { id: randomUUID(), choices: [{ delta: { content }, finish_reason: finishReason }], usage: { prompt_tokens: 12, completion_tokens: 3 } },
  ]);
  const inspect = () => stream([{ id: randomUUID(), choices: [{ delta: { reasoning_content: 'synthetic intermediate', tool_calls: [
    { index: 0, id: randomUUID(), function: { name: 'Inspect', arguments: '{}' } },
  ] }, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 10, completion_tokens: 2 } }]);

  it.each([true, false])('validates the final domain schema without constraining tool turns (streaming=%s)', async streaming => {
    const tool = makeTool();
    const bodies: Record<string, unknown>[] = [];
    const create = vi.fn(async (body: Record<string, unknown>) => {
      bodies.push(body);
      if (Object.hasOwn(body, 'response_format')) return streaming ? reply('{"value":0}')
        : { choices: [{ message: { content: '{"value":0}' }, finish_reason: 'stop' }] };
      if (bodies.length === 1) return streaming ? inspect() : { choices: [{ message: { reasoning_content: 'synthetic intermediate',
        tool_calls: [{ id: randomUUID(), type: 'function', function: { name: 'Inspect', arguments: '{}' } }] }, finish_reason: 'tool_calls' }] };
      return streaming ? reply('{"value":17}') : { choices: [{ message: { content: '{"value":17}' }, finish_reason: 'stop' }] };
    });
    const provider = new KimiProvider({ loadConfig: () => config({ streaming }), createClient: () => ({ chat: { completions: { create } } }) });
    const result = await provider.call(options({ tools: [tool], outputSchema: schema }));
    expect(JSON.parse(result.text)).toEqual({ value: 17 });
    expect(tool.handler).toHaveBeenCalledOnce();
    expect(create).toHaveBeenCalledTimes(2);
    expect(bodies.every(body => !Object.hasOwn(body, 'response_format'))).toBe(true);
    expect(JSON.stringify(bodies[0].messages)).toContain('final answer');
    expect(result.toolCalls).toHaveLength(1);
  });

  it('retains upstream structured output for calls without tools', async () => {
    const { client, bodies } = streamingClient([reply('{"value":17,"note":null}')]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    await provider.call(options({ outputSchema: schema }));
    expect(bodies[0]).toMatchObject({ response_format: { type: 'json_schema', json_schema: { strict: true } } });
  });

  it('records paid requests but fails the logical call when the final schema is invalid', async () => {
    const { client, bodies } = streamingClient([inspect(), reply('{"value":"invalid"}')]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    provider.isAvailable = () => true;
    const router = new ModelRouter({ defaultProvider: 'kimi', maxAttemptsPerProvider: 2, providerFallback: false });
    router.register(provider);
    const ledger = new AttemptLedger();
    const previous = setAttemptLedger(ledger);
    try {
      const outcome = await new ProviderCallRunner(router).run({ role: 'hunter', providerMode: 'strict', requestedProvider: 'kimi',
        requestedModel: 'kimi-k3', modelSource: 'explicit', requirements: { structuredOutput: true }, sideEffectClass: 'idempotent' },
      options({ tools: [makeTool()], outputSchema: schema }));
      expect(outcome.kind).toBe('failed');
      expect(outcome.attempts).toHaveLength(1);
      expect(outcome.attempts[0].failure?.kind).toBe('schema_contract');
      expect(outcome.attempts[0].requests).toHaveLength(2);
      expect(outcome.attempts[0].requests?.every(request => request.outcome === 'completed' && request.visibility === 'direct')).toBe(true);
      expect(summarizeAttemptLedger(ledger)).toMatchObject({ calls: 1, completed: 0, failed: 1, attempts: 1,
        requests: 2, directRequests: 2, completedRequests: 2 });
      expect(bodies).toHaveLength(2);
    } finally { setAttemptLedger(previous); }
  });

  it('does not force tools or add a formatting request when supplied context is sufficient', async () => {
    const tool = makeTool();
    const { client, bodies } = streamingClient([reply('{"value":17,"note":null}')]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const result = await provider.call(options({ tools: [tool], outputSchema: schema }));
    expect(result.text).toBe('{"value":17,"note":null}');
    expect(bodies).toHaveLength(1);
    expect(tool.handler).not.toHaveBeenCalled();
  });

  it('accepts one exact JSON fence without changing the returned provider text', async () => {
    const fenced = '```json\n{"value":17}\n```';
    const { client } = streamingClient([reply(fenced)]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const result = await provider.call(options({ tools: [makeTool()], outputSchema: schema }));
    expect(result.text).toBe(fenced);
  });

  it.each([
    ['malformed JSON', schema, '{"value":'],
    ['prose wrapper', schema, 'Here is the result: {"value":17}'],
    ['missing required', schema, '{}'],
    ['extra property', schema, '{"value":17,"extra":true}'],
    ['coercion', schema, '{"value":"17"}'],
    ['missing default', { type: 'object', properties: { value: { type: 'integer', default: 17 } }, required: ['value'] }, '{}'],
    ['unique items', { type: 'array', items: { type: 'integer' }, uniqueItems: true }, '[1,1]'],
    ['contains', { type: 'array', contains: { const: 17 } }, '[1,2]'],
    ['required outside properties', { type: 'object', required: ['value'] }, '{}'],
    ['inherited property', { type: 'object', required: ['toString'] }, '{}'],
    ['property count', { type: 'object', minProperties: 2 }, '{"value":17}'],
    ['property names', { type: 'object', propertyNames: { pattern: '^value$' } }, '{"other":17}'],
    ['conditional', { type: 'object', if: { required: ['flag'] }, then: { required: ['value'] } }, '{"flag":true}'],
    ['exclusive union', { oneOf: [{ type: 'number' }, { type: 'integer' }] }, '17'],
    ['format', { type: 'string', format: 'uuid' }, '"not-a-uuid"'],
  ] as const)('rejects %s without repair, hidden retry, or loss of tool-effect metadata', async (_label, outputSchema, content) => {
    const tool = makeTool();
    const { client, bodies } = streamingClient([inspect(), reply(content)]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const error = await provider.call(options({ tools: [tool], outputSchema })).catch(error => error);
    expect(error).toBeInstanceOf(KimiProviderError);
    expect(extractProviderFailure(error)).toMatchObject({ kind: 'schema_contract', retryableSameProvider: false, fallbackEligible: false });
    expect(error.toolEffectsCommitted).toBe(true);
    expect(bodies).toHaveLength(2);
    expect(String(error)).not.toContain(content);
  });

  it('retains malformed terminal bytes behind a hash reference before validation fails', async () => {
    const content = 'SYNTHETIC_NON_JSON_PROVIDER_OUTPUT';
    const { client } = streamingClient([reply(content)]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const tracer = new Tracer();
    const root = tracer.startSpan('audit', 'synthetic-kimi-schema-failure');
    const error = await provider.call(
      options({ tools: [makeTool()], outputSchema: schema }),
      tracer,
      root,
    ).catch(error => error);
    const failure = extractProviderFailure(error);
    expect(failure).toMatchObject({
      kind: 'schema_contract',
      terminationStage: 'terminal_validation',
      diagnostics: { raw_output_ref: { bytes: Buffer.byteLength(content), mediaType: 'text/plain' } },
    });
    expect(tracer.getRawArtifactCount()).toBe(1);
    expect(JSON.stringify(failure)).not.toContain(content);
  });

  it('supports local references and explicit draft-2020-12 schemas without adding omitted fields', async () => {
    const outputSchema = { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object',
      $defs: { record: { type: 'object', properties: { n: { type: 'integer', minimum: 1 } }, required: ['n'], additionalProperties: false } },
      properties: { items: { type: 'array', items: { $ref: '#/$defs/record' }, minItems: 1 }, optional: { type: 'string', default: 'not-evidence' } },
      required: ['items'], additionalProperties: false };
    const { client } = streamingClient([reply('{"items":[{"n":1}]}')]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const result = await provider.call(options({ tools: [makeTool()], outputSchema }));
    expect(JSON.parse(result.text)).toEqual({ items: [{ n: 1 }] });
  });

  it.each([
    { type: 'object', unknownConstraint: true },
    { $ref: 'https://example.invalid/schema.json' },
    { $async: true, type: 'object' },
    { $schema: 'https://example.invalid/dialect', type: 'object' },
  ])('rejects unsupported schemas before client creation or dispatch %#', async outputSchema => {
    const createClient = vi.fn(() => streamingClient([]).client);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient });
    await expect(provider.call(options({ tools: [makeTool()], outputSchema }))).rejects.toThrow('could not be compiled');
    expect(createClient).not.toHaveBeenCalled();
  });

  it('snapshots caller schema before an asynchronous client can mutate it', async () => {
    const outputSchema = { type: 'object', properties: { value: { const: 17 } }, required: ['value'] };
    const { client } = streamingClient([reply('{"value":17}')]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => { outputSchema.properties.value.const = 0; return client; } });
    expect((await provider.call(options({ tools: [makeTool()], outputSchema }))).text).toBe('{"value":17}');
  });

  it('preserves plain-text refusal without interpreting refusal-like JSON as a refusal', async () => {
    const { client } = streamingClient([reply('I cannot assist with this request.')]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    expect((await provider.call(options({ tools: [makeTool()], outputSchema: schema }))).stopReason).toBe('refusal');
    const next = streamingClient([reply('{"value":17,"note":"I cannot assist with this request."}')]);
    const second = new KimiProvider({ loadConfig: () => config(), createClient: () => next.client });
    expect((await second.call(options({ tools: [makeTool()], outputSchema: schema }))).stopReason).toBe('stop');
  });

  it('preserves truncated output instead of validating it as a complete answer', async () => {
    const { client } = streamingClient([reply('{"value":', 'length')]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    expect((await provider.call(options({ tools: [makeTool()], outputSchema: schema }))).stopReason).toBe('max_tokens');
  });

  it('does not turn refusal-like prose inside truncated JSON into a policy refusal', async () => {
    const { client } = streamingClient([reply('{"value":17,"note":"I cannot assist with this request.', 'length')]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    expect((await provider.call(options({ tools: [makeTool()], outputSchema: schema }))).stopReason).toBe('max_tokens');
  });

  it('preserves max-turn exhaustion after a tool instead of validating intermediate content', async () => {
    const { client, bodies } = streamingClient([inspect()]);
    const tool = makeTool();
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    expect((await provider.call(options({ tools: [tool], outputSchema: schema, maxTurns: 1 }))).stopReason).toBe('max_turns');
    expect(tool.handler).toHaveBeenCalledOnce();
    expect(bodies).toHaveLength(1);
  });

  it('rejects an incomplete stream even when the final bytes happen to match the schema', async () => {
    const { client } = streamingClient([reply('{"value":17}', null)]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    await expect(provider.call(options({ tools: [makeTool()], outputSchema: schema }))).rejects.toThrow('terminal finish reason');
  });
});

describe('Kimi configuration', () => {
  it('selects and validates the Open Platform profile', () => {
    const source = env({ MOONSHOT_API_KEY: 'platform-key' });
    expect(inferKimiSurface(source)).toBe('open-platform');
    expect(loadKimiConfig('recon', source)).toMatchObject({
      surface: 'open-platform',
      baseUrl: 'https://api.moonshot.ai/v1',
      model: 'kimi-k3',
      maxCompletionTokens: 8_192,
      streaming: true,
    });
  });

  it('selects the membership profile from its matching secret', () => {
    const source = env({ KIMI_CODE_API_KEY: 'membership-key' });
    expect(loadKimiConfig('hunter', source)).toMatchObject({
      surface: 'kimi-code',
      baseUrl: 'https://api.kimi.com/coding/v1',
      model: 'k3-256k',
    });
  });

  it('needs only the membership secret for the default Kimi Code profile', () => {
    expect(loadKimiConfig('falsifier', env({ KIMI_CODE_API_KEY: 'membership-key' }))).toMatchObject({
      surface: 'kimi-code',
      baseUrl: 'https://api.kimi.com/coding/v1',
      model: 'k3',
      maxCompletionTokens: 32_768,
    });
  });

  it('uses k3-256k for smaller Kimi Code lanes and k3 for deep lanes', () => {
    const source = env({ KIMI_CODE_API_KEY: 'membership-key' });
    expect(defaultKimiModelForRole('recon', source)).toBe('k3-256k');
    expect(defaultKimiModelForRole('hunter', source)).toBe('k3-256k');
    expect(defaultKimiModelForRole('validator', source)).toBe('k3-256k');
    expect(defaultKimiModelForRole('meta_hunter', source)).toBe('k3');
    expect(defaultKimiModelForRole('falsifier', source)).toBe('k3');
  });

  it('keeps the sole Open Platform model for every lane', () => {
    const source = env({ MOONSHOT_API_KEY: 'platform-key' });
    expect(defaultKimiModelForRole('recon', source)).toBe('kimi-k3');
    expect(defaultKimiModelForRole('meta_hunter', source)).toBe('kimi-k3');
  });

  it('prefers the membership surface when both credentials are present', () => {
    // AGENTS.md provider-specific safety: Kimi Code membership is the primary
    // surface when KIMI_CODE_API_KEY is available; the pay-per-token open
    // platform must not win silently just because MOONSHOT_API_KEY exists.
    expect(inferKimiSurface(env({
      MOONSHOT_API_KEY: 'platform-key',
      KIMI_CODE_API_KEY: 'membership-key',
    }))).toBe('kimi-code');
    // Non-secret ambient settings cannot switch away from membership.
    expect(inferKimiSurface(env({
      MOONSHOT_API_KEY: 'platform-key',
      KIMI_CODE_API_KEY: 'membership-key',
      ARGUS_KIMI_SURFACE: 'open-platform',
    }))).toBe('kimi-code');
  });

  it('fails locally when the membership-primary default has no credential', () => {
    expect(() => loadKimiConfig('hunter', env({}))).toThrow('KIMI_CODE_API_KEY');
  });

  it('uses fixed bounded lane ceilings and ignores non-secret env configuration', () => {
    expect(kimiRoleCeiling('recon')).toBe(8_192);
    expect(kimiRoleCeiling('adversarial_hunter')).toBe(32_768);
    expect(kimiRoleCeiling('meta_hunter')).toBe(32_768);
    expect(kimiRoleCeiling('poc_generation')).toBe(65_536);
    expect(loadKimiConfig('hunter', env({
      MOONSHOT_API_KEY: 'platform-key',
      ARGUS_KIMI_IDLE_TIMEOUT_MS: '1000',
      ARGUS_KIMI_ABSOLUTE_TIMEOUT_MS: '500',
      ARGUS_KIMI_MAX_COMPLETION_TOKENS: '1',
    }))).toMatchObject({
      idleTimeoutMs: 120_000,
      absoluteTimeoutMs: 1_800_000,
      maxCompletionTokens: 16_384,
    });
  });

  it('reports availability when either credential selects its matching surface', () => {
    const previousPlatformKey = process.env.MOONSHOT_API_KEY;
    const previousCodeKey = process.env.KIMI_CODE_API_KEY;
    try {
      process.env.MOONSHOT_API_KEY = 'wrong-surface-key';
      delete process.env.KIMI_CODE_API_KEY;
      expect(new KimiProvider().isAvailable()).toBe(true);
      process.env.KIMI_CODE_API_KEY = 'matching-surface-key';
      expect(new KimiProvider().isAvailable()).toBe(true);
    } finally {
      if (previousPlatformKey === undefined) delete process.env.MOONSHOT_API_KEY;
      else process.env.MOONSHOT_API_KEY = previousPlatformKey;
      if (previousCodeKey === undefined) delete process.env.KIMI_CODE_API_KEY;
      else process.env.KIMI_CODE_API_KEY = previousCodeKey;
    }
  });

  it('classifies local configuration failures as fatal capability mismatches', () => {
    let caught: unknown;
    try {
      loadKimiConfig('hunter', env({}));
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(KimiConfigError);
    expect(new KimiProvider().classifyError?.(caught, 'kimi-k3')).toMatchObject({
      kind: 'capability_mismatch',
      retryableSameProvider: false,
      fallbackEligible: false,
    });
  });
});

describe('Kimi error, effort, cost, and loop guards', () => {
  it('preserves max effort and maps medium to high', () => {
    expect(mapKimiEffort('max')).toBe('max');
    expect(mapKimiEffort('xhigh')).toBe('max');
    expect(mapKimiEffort('medium')).toBe('high');
  });

  it('classifies filter/auth/quota/transient errors with the correct retry policy', () => {
    const filter = classifyKimiError({ status: 400, error: { type: 'content_filter' }, message: 'filtered' });
    expect(filter).toBeInstanceOf(KimiContentFilterError);
    expect(isKimiRetryable(filter)).toBe(false);
    expect(classifyKimiError({ status: 401, message: 'bad key' }).kind).toBe('auth');
    expect(classifyKimiError({
      status: 403,
      message: "You've reached your weekly (7-day) usage limit.",
    }).kind).toBe('quota_exhausted');
    expect(classifyKimiError({ status: 429, message: 'membership quota exhausted' }).kind).toBe('quota_exhausted');
    expect(isKimiRetryable(classifyKimiError({ status: 429, message: 'rate limit' }))).toBe(true);
    expect(isKimiRetryable(classifyKimiError({ status: 503, message: 'unavailable' }))).toBe(true);
    expect(isKimiRetryable(classifyKimiError(new Error('Connection error.')))).toBe(true);
    const timeout = classifyKimiError(new Error('Request timed out.'));
    expect(timeout.kind).toBe('timeout');
    expect(isKimiRetryable(timeout)).toBe(false);
    expect(new KimiProvider().classifyError?.(timeout, 'k3')).toMatchObject({
      kind: 'deadline_exceeded',
      retryableSameProvider: false,
      fallbackEligible: true,
    });
  });

  it('classifies generic HTTP 400 responses as terminal invalid requests', () => {
    const raw = {
      status: 400,
      error: { type: 'invalid_request_error', message: 'unsupported parameter' },
      message: 'unsupported parameter',
    };
    expect(classifyKimiError(raw).kind).toBe('invalid_request');
    expect(new KimiProvider().classifyError?.(raw, 'k3')).toMatchObject({
      kind: 'invalid_request',
      retryableSameProvider: false,
      fallbackEligible: false,
    });
  });

  it('classifies transport codes and SDK names without relying on error prose', () => {
    expect(classifyKimiError({ name: 'APIConnectionTimeoutError', message: 'operation failed' }).kind)
      .toBe('timeout');
    expect(classifyKimiError({ message: 'operation failed', cause: { code: 'UND_ERR_HEADERS_TIMEOUT' } }).kind)
      .toBe('timeout');
    expect(classifyKimiError({ code: 'ECONNRESET', message: 'operation failed' }).kind)
      .toBe('network');
    expect(classifyKimiError({ name: 'APIConnectionError', message: 'operation failed' }).kind)
      .toBe('network');
    expect(classifyKimiError({ status: 401, code: 'ECONNRESET', message: 'operation failed' }).kind)
      .toBe('auth');
  });

  it('calculates the cached/uncached split and clamps cached tokens', () => {
    expect(estimateKimiCost('open-platform', {
      prompt: 1_000_000,
      completion: 1_000_000,
      cached: 500_000,
    })).toBeCloseTo(16.65);
    expect(estimateKimiCost('open-platform', {
      prompt: 100,
      completion: 0,
      cached: 500,
    })).toBeCloseTo(0.00003);
  });

  it('warns after three repeated calls and stops at five', () => {
    const tracker: KimiRepeatTracker = { signature: '', resultHash: '', consecutive: 0 };
    expect(applyKimiRepeatGuard(tracker, 'Read', { b: 2, a: 1 }, 'same').warning).toBe(false);
    expect(applyKimiRepeatGuard(tracker, 'Read', { a: 1, b: 2 }, 'same').warning).toBe(false);
    expect(applyKimiRepeatGuard(tracker, 'Read', { a: 1, b: 2 }, 'same')).toMatchObject({ warning: true });
    expect(applyKimiRepeatGuard(tracker, 'Read', { a: 1, b: 2 }, 'same')).toMatchObject({ warning: true });
    expect(() => applyKimiRepeatGuard(tracker, 'Read', { a: 1, b: 2 }, 'same')).toThrow('kimi_repeated_tool_call');
  });

  it('opens the audit-local lane breaker on consecutive filters or a sustained rate', () => {
    const consecutive = new KimiLaneFilterCircuitBreaker();
    consecutive.record('hunter', true);
    expect(consecutive.isOpen('hunter')).toBe(false);
    consecutive.record('hunter', true);
    expect(consecutive.isOpen('hunter')).toBe(true);

    const rate = new KimiLaneFilterCircuitBreaker(99, 0.5, 4);
    rate.record('recon', true);
    rate.record('recon', false);
    rate.record('recon', true);
    rate.record('recon', true);
    expect(rate.isOpen('recon')).toBe(true);
  });

  it('tracks circuit-blocked calls without changing provider filter samples', () => {
    const circuit = new KimiLaneFilterCircuitBreaker();
    circuit.record('hunter', true);
    circuit.record('hunter', true);
    const before = circuit.snapshot('hunter');
    circuit.recordBlocked('hunter');
    expect(circuit.snapshot('hunter')).toEqual({
      ...before,
      blockedByCircuit: before.blockedByCircuit + 1,
    });
    expect(circuit.snapshot('hunter')).toMatchObject({
      filtered: 2,
      total: 2,
      consecutiveFiltered: 2,
    });
  });

  it('bounds UTF-8 tool results with an explicit integrity marker', () => {
    const bounded = boundKimiToolResult('αβγ'.repeat(200), 256);
    expect(bounded.truncated).toBe(true);
    expect(bounded.sentBytes).toBeLessThanOrEqual(256);
    expect(bounded.originalBytes).toBeGreaterThan(bounded.sentBytes);
    expect(bounded.text).toContain('Argus transport elided');
    expect(bounded.text).toContain(bounded.sha256);
  });

  it('uses loose refusal text only when structured output is not active', () => {
    const accumulator = {
      reasoning: '',
      content: '{"detail":"caller cannot repeat the operation"}',
      refusal: null,
      toolCalls: new Map(),
      finishReason: 'stop',
      usage: null,
      completionId: 'completion-1',
    };
    expect(detectKimiRefusal(accumulator)).toBe('refusal');
    expect(detectKimiRefusal(accumulator, { allowTextHeuristic: false })).toBeNull();
  });
});

describe('Kimi provider transport', () => {
  it('records each physical Kimi turn beneath one runner attempt', async () => {
    const tool: ToolDefinition = {
      name: 'Inspect',
      description: 'inspect a synthetic fixture',
      inputSchema: { type: 'object' },
      effect: 'read-only',
      handler: async () => ({ content: [{ type: 'text', text: 'bounded evidence' }] }),
    };
    const { client } = streamingClient([
      stream([{
        id: 'kimi-turn-1',
        choices: [{ delta: { tool_calls: [{
          index: 0,
          id: 'call-1',
          function: { name: 'Inspect', arguments: '{}' },
        }] }, finish_reason: 'tool_calls' }],
        usage: { prompt_tokens: 10, completion_tokens: 2 },
      }]),
      stream([{
        id: 'kimi-turn-2',
        choices: [{ delta: { content: 'done' }, finish_reason: 'stop' }],
        usage: { prompt_tokens: 12, completion_tokens: 3 },
      }]),
    ]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const router = new ModelRouter({ defaultProvider: 'kimi', maxAttemptsPerProvider: 1 });
    router.register(provider);
    const callIntent: CallIntent = {
      role: 'hunter',
      providerMode: 'strict',
      requestedProvider: 'kimi',
      requestedModel: 'kimi-k3',
      modelSource: 'explicit',
      requirements: {},
      sideEffectClass: 'none',
    };
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    try {
      const run = await new ProviderCallRunner(router).run(callIntent, options({ tools: [tool] }));

      expect(run.kind).toBe('completed');
      expect(run.attempts).toHaveLength(1);
      expect(run.attempts[0].requests).toHaveLength(2);
      expect(run.attempts[0].requests?.map((request) => request.providerRequestId))
        .toEqual(['kimi-turn-1', 'kimi-turn-2']);
      expect(run.attempts[0].requests?.every((request) =>
        request.attemptId === run.attempts[0].attemptId)).toBe(true);
      expect(new Set(run.attempts[0].requests?.map((request) => request.callId))).toHaveLength(1);
      expect(summarizeAttemptLedger(ledger)).toMatchObject({
        requests: 2,
        directRequests: 2,
        completedRequests: 2,
        opaqueSessions: 0,
      });
    } finally {
      clearAttemptLedger();
    }
  });

  it('reassembles interleaved streamed tools and preserves thinking only in chat history', async () => {
    const tool: ToolDefinition = {
      name: 'Inspect',
      description: 'inspect a synthetic fixture',
      inputSchema: { type: 'object', properties: { a: { type: 'number' }, b: { type: 'number' } } },
      effect: 'read-only',
      handler: vi.fn(async () => ({ content: [{ type: 'text' as const, text: 'bounded evidence' }] })),
    };
    const { client, bodies } = streamingClient([
      stream([
        { id: 'request-1', choices: [{ delta: { reasoning_content: 'exact ' } }] },
        { choices: [{ delta: { reasoning_content: 'thinking', tool_calls: [
          { index: 1, id: 'call-b', function: { name: 'Inspect', arguments: '{"b":2' } },
          { index: 0, id: 'call-a', function: { name: 'Inspect', arguments: '{"a":1' } },
        ] } }] },
        { choices: [{ delta: { tool_calls: [
          { index: 1, function: { arguments: ',"a":1}' } },
          { index: 0, function: { arguments: ',"b":2}' } },
        ] }, finish_reason: 'tool_calls' }], usage: {
          prompt_tokens: 100, completion_tokens: 20,
          prompt_tokens_details: { cached_tokens: 50 },
        } },
      ]),
      stream([
        { id: 'request-2', choices: [{ delta: { reasoning_content: 'private second turn' } }] },
        { choices: [{ delta: { content: '{"findings":[]}' }, finish_reason: 'stop' }], usage: {
          prompt_tokens: 130, completion_tokens: 10,
          prompt_tokens_details: { cached_tokens: 80 },
        } },
      ]),
    ]);
    const provider = new KimiProvider({
      loadConfig: () => config(),
      createClient: () => client,
    });
    const result = await provider.call(options({
      tools: [tool],
      outputSchema: { type: 'object', properties: { findings: { type: 'array' } }, required: ['findings'] },
    }));

    expect(result.text).toBe('{"findings":[]}');
    expect(result.text).not.toContain('thinking');
    expect(result.toolCalls).toHaveLength(2);
    expect(result.usage).toMatchObject({ input_tokens: 230, output_tokens: 30, cache_read_input_tokens: 130 });
    expect(bodies[0]).toMatchObject({
      model: 'kimi-k3',
      max_completion_tokens: 16_384,
      reasoning_effort: 'max',
      stream: true,
    });
    expect(bodies.every(body => !Object.hasOwn(body, 'response_format'))).toBe(true);
    expect((bodies[0].messages as Array<{ content: string }>)[0].content).toContain('"required":["findings"]');
    expect(bodies[0]).not.toHaveProperty('temperature');
    const secondMessages = bodies[1].messages as Array<Record<string, unknown>>;
    const assistant = secondMessages.find((message) => message.role === 'assistant');
    expect(assistant?.reasoning_content).toBe('exact thinking');
    expect((assistant?.tool_calls as KimiToolCallShape[]).map((call) => call.id)).toEqual(['call-a', 'call-b']);
    expect(JSON.stringify(result.diagnostics)).not.toContain('exact thinking');
  });

  it('always sends an explicit default effort', async () => {
    const { client, bodies } = streamingClient([stream([
      { id: 'completion-default-effort', choices: [{ delta: { content: 'done' }, finish_reason: 'stop' }] },
    ])]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    await provider.call(options({ effort: undefined, maxTurns: 1 }));
    expect(bodies[0]).toMatchObject({ reasoning_effort: 'high' });
  });

  it('does not misclassify schema-constrained JSON containing refusal-like prose', async () => {
    const content = '{"detail":"the caller cannot repeat the operation"}';
    const { client } = streamingClient([stream([
      { id: 'completion-structured', choices: [{ delta: { content }, finish_reason: 'stop' }] },
    ])]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const result = await provider.call(options({
      maxTurns: 1,
      outputSchema: { type: 'object', properties: { detail: { type: 'string' } }, required: ['detail'] },
    }));
    expect(result.text).toBe(content);
    expect(result.stopReason).toBe('stop');
  });

  it('normalizes the Kimi length finish reason for coordinator truncation handling', async () => {
    const { client } = streamingClient([stream([
      { id: 'completion-length', choices: [{ delta: { content: '{"findings":[' }, finish_reason: 'length' }] },
    ])]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const result = await provider.call(options({ maxTurns: 1 }));
    expect(result.stopReason).toBe('max_tokens');
    expect(result.diagnostics).toMatchObject({ completion_id: 'completion-length' });
  });

  it('fails closed when a tool-call finish contains no valid tool call', async () => {
    const { client } = streamingClient([stream([
      { id: 'completion-malformed-tool', choices: [{ delta: { tool_calls: [
        { index: 0, id: 'call-without-name', function: { arguments: '{}' } },
      ] }, finish_reason: 'tool_calls' }] },
    ])]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    let caught: unknown;
    try {
      await provider.call(options());
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(KimiProviderError);
    expect(extractProviderFailure(caught)).toMatchObject({
      kind: 'schema_contract',
      retryableSameProvider: false,
      fallbackEligible: false,
    });
  });

  it('fails closed on an empty terminal response', async () => {
    const { client } = streamingClient([stream([
      { id: 'completion-empty', choices: [{ delta: {}, finish_reason: 'stop' }] },
    ])]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    let caught: unknown;
    try {
      await provider.call(options({ maxTurns: 1 }));
    } catch (error) {
      caught = error;
    }
    expect(extractProviderFailure(caught)).toMatchObject({ kind: 'schema_contract' });
  });

  it('surfaces only bounded diagnostics from an interrupted partial stream', async () => {
    const partialThenFiltered = async function* (): AsyncIterable<unknown> {
      yield {
        id: 'completion-partial',
        choices: [{ delta: {
          reasoning_content: 'private reasoning',
          content: 'partial',
          tool_calls: [{ index: 0, id: 'call-1', function: { name: 'Inspect', arguments: '{"x":1}' } }],
        } }],
      };
      throw { status: 400, error: { type: 'content_filter' }, message: 'filtered partial stream' };
    };
    const { client } = streamingClient([partialThenFiltered()]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    let caught: unknown;
    try {
      await provider.call(options({ maxTurns: 1 }));
    } catch (error) {
      caught = error;
    }
    const failure = extractProviderFailure(caught);
    expect(failure?.diagnostics).toMatchObject({
      partial_content_chars: 7,
      partial_reasoning_chars: 17,
      partial_tool_fragments: 1,
      partial_tool_argument_chars: 7,
      partial_completion_id: 'completion-partial',
    });
    expect(JSON.stringify(failure?.diagnostics)).not.toContain('private reasoning');
    expect(JSON.stringify(failure?.diagnostics)).not.toContain('partial stream');
  });

  it('bounds tool results before the next request and reports transport sizes', async () => {
    const tool: ToolDefinition = {
      name: 'Inspect', description: 'inspect', inputSchema: { type: 'object' }, effect: 'read-only',
      handler: async () => ({ content: [{ type: 'text', text: 'αβγ'.repeat(200) }] }),
    };
    const { client, bodies } = streamingClient([
      stream([{ choices: [{ delta: { tool_calls: [
        { index: 0, id: 'call-1', function: { name: 'Inspect', arguments: '{}' } },
      ] }, finish_reason: 'tool_calls' }] }]),
      stream([{ choices: [{ delta: { content: 'done' }, finish_reason: 'stop' }] }]),
    ]);
    const provider = new KimiProvider({
      loadConfig: () => config({ toolResultMaxBytes: 256 }),
      createClient: () => client,
    });
    const result = await provider.call(options({ tools: [tool] }));
    const secondMessages = bodies[1].messages as Array<Record<string, unknown>>;
    const transported = secondMessages.find((message) => message.role === 'tool')?.content;
    expect(typeof transported === 'string' ? Buffer.byteLength(transported, 'utf8') : Infinity)
      .toBeLessThanOrEqual(256);
    expect(transported).toContain('Argus transport elided');
    expect(result.diagnostics).toMatchObject({
      tool_results_truncated: 1,
      tool_result_sent_bytes: 256,
      requests_dispatched: 2,
    });
  });

  it('salvages completed turns when a later stream is filtered', async () => {
    const tool: ToolDefinition = {
      name: 'Inspect', description: 'inspect', inputSchema: { type: 'object' }, effect: 'read-only',
      handler: async () => ({ content: [{ type: 'text', text: 'evidence' }] }),
    };
    const filtered = async function* (): AsyncIterable<unknown> {
      throw { status: 400, error: { type: 'content_filter' }, message: 'filtered later turn' };
    };
    const { client } = streamingClient([
      stream([
        { choices: [{ delta: { reasoning_content: 'keep in history', tool_calls: [
          { index: 0, id: 'call-1', function: { name: 'Inspect', arguments: '{}' } },
        ] }, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 10, completion_tokens: 5 } },
      ]),
      filtered,
    ]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const result = await provider.call(options({ tools: [tool] }));
    expect(result.stopReason).toBe('content_filter');
    expect(result.toolCalls).toHaveLength(1);
    expect(result.diagnostics).toMatchObject({ filtered_at_turn: 2, requests_dispatched: 2 });
  });

  it('throws a typed failure when the first turn is filtered', async () => {
    const { client } = streamingClient([stream([
      { choices: [{ delta: {}, finish_reason: 'content_filter' }] },
    ])]);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    let caught: unknown;
    try {
      await provider.call(options());
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(KimiContentFilterError);
    expect(extractProviderFailure(caught)).toMatchObject({
      kind: 'content_filter', provider: 'kimi', retryableSameProvider: false,
    });
  });

  it('does not count local circuit rejection as another provider filter sample', async () => {
    const filtered = () => (async function* (): AsyncIterable<unknown> {
      throw { status: 400, error: { type: 'content_filter' }, message: 'filtered' };
    })();
    const { client } = streamingClient([filtered(), filtered()]);
    const create = client.chat.completions.create as ReturnType<typeof vi.fn>;
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    await expect(provider.call(options())).rejects.toBeInstanceOf(KimiContentFilterError);
    await expect(provider.call(options())).rejects.toBeInstanceOf(KimiContentFilterError);
    let caught: unknown;
    try {
      await provider.call(options());
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(KimiCircuitOpenError);
    expect(extractProviderFailure(caught)?.diagnostics).toMatchObject({ blocked_by_circuit: true });
    expect(create).toHaveBeenCalledTimes(2);
  });

  it('opens an audit-local quota circuit after the first quota response', async () => {
    const create = vi.fn(async () => {
      throw { status: 403, message: "You've reached your weekly (7-day) usage limit." };
    });
    const provider = new KimiProvider({
      loadConfig: () => config({ surface: 'kimi-code', baseUrl: 'https://api.kimi.com/coding/v1', model: 'k3' }),
      createClient: () => ({ chat: { completions: { create } } }),
    });
    const callOptions = options({ model: 'k3' });

    await expect(provider.call(callOptions)).rejects.toBeInstanceOf(KimiProviderError);
    let blocked: unknown;
    try {
      await provider.call(callOptions);
    } catch (error) {
      blocked = error;
    }

    expect(blocked).toBeInstanceOf(KimiQuotaCircuitOpenError);
    expect(extractProviderFailure(blocked)).toMatchObject({
      kind: 'quota_exhausted',
      diagnostics: { blocked_by_circuit: true },
    });
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('does not dilute circuit samples with unrelated transport failures', async () => {
    const filtered = () => (async function* (): AsyncIterable<unknown> {
      throw { status: 400, error: { type: 'content_filter' }, message: 'filtered' };
    })();
    const networkFailure = (async function* (): AsyncIterable<unknown> {
      throw new Error('fetch failed');
    })();
    const { client } = streamingClient([filtered(), networkFailure, filtered()]);
    const create = client.chat.completions.create as ReturnType<typeof vi.fn>;
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    await expect(provider.call(options())).rejects.toBeInstanceOf(KimiContentFilterError);
    await expect(provider.call(options())).rejects.toBeInstanceOf(KimiProviderError);
    await expect(provider.call(options())).rejects.toBeInstanceOf(KimiContentFilterError);
    await expect(provider.call(options())).rejects.toBeInstanceOf(KimiCircuitOpenError);
    expect(create).toHaveBeenCalledTimes(3);
  });

  it('aborts a silent stream at the idle deadline', async () => {
    const silent: AsyncIterable<unknown> = {
      [Symbol.asyncIterator]() {
        return { next: () => new Promise(() => {}) };
      },
    };
    const { client } = streamingClient([silent]);
    const provider = new KimiProvider({
      loadConfig: () => config({ idleTimeoutMs: 5, absoluteTimeoutMs: 1_000 }),
      createClient: () => client,
    });
    await expect(provider.call(options())).rejects.toBeInstanceOf(KimiProviderError);
  });

  it('enforces the absolute deadline even when the transport ignores abort', async () => {
    const create = vi.fn(() => new Promise<unknown>(() => {}));
    const client: KimiClientLike = { chat: { completions: { create } } };
    const provider = new KimiProvider({
      loadConfig: () => config({ idleTimeoutMs: 100, absoluteTimeoutMs: 5 }),
      createClient: () => client,
    });
    await expect(provider.call(options())).rejects.toThrow('absolute timeout');
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('applies the idle deadline while waiting for the initial response', async () => {
    vi.useFakeTimers();
    try {
      const create = vi.fn(() => new Promise<unknown>(() => {}));
      const provider = new KimiProvider({
        loadConfig: () => config({ idleTimeoutMs: 5, absoluteTimeoutMs: 1_000 }),
        createClient: () => ({ chat: { completions: { create } } }),
      });
      const result = provider.call(options()).catch((error: unknown) => error);
      await vi.advanceTimersByTimeAsync(5);
      expect(await result).toMatchObject({
        kind: 'timeout',
        message: expect.stringContaining('initial response'),
        terminationStage: 'before_output',
      });
      expect(create).toHaveBeenCalledTimes(1);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('does not dispatch a pre-cancelled call', async () => {
    const controller = new AbortController();
    controller.abort('synthetic cancellation reason must not escape');
    const createClient = vi.fn(() => streamingClient([]).client);
    const provider = new KimiProvider({ loadConfig: () => config(), createClient });
    await expect(provider.call(options({ signal: controller.signal }))).rejects.toMatchObject({ name: 'AbortError' });
    expect(createClient).not.toHaveBeenCalled();
  });

  it.each(['headers', 'stream'] as const)('cancels promptly while waiting for %s even if transport ignores abort', async (stage) => {
    vi.useFakeTimers();
    try {
      const controller = new AbortController();
      const close = vi.fn(async () => ({ done: true as const, value: undefined }));
      const silent: AsyncIterable<unknown> = {
        [Symbol.asyncIterator]: () => ({ next: () => new Promise(() => {}), return: close }),
      };
      const create = vi.fn(() => stage === 'headers' ? new Promise<unknown>(() => {}) : Promise.resolve(silent));
      const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => ({ chat: { completions: { create } } }) });
      const result = provider.call(options({ signal: controller.signal })).catch((error: unknown) => error);
      await vi.advanceTimersByTimeAsync(0);
      expect(create).toHaveBeenCalledTimes(1);
      controller.abort();
      expect(await result).toMatchObject({ name: 'AbortError' });
      await vi.advanceTimersByTimeAsync(0);
      if (stage === 'stream') expect(close).toHaveBeenCalledTimes(1);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('does not dispatch after client initialization outlives the absolute deadline', async () => {
    vi.useFakeTimers();
    try {
      let resolveClient!: (client: KimiClientLike) => void;
      const clientReady = new Promise<KimiClientLike>((resolve) => { resolveClient = resolve; });
      const create = vi.fn();
      const provider = new KimiProvider({ loadConfig: () => config({ absoluteTimeoutMs: 5 }), createClient: () => clientReady });
      const result = provider.call(options()).catch((error: unknown) => error);
      await vi.advanceTimersByTimeAsync(5);
      expect(await result).toMatchObject({ kind: 'timeout' });
      resolveClient({ chat: { completions: { create } } });
      await vi.advanceTimersByTimeAsync(0);
      expect(create).not.toHaveBeenCalled();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps idle timeout classification when abort makes the SDK reject immediately', async () => {
    vi.useFakeTimers();
    try {
      const create = vi.fn(async (_body: unknown, request?: { signal?: AbortSignal }) => ({
        [Symbol.asyncIterator]: () => ({
          next: () => new Promise((_resolve, reject) => {
            request?.signal?.addEventListener('abort', () => reject(new Error('Request was aborted.')), { once: true });
          }),
        }),
      }));
      const provider = new KimiProvider({ loadConfig: () => config({ idleTimeoutMs: 5 }), createClient: () => ({ chat: { completions: { create } } }) });
      const result = provider.call(options()).catch((error: unknown) => error);
      await vi.advanceTimersByTimeAsync(5);
      expect(await result).toMatchObject({ kind: 'timeout', message: expect.stringContaining('idle timeout') });
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('bounds a pending tool by the absolute deadline and prevents the next turn', async () => {
    vi.useFakeTimers();
    try {
      const { client } = streamingClient([stream([{ choices: [{ delta: { tool_calls: [{ index: 0, id: 'tool-1', function: { name: 'slow', arguments: '{}' } }] }, finish_reason: 'tool_calls' }] }])]);
      const handler = vi.fn(() => new Promise<never>(() => {}));
      const provider = new KimiProvider({ loadConfig: () => config({ absoluteTimeoutMs: 5 }), createClient: () => client });
      const result = provider.call(options({ tools: [{ name: 'slow', description: 'synthetic pending tool', inputSchema: { type: 'object', properties: {} }, handler }] })).catch((error: unknown) => error);
      await vi.advanceTimersByTimeAsync(5);
      expect(await result).toMatchObject({ kind: 'timeout', toolEffectsCommitted: true });
      expect(handler).toHaveBeenCalledTimes(1);
      expect(client.chat.completions.create).toHaveBeenCalledTimes(1);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('retains completed tool effects when a later request times out', async () => {
    vi.useFakeTimers();
    try {
      const { client } = streamingClient([
        stream([{ choices: [{ delta: { tool_calls: [{ index: 0, id: 'tool-1', function: { name: 'inspect', arguments: '{}' } }] }, finish_reason: 'tool_calls' }] }]),
        { [Symbol.asyncIterator]: () => ({ next: () => new Promise(() => {}) }) },
      ]);
      const handler = vi.fn(async () => ({ content: [{ type: 'text' as const, text: 'synthetic result' }] }));
      const provider = new KimiProvider({ loadConfig: () => config({ idleTimeoutMs: 5 }), createClient: () => client });
      const result = provider.call(options({ tools: [{ name: 'inspect', description: 'synthetic tool', inputSchema: { type: 'object', properties: {} }, handler }] })).catch((error: unknown) => error);
      await vi.advanceTimersByTimeAsync(5);
      expect(await result).toMatchObject({ kind: 'timeout', toolEffectsCommitted: true });
      expect(handler).toHaveBeenCalledTimes(1);
      expect(client.chat.completions.create).toHaveBeenCalledTimes(2);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('fails a rejected strict schema without a schema-less retry', async () => {
    const create = vi.fn(async () => {
      throw { status: 400, error: { type: 'invalid_request_error', message: 'schema rejected' } };
    });
    const client: KimiClientLike = { chat: { completions: { create } } };
    const provider = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    await expect(provider.call(options({
      outputSchema: { type: 'object', properties: { findings: { type: 'array' } } },
    }))).rejects.toThrow('schema rejected');
    expect(create).toHaveBeenCalledTimes(1);
  });

  it('records salvaged platform filtering as a failed runner outcome while returning partial work', async () => {
    const partial: ModelCallResult = {
      text: '{"findings":[]}', toolCalls: [], costUsd: 0,
      usage: { input_tokens: 10, output_tokens: 2 }, durationMs: 1,
      stopReason: 'content_filter', providerStatus: 'content_filter', sessionId: null,
      numTurns: 2, diagnostics: { filtered_at_turn: 2 },
    };
    const mock: ModelProvider = {
      name: 'kimi', supportsModel: (model) => model === 'kimi-k3',
      supportsEffort: () => true, supportsBuiltInTools: () => false,
      supportsStructuredOutput: () => true, supportsCustomTools: () => true,
      isAvailable: () => true, call: async () => partial,
    };
    const fallbackCall = vi.fn(async () => optionsResult());
    const fallback: ModelProvider = {
      name: 'codex', supportsModel: (model) => model === 'gpt-test',
      supportsEffort: () => true, supportsBuiltInTools: () => true,
      supportsStructuredOutput: () => true, supportsCustomTools: () => true,
      isAvailable: () => true, call: fallbackCall,
    };
    const router = new ModelRouter({
      defaultProvider: 'kimi',
      refusalFallbackProvider: 'codex',
      maxAttemptsPerProvider: 1,
    });
    router.register(mock);
    router.register(fallback);
    const intent: CallIntent = {
      role: 'hunter', providerMode: 'strict', requestedProvider: 'kimi',
      requestedModel: 'kimi-k3', modelSource: 'role-default',
      fallbackModels: { codex: 'gpt-test' },
      requirements: {}, sideEffectClass: 'none',
    };
    const run = await new ProviderCallRunner(router).runForResult(intent, options());
    expect(run.outcome).toMatchObject({ kind: 'failed', failure: { kind: 'content_filter' } });
    expect(run.result).toBe(partial);
    expect(fallbackCall).not.toHaveBeenCalled();
  });

  it('records a later transient interruption as degraded partial work without replay', async () => {
    const tool: ToolDefinition = {
      name: 'Inspect', description: 'inspect', inputSchema: { type: 'object' }, effect: 'read-only',
      handler: async () => ({ content: [{ type: 'text', text: 'bounded evidence' }] }),
    };
    const interrupted = async function* (): AsyncIterable<unknown> {
      throw { status: 503, message: 'temporarily unavailable' };
    };
    const { client } = streamingClient([
      stream([{ choices: [{ delta: { tool_calls: [
        { index: 0, id: 'call-1', function: { name: 'Inspect', arguments: '{}' } },
      ] }, finish_reason: 'tool_calls' }] }]),
      interrupted(),
    ]);
    const primary = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const router = new ModelRouter({ defaultProvider: 'kimi', maxAttemptsPerProvider: 4 });
    router.register(primary);
    const intent: CallIntent = {
      role: 'hunter', providerMode: 'strict', requestedProvider: 'kimi',
      requestedModel: 'kimi-k3', modelSource: 'explicit', requirements: {}, sideEffectClass: 'idempotent',
    };
    const run = await new ProviderCallRunner(router).runForResult(intent, options({ tools: [tool] }));
    expect(run.outcome).toMatchObject({
      kind: 'failed',
      failure: { kind: 'provider_unavailable', retryableSameProvider: false, fallbackEligible: false },
      attempts: [{ toolEffectsCommitted: true }],
    });
    expect(run.result).toMatchObject({
      stopReason: 'transport_interrupted',
      toolCalls: [{ toolName: 'Inspect' }],
      diagnostics: { interrupted_at_turn: 2, interruption_kind: 'server' },
    });
    expect(client.chat.completions.create).toHaveBeenCalledTimes(2);
  });

  it('fails over a first-turn filter once when provider fallback is explicitly enabled', async () => {
    const { client } = streamingClient([stream([
      { choices: [{ delta: {}, finish_reason: 'content_filter' }] },
    ])]);
    const primary = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const fallbackResult = { ...optionsResult(), text: '{"findings":[]}' };
    const fallbackCall = vi.fn(async () => fallbackResult);
    const fallback: ModelProvider = {
      name: 'anthropic', supportsModel: (model) => model === 'claude-test',
      supportsEffort: () => true, supportsBuiltInTools: () => true,
      supportsStructuredOutput: () => true, supportsCustomTools: () => true,
      isAvailable: () => true, call: fallbackCall,
    };
    const router = new ModelRouter({
      defaultProvider: 'kimi', providerFallback: true, maxAttemptsPerProvider: 1,
    });
    router.register(primary);
    router.register(fallback);
    const intent: CallIntent = {
      role: 'hunter', providerMode: 'strict', requestedProvider: 'kimi',
      requestedModel: 'kimi-k3', modelSource: 'role-default',
      fallbackModels: { anthropic: 'claude-test' },
      requirements: {}, sideEffectClass: 'none',
    };
    const run = await new ProviderCallRunner(router).runForResult(intent, options());
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts.map((attempt) => attempt.provider)).toEqual(['kimi', 'anthropic']);
    expect(fallbackCall).toHaveBeenCalledTimes(1);
  });

  it('routes a first-turn filter only to the pinned refusal fallback provider', async () => {
    const { client } = streamingClient([stream([
      { choices: [{ delta: {}, finish_reason: 'content_filter' }] },
    ])]);
    const primary = new KimiProvider({ loadConfig: () => config(), createClient: () => client });
    const unpinnedCall = vi.fn(async () => ({ ...optionsResult(), text: 'wrong fallback' }));
    const pinnedCall = vi.fn(async () => ({ ...optionsResult(), text: 'pinned fallback' }));
    const unpinned: ModelProvider = {
      name: 'anthropic', supportsModel: (model) => model === 'claude-test',
      supportsEffort: () => true, supportsBuiltInTools: () => true,
      supportsStructuredOutput: () => true, supportsCustomTools: () => true,
      isAvailable: () => true, call: unpinnedCall,
    };
    const pinned: ModelProvider = {
      name: 'codex', supportsModel: (model) => model === 'gpt-test',
      supportsEffort: () => true, supportsBuiltInTools: () => true,
      supportsStructuredOutput: () => true, supportsCustomTools: () => true,
      isAvailable: () => true, call: pinnedCall,
    };
    const router = new ModelRouter({
      defaultProvider: 'kimi',
      refusalFallbackProvider: 'codex',
      providerFallback: true,
      maxAttemptsPerProvider: 1,
    });
    router.register(primary);
    router.register(unpinned);
    router.register(pinned);
    const intent: CallIntent = {
      role: 'hunter', providerMode: 'strict', requestedProvider: 'kimi',
      requestedModel: 'kimi-k3', modelSource: 'role-default',
      fallbackModels: { anthropic: 'claude-test', codex: 'gpt-test' },
      requirements: {}, sideEffectClass: 'none',
    };
    const run = await new ProviderCallRunner(router).runForResult(intent, options());
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts.map((attempt) => attempt.provider)).toEqual(['kimi', 'codex']);
    expect(run.outcome.attempts[1].routeReason).toContain('content-filter-fallback');
    expect(pinnedCall).toHaveBeenCalledTimes(1);
    expect(unpinnedCall).not.toHaveBeenCalled();
  });
});

function optionsResult(): ModelCallResult {
  return {
    text: '', toolCalls: [], costUsd: 0,
    usage: { input_tokens: 1, output_tokens: 1 }, durationMs: 1,
    stopReason: 'stop', providerStatus: 'stop', sessionId: null,
    numTurns: 1,
  };
}

interface KimiToolCallShape {
  id: string;
}

describe('preserved-thinking message shape', () => {
  it('keeps byte-identical reasoning content in the assistant protocol message', () => {
    const message = buildKimiAssistantMessage({
      reasoning: '  exact\nbytes  ', content: '', refusal: null,
      toolCalls: new Map(), finishReason: 'stop', usage: null, completionId: null,
    });
    expect(message.reasoning_content).toBe('  exact\nbytes  ');
    expect(message.content).toBeNull();
  });
});
