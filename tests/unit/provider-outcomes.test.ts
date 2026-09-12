import { afterEach, describe, expect, it } from 'vitest';

import { AnthropicProvider } from '../../src/providers/anthropic.js';
import { ClaudeDirectProvider } from '../../src/providers/claude-direct.js';
import { CodexInvocationError, CodexProvider } from '../../src/providers/codex.js';
import { OpenAIProvider } from '../../src/providers/openai.js';
import { ModelRouter } from '../../src/providers/router.js';
import { ProviderCallRunner } from '../../src/providers/runner.js';
import {
  AttemptLedger,
  clearAttemptLedger,
  getAttemptLedger,
  setAttemptLedger,
  summarizeAttemptLedger,
} from '../../src/providers/attempt-ledger.js';
import {
  attachProviderFailure,
  classifyProviderError,
  extractProviderFailure,
  projectProviderDiagnostics,
  redactDiagnostics,
  retryAfterMsFromError,
} from '../../src/providers/outcomes.js';
import type {
  CallIntent,
  ModelCallOptions,
  ModelCallResult,
  ModelProvider,
  ProviderName,
  ProviderRole,
  RouterConfig,
} from '../../src/providers/types.js';
import { Tracer } from '../../src/trace/tracer.js';
import { reduceTraceForDiagnostics } from '../../src/trace/reducer.js';

// ─── Fixtures ───────────────────────────────────────────────────────────────

type ConcreteProvider = Exclude<ProviderName, 'auto'>;

const REFUSAL_BANNER =
  'We take extra caution with cybersecurity requests. This content cannot be shown.';

function okResult(overrides: Partial<ModelCallResult> = {}): ModelCallResult {
  return {
    text: 'ok',
    toolCalls: [],
    costUsd: 0,
    usage: { input_tokens: 1, output_tokens: 1 },
    durationMs: 1,
    stopReason: 'end_turn',
    sessionId: null,
    numTurns: 1,
    ...overrides,
  };
}

function mockProvider(
  name: ConcreteProvider,
  impl: (options: ModelCallOptions) => Promise<ModelCallResult>,
  caps: { models?: string[]; effort?: boolean; builtInTools?: boolean } = {},
): ModelProvider {
  const models = caps.models ?? ['mock-model'];
  return {
    name,
    supportsModel: (model) => models.includes(model),
    supportsEffort: () => caps.effort ?? true,
    supportsBuiltInTools: () => caps.builtInTools ?? false,
    call: impl,
  };
}

function callOptions(overrides: Partial<ModelCallOptions> = {}): ModelCallOptions {
  return {
    prompt: 'prompt',
    systemPrompt: 'system',
    model: 'mock-model',
    callName: 'test-hunter',
    ...overrides,
  };
}

function callIntent(overrides: Partial<CallIntent> = {}): CallIntent {
  return {
    role: 'hunter' as ProviderRole,
    providerMode: 'strict',
    requestedProvider: 'anthropic',
    requestedModel: 'mock-model',
    modelSource: 'role-default',
    requirements: {},
    sideEffectClass: 'none',
    ...overrides,
  };
}

function makeRouter(
  providers: ModelProvider[],
  config: Partial<RouterConfig> = {},
): ModelRouter {
  const router = new ModelRouter({
    defaultProvider: 'anthropic',
    // Unit retries should stay instant unless a test is specifically asserting
    // the production backoff policy.
    retryBaseDelayMs: 0,
    retryMaxDelayMs: 0,
    ...config,
  });
  for (const provider of providers) router.register(provider);
  return router;
}

afterEach(() => {
  clearAttemptLedger();
});

describe('content-free provider diagnostics', () => {
  const handle = { id: 'synthetic-attempt-stdout', sha256: 'a'.repeat(64), bytes: 5,
    totalBytes: 5, media: 'stdout', representation: 'redacted-utf8', truncated: false };
  const dispatchAdmission = { reason: 'input-budget-exceeded', requestNumber: 2,
    payloadSha256: 'b'.repeat(64), payloadBytes: 800, estimatedInputTokens: 220,
    admissionTargetTokens: 200, logicalCeilingTokens: 256, outputReserveTokens: 40,
    safetyMarginTokens: 16 };

  it('preserves typed budget counts and evidence handles across repeated error sanitization', () => {
    const error = attachProviderFailure(new Error('synthetic failure'), {
      kind: 'context_length', provider: 'codex', model: 'mock-model', message: 'synthetic failure',
      retryableSameProvider: false, fallbackEligible: false,
      diagnostics: { dispatchAdmission, transportEvidence: [handle] },
    });
    attachProviderFailure(error, extractProviderFailure(error)!);
    expect(extractProviderFailure(error)?.diagnostics).toEqual({ dispatchAdmission, transportEvidence: [handle] });
  });

  it('rejects prose, secret-bearing fields, malformed handles and nonnumeric budget values', () => {
    const diagnostics = projectProviderDiagnostics({
      codexReason: 'callback-arguments', itemTypeSha256: 'c'.repeat(64),
      codex_stage: 'tool-callback', elapsed_at_failure_ms: 123,
      tool_callback_count: 2, tool_callback_ms: 17, continuation_count: 1,
      raw: 'synthetic private response', apiKey: 'synthetic-private-key',
      transportEvidence: [{ ...handle, path: '/synthetic/private', authorization: 'Bearer sentinel' },
        { ...handle, id: '../outside' }, { ...handle, sha256: 'synthetic-secret' }],
      dispatchAdmission: { ...dispatchAdmission, estimatedInputTokens: 'synthetic-secret',
        reason: 'untrusted prose', raw: 'synthetic private request', payloadBytes: Infinity },
    });
    expect(diagnostics).toEqual({ codexReason: 'callback-arguments', itemTypeSha256: 'c'.repeat(64),
      codex_stage: 'tool-callback', elapsed_at_failure_ms: 123,
      tool_callback_count: 2, tool_callback_ms: 17, continuation_count: 1,
      transportEvidence: [handle], transportEvidenceOmitted: 2,
      dispatchAdmission: { requestNumber: 2, payloadSha256: 'b'.repeat(64), admissionTargetTokens: 200,
        logicalCeilingTokens: 256, outputReserveTokens: 40, safetyMarginTokens: 16 } });
    expect(projectProviderDiagnostics(diagnostics)).toEqual(diagnostics);
    expect(projectProviderDiagnostics({ codexReason: 'synthetic-secret' })).toBeUndefined();
  });

  it.each(['recon_diagnostics', 'hunter_diagnostics', 'falsify_diagnostics'])(
    'retains failure and fallback success diagnostics through ledger/report and trace: %s', async (callName) => {
      const ledger = new AttemptLedger();
      setAttemptLedger(ledger);
      const primary = mockProvider('anthropic', async () => {
        throw attachProviderFailure(new Error('synthetic failure'), {
          kind: 'provider_internal', provider: 'anthropic', model: 'mock-model', message: 'synthetic failure',
          retryableSameProvider: false, fallbackEligible: true,
          diagnostics: { codexReason: 'callback-arguments', transportEvidence: [handle],
            dispatchAdmission, response: 'synthetic private response' },
        });
      });
      const fallback = mockProvider('openai', async () => okResult({ diagnostics: {
        transportEvidence: [{ ...handle, id: 'synthetic-fallback-stdout' }],
        inferenceRequests: 1, response: 'synthetic private response',
      } }));
      const outcome = await new ProviderCallRunner(makeRouter([primary, fallback], {
        providerFallback: true, providerFallbackProvider: 'openai', maxAttemptsPerProvider: 1,
      })).run(callIntent(), callOptions({ callName }));
      expect(outcome.kind).toBe('completed');
      const summary = summarizeAttemptLedger(ledger);
      const attempts = summary.logicalCalls[0].attempts;
      expect(attempts[0].providerDiagnostics).toEqual({ codexReason: 'callback-arguments',
        transportEvidence: [handle], dispatchAdmission });
      expect(attempts[1].providerDiagnostics).toEqual({ inferenceRequests: 1,
        transportEvidence: [{ ...handle, id: 'synthetic-fallback-stdout' }] });
      expect(JSON.stringify(summary)).not.toContain('synthetic private response');
      const tracer = new Tracer();
      const root = tracer.startSpan('audit', 'synthetic audit');
      tracer.endSpan(root, { provider_execution: summary, providerDiagnostics: attempts[0].providerDiagnostics });
      const span = tracer.getSpan(root)!;
      expect(span.attributes.provider_execution).toEqual(summary);
      const reduced = reduceTraceForDiagnostics({ spans_flat: [span] });
      expect(reduced.spans[0].attributes).toMatchObject({ providerDiagnostics: attempts[0].providerDiagnostics });
    },
  );
});

// ─── Per-provider classification (roadmap §2.1) ─────────────────────────────

describe('provider error classification', () => {
  it('anthropic: watchdog timeouts, aborts, and shared string classes', () => {
    const provider = new AnthropicProvider();
    expect(provider.classifyError?.(new Error('idle-timeout: x no streaming activity'), 'm').kind)
      .toBe('deadline_exceeded');
    expect(provider.classifyError?.(new Error('hard-ceiling: x exceeded 2700s'), 'm').kind)
      .toBe('deadline_exceeded');
    expect(provider.classifyError?.(new Error('AbortError: aborted'), 'm').kind).toBe('cancelled');
    const rateLimited = provider.classifyError?.(new Error('429 rate_limit exceeded'), 'm');
    expect(rateLimited?.kind).toBe('rate_limit');
    expect(rateLimited?.retryableSameProvider).toBe(true);
    expect(rateLimited?.fallbackEligible).toBe(true);
    expect(provider.classifyError?.(new Error('overloaded_error'), 'm').kind).toBe('overloaded');
    expect(provider.classifyError?.(new Error('ECONNRESET'), 'm').kind).toBe('transport');
    expect(provider.classifyError?.(new Error(REFUSAL_BANNER), 'm').kind).toBe('policy_refusal');
    expect(provider.classifyError?.(new Error('something else entirely'), 'm').kind)
      .toBe('provider_internal');
  });

  it('openai: string-matched retry classes become typed kinds', () => {
    const provider = new OpenAIProvider();
    expect(provider.classifyError?.(new Error('429 too many requests'), 'm').kind)
      .toBe('rate_limit');
    expect(provider.classifyError?.(new Error('rate_limit_exceeded'), 'm').kind)
      .toBe('rate_limit');
    expect(provider.classifyError?.(new Error('provider overloaded'), 'm').kind)
      .toBe('overloaded');
    expect(provider.classifyError?.(new Error('503 service unavailable'), 'm').kind)
      .toBe('provider_unavailable');
    expect(provider.classifyError?.(new Error('ECONNRESET'), 'm').kind).toBe('transport');
    expect(provider.classifyError?.(new Error('timeout: openai turn0 exceeded 300s'), 'm').kind)
      .toBe('deadline_exceeded');
    expect(provider.classifyError?.(new Error('invalid_json_schema: bad response_format'), 'm').kind)
      .toBe('schema_contract');
    expect(
      provider.classifyError?.(Object.assign(new Error('unauthorized'), { status: 401 }), 'm').kind,
    ).toBe('authentication');
    expect(provider.classifyError?.(new Error(REFUSAL_BANNER), 'm').kind).toBe('policy_refusal');
    expect(provider.classifyError?.(new Error('mystery failure'), 'm').kind)
      .toBe('provider_internal');
  });

  it('claude-direct: typed/status-coded API errors', () => {
    const savedKey = process.env.ANTHROPIC_API_KEY;
    process.env.ANTHROPIC_API_KEY = savedKey ?? 'test-key';
    try {
      const provider = new ClaudeDirectProvider();
      const withStatus = (status: number, message = 'api error') =>
        Object.assign(new Error(message), { status });
      expect(provider.classifyError?.(withStatus(429), 'm').kind).toBe('rate_limit');
      expect(provider.classifyError?.(withStatus(401), 'm').kind).toBe('authentication');
      expect(provider.classifyError?.(withStatus(403), 'm').kind).toBe('authentication');
      expect(provider.classifyError?.(withStatus(529), 'm').kind).toBe('overloaded');
      expect(provider.classifyError?.(withStatus(503), 'm').kind).toBe('provider_unavailable');
      expect(provider.classifyError?.(withStatus(400, 'invalid input schema for tool'), 'm').kind)
        .toBe('schema_contract');
      expect(provider.classifyError?.(withStatus(400, 'malformed request'), 'm').kind)
        .toBe('invalid_request');
      expect(provider.classifyError?.(new Error('timeout: claude_direct exceeded 300s'), 'm').kind)
        .toBe('deadline_exceeded');
      expect(provider.classifyError?.(new Error(REFUSAL_BANNER), 'm').kind).toBe('policy_refusal');
    } finally {
      if (savedKey === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = savedKey;
    }
  });

  it('codex: typed CodexFailureKind maps onto the shared taxonomy', () => {
    const provider = new CodexProvider();
    const invoke = (kind: CodexInvocationError['kind'], retryable: boolean, diagnostics = {}) =>
      new CodexInvocationError(`codex failed: ${kind}`, { kind, attempt: 1, retryable, diagnostics });

    const timeout = provider.classifyError?.(invoke('timeout', true), 'm');
    expect(timeout?.kind).toBe('deadline_exceeded');
    expect(timeout?.retryableSameProvider).toBe(true);

    expect(provider.classifyError?.(invoke('transport_failure', true), 'm').kind).toBe('transport');

    const nonzeroExit = provider.classifyError?.(invoke('nonzero_exit', false), 'm');
    expect(nonzeroExit?.kind).toBe('nonzero_exit');
    expect(nonzeroExit?.retryableSameProvider).toBe(false);
    expect(nonzeroExit?.fallbackEligible).toBe(true);

    const noOutput = provider.classifyError?.(invoke('no_final_output', true), 'm');
    expect(noOutput?.kind).toBe('provider_unavailable');
    expect(noOutput?.retryableSameProvider).toBe(true);

    const parse = provider.classifyError?.(invoke('output_parse_failure', false), 'm');
    expect(parse?.kind).toBe('output_parse');
    expect(parse?.retryableSameProvider).toBe(false);
    expect(parse?.fallbackEligible).toBe(true);

    // Refusal signalled via process diagnostics dominates the nonzero exit.
    const refusal = provider.classifyError?.(
      invoke('nonzero_exit', false, { providerStatus: 'refusal' }),
      'm',
    );
    expect(refusal?.kind).toBe('policy_refusal');
    expect(refusal?.retryableSameProvider).toBe(false);
    expect(refusal?.rawProviderStatus).toBe('refusal');
  });

  it('redacts sensitive diagnostics keys and truncates long strings', () => {
    const provider = new CodexProvider();
    const err = new CodexInvocationError('codex failed', {
      kind: 'nonzero_exit',
      attempt: 1,
      retryable: false,
      diagnostics: {
        api_key: 'sk-secret',
        stderrTail: 'x'.repeat(1000),
        exitCode: 1,
      },
    });
    const failure = provider.classifyError?.(err, 'm');
    expect(failure?.diagnostics?.api_key).toBe('[redacted]');
    expect(String(failure?.diagnostics?.stderrTail).length).toBeLessThan(600);
    expect(failure?.diagnostics?.exitCode).toBe(1);
  });

  it('recurses into diagnostic arrays: per-element masking, truncation, and depth caps', () => {
    const redacted = redactDiagnostics({
      events: [
        { api_key: 'sk-secret', note: 'ok' },
        'y'.repeat(1000),
        5,
      ],
      nested: { deeper: { token: 'abc', inner: { secret: 'x' } } },
    });
    const events = redacted?.events as Array<Record<string, unknown> | string | number>;
    expect((events[0] as Record<string, unknown>).api_key).toBe('[redacted]');
    expect((events[0] as Record<string, unknown>).note).toBe('ok');
    expect(String(events[1]).length).toBeLessThan(600);
    expect(events[2]).toBe(5);
    const deeper = (redacted?.nested as Record<string, unknown>).deeper as Record<string, unknown>;
    expect(deeper.token).toBe('[redacted]');
    // Depth cap: objects nested past the limit collapse to a marker.
    expect(deeper.inner).toBe('[truncated]');
  });

  it('thrown errors carry .providerFailure and it round-trips through the generic classifier', () => {
    const failure = classifyProviderError(new Error('429 rate limit'), 'openai', 'gpt-5');
    const err = attachProviderFailure(new Error('429 rate limit'), failure);
    expect(extractProviderFailure(err)).toBe(failure);
    // The attached classification wins over re-derivation.
    expect(classifyProviderError(err, 'openai', 'gpt-5')).toBe(failure);
    expect(extractProviderFailure(new Error('plain'))).toBeUndefined();
  });

  it('normalizes Retry-After hints from SDK error headers', () => {
    const err = Object.assign(new Error('429 rate limit'), {
      headers: { 'retry-after': '2.5' },
    });
    expect(retryAfterMsFromError(err)).toBe(2_500);
    expect(classifyProviderError(err, 'openai', 'gpt-5').retryAfterMs).toBe(2_500);
  });

  it('advertises local-tool and MCP capabilities independently', () => {
    expect(new AnthropicProvider().supportsCustomTools?.()).toBe(false);
    expect(new AnthropicProvider().supportsMcpServers?.()).toBe(true);
    expect(new OpenAIProvider().supportsCustomTools?.()).toBe(true);
    expect(new OpenAIProvider().supportsMcpServers?.()).toBe(false);
    expect(new CodexProvider().supportsCustomTools?.()).toBe(true);
    expect(new CodexProvider().supportsMcpServers?.()).toBe(false);
  });
});

// ─── Runner state machine (roadmap §2.2/§2.3) ───────────────────────────────

describe('ProviderCallRunner state machine', () => {
  it('completed on first attempt', async () => {
    const anthropic = mockProvider('anthropic', async () => okResult({ text: 'done' }));
    const runner = new ProviderCallRunner(makeRouter([anthropic]));
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('completed');
    expect(run.result?.text).toBe('done');
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0].outcome).toBe('completed');
    expect(run.outcome.attempts[0].routeReason).toBe('explicit-provider');
    expect(run.outcome.attempts[0].provider).toBe('anthropic');
  });

  it('in-band policy refusal is terminal by default (no fallback in auto mode either)', async () => {
    const anthropic = mockProvider('anthropic', async () =>
      okResult({ text: REFUSAL_BANNER, stopReason: 'refusal', providerStatus: 'refusal' }),
    );
    const openai = mockProvider('openai', async () => okResult({ text: 'should not run' }));
    const runner = new ProviderCallRunner(makeRouter([anthropic, openai], { maxAttemptsPerProvider: 1 }));
    const run = await runner.runForResult(
      callIntent({ providerMode: 'auto', requestedProvider: undefined }),
      callOptions(),
    );
    expect(run.outcome.kind).toBe('refused');
    if (run.outcome.kind === 'refused') {
      expect(run.outcome.failure.kind).toBe('policy_refusal');
      expect(run.outcome.failure.rawStopReason).toBe('refusal');
    }
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0].outcome).toBe('refused');
    // Legacy contract: the in-band refusal result is still returned.
    expect(run.result?.stopReason).toBe('refusal');
    expect(run.error).toBeUndefined();
  });

  it('retry-scheduled then completed when the failure is retryable same-provider', async () => {
    let calls = 0;
    const anthropic = mockProvider('anthropic', async () => {
      calls++;
      if (calls === 1) {
        const error = new Error('429 rate limit exceeded');
        throw attachProviderFailure(error, { ...classifyProviderError(error, 'anthropic', 'synthetic'), terminationStage: 'before_output' });
      }
      return okResult();
    });
    const runner = new ProviderCallRunner(
      makeRouter([anthropic], { maxAttemptsPerProvider: 2 }),
    );
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts).toHaveLength(2);
    expect(run.outcome.attempts[0].outcome).toBe('failed');
    expect(run.outcome.attempts[0].failure?.kind).toBe('rate_limit');
    expect(run.outcome.attempts[1].routeReason).toContain('retry-same-provider');
  });

  it('waits before a same-provider transient retry', async () => {
    const callTimes: number[] = [];
    const anthropic = mockProvider('anthropic', async () => {
      callTimes.push(Date.now());
      if (callTimes.length === 1) {
        const error = new Error('429 rate limit exceeded');
        throw attachProviderFailure(error, { ...classifyProviderError(error, 'anthropic', 'synthetic'), terminationStage: 'before_output' });
      }
      return okResult();
    });
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic],
      { maxAttemptsPerProvider: 2, retryBaseDelayMs: 25, retryMaxDelayMs: 25 },
    ));
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('completed');
    expect(callTimes).toHaveLength(2);
    expect(callTimes[1] - callTimes[0]).toBeGreaterThanOrEqual(20);
  });

  it('failed-terminal on a non-retryable, non-fallback-eligible failure', async () => {
    const anthropic = mockProvider('anthropic', async () => {
      throw new Error('invalid_request: bad params');
    });
    const runner = new ProviderCallRunner(makeRouter([anthropic]));
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('failed');
    if (run.outcome.kind === 'failed') {
      expect(run.outcome.failure.kind).toBe('invalid_request');
      expect(run.outcome.failure.fallbackEligible).toBe(false);
    }
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.error).toBeInstanceOf(Error);
    expect(extractProviderFailure(run.error)?.kind).toBe('invalid_request');
  });

  it('fallback-selected: auto mode moves a fallback-eligible failure to another provider', async () => {
    const anthropic = mockProvider('anthropic', async () => {
      throw new Error('529 overloaded_error');
    });
    const openai = mockProvider('openai', async () => okResult({ text: 'via fallback' }));
    const runner = new ProviderCallRunner(
      makeRouter([anthropic, openai], { maxAttemptsPerProvider: 1 }),
    );
    const run = await runner.runForResult(
      callIntent({ providerMode: 'auto', requestedProvider: undefined }),
      callOptions(),
    );
    expect(run.outcome.kind).toBe('completed');
    expect(run.result?.text).toBe('via fallback');
    expect(run.outcome.attempts).toHaveLength(2);
    expect(run.outcome.attempts.map((a) => a.provider)).toEqual(['anthropic', 'openai']);
    expect(run.outcome.attempts[1].routeReason).toContain('fallback-after-overloaded');
    // Explicitly requested model is preserved across the fallback.
    expect(run.outcome.attempts[1].model).toBe('mock-model');
  });

  it('strict mode does NOT fall back unless providerFallback is explicitly enabled', async () => {
    const anthropic = mockProvider('anthropic', async () => {
      throw new Error('529 overloaded_error');
    });
    const openai = mockProvider('openai', async () => okResult({ text: 'via fallback' }));

    const strictRunner = new ProviderCallRunner(makeRouter([anthropic, openai], { maxAttemptsPerProvider: 1 }));
    const strictRun = await strictRunner.runForResult(callIntent(), callOptions());
    expect(strictRun.outcome.kind).toBe('failed');
    expect(strictRun.outcome.attempts).toHaveLength(1);

    const optInRunner = new ProviderCallRunner(
      makeRouter([anthropic, openai], { providerFallback: true, maxAttemptsPerProvider: 1 }),
    );
    const optInRun = await optInRunner.runForResult(callIntent(), callOptions());
    expect(optInRun.outcome.kind).toBe('completed');
    expect(optInRun.outcome.attempts).toHaveLength(2);
  });

  it('pins fallback-eligible failures to the configured general fallback provider', async () => {
    const parseFailure = attachProviderFailure(new Error('invalid structured output'), {
      kind: 'output_parse',
      provider: 'anthropic',
      model: 'mock-model',
      message: 'invalid structured output',
      retryableSameProvider: false,
      fallbackEligible: true,
    });
    const anthropic = mockProvider('anthropic', async () => { throw parseFailure; });
    let openaiCalls = 0;
    const openai = mockProvider('openai', async () => {
      openaiCalls += 1;
      return okResult({ text: 'wrong fallback' });
    });
    const kimi = mockProvider('kimi', async () => okResult({ text: 'pinned fallback' }));
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai, kimi],
      { providerFallbackProvider: 'kimi', maxAttemptsPerProvider: 1 },
    ));

    const run = await runner.runForResult(callIntent(), callOptions());

    expect(run.outcome.kind).toBe('completed');
    expect(run.result?.text).toBe('pinned fallback');
    expect(run.outcome.attempts.map((attempt) => attempt.provider)).toEqual(['anthropic', 'kimi']);
    expect(run.outcome.attempts[1].routeReason).toContain('pinned-fallback:kimi');
    expect(openaiCalls).toBe(0);
  });

  it('treats output-budget exhaustion as a failed attempt and falls back', async () => {
    const anthropic = mockProvider('anthropic', async () =>
      okResult({ text: '{"candidates":[', stopReason: 'max_tokens' }),
    );
    const openai = mockProvider('openai', async () => okResult({ text: 'complete fallback' }));
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai],
      { providerFallback: true, providerFallbackProvider: 'openai' },
    ));

    const run = await runner.runForResult(callIntent(), callOptions());

    expect(run.outcome.kind).toBe('completed');
    expect(run.result?.text).toBe('complete fallback');
    expect(run.outcome.attempts).toHaveLength(2);
    expect(run.outcome.attempts[0]).toMatchObject({
      provider: 'anthropic',
      outcome: 'failed',
      failure: {
        kind: 'output_parse',
        rawStopReason: 'max_tokens',
        terminationStage: 'after_partial_output',
      },
    });
    expect(run.outcome.attempts[1].routeReason).toContain('fallback-after-output_parse');
  });

  it('does not replay output-budget exhaustion after non-idempotent tool effects', async () => {
    const anthropic = mockProvider('anthropic', async () => okResult({
      text: '{"candidates":[',
      stopReason: 'max_tokens',
      toolCalls: [{ toolName: 'report_finding', input: { id: 'f1' } }],
    }));
    let openaiCalls = 0;
    const openai = mockProvider('openai', async () => {
      openaiCalls += 1;
      return okResult();
    });
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai],
      { providerFallback: true, providerFallbackProvider: 'openai' },
    ));

    const run = await runner.runForResult(
      callIntent({ sideEffectClass: 'non-idempotent' }),
      callOptions(),
    );

    expect(run.outcome.kind).toBe('failed');
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0]).toMatchObject({
      outcome: 'failed',
      toolEffectsCommitted: true,
      failure: { kind: 'output_parse' },
    });
    expect(run.result?.text).toBe('{"candidates":[');
    expect(openaiCalls).toBe(0);
  });

  it('providerFallback recovers when the explicitly requested provider is unregistered', async () => {
    const savedKey = process.env.ANTHROPIC_API_KEY;
    delete process.env.ANTHROPIC_API_KEY;
    try {
      let openaiCalls = 0;
      const openai = mockProvider('openai', async () => {
        openaiCalls++;
        return okResult({ text: 'available fallback' });
      });
      const unavailableAnthropic = mockProvider(
        'anthropic',
        async () => {
          throw new Error('must not run');
        },
        { models: [] },
      );
      const runner = new ProviderCallRunner(
        makeRouter([unavailableAnthropic, openai], { providerFallback: true }),
      );
      const run = await runner.runForResult(
        callIntent({ requestedProvider: 'claude-direct' }),
        callOptions(),
      );

      expect(run.outcome.kind).toBe('completed');
      expect(run.result?.text).toBe('available fallback');
      expect(openaiCalls).toBe(1);
      expect(run.outcome.attempts).toHaveLength(1);
      expect(run.outcome.attempts[0].provider).toBe('openai');
      expect(run.outcome.attempts[0].routeReason).toContain('preflight-provider-fallback');
    } finally {
      if (savedKey === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = savedKey;
    }
  });

  it('never falls back after non-idempotent tool effects are committed', async () => {
    const anthropic = mockProvider('anthropic', async () =>
      okResult({
        stopReason: 'refusal',
        providerStatus: 'refusal',
        toolCalls: [{ toolName: 'report_finding', input: { id: 'f1' } }],
      }),
    );
    const openai = mockProvider('openai', async () => okResult());
    const runner = new ProviderCallRunner(
      makeRouter([anthropic, openai], { refusalFallback: true }),
    );
    const run = await runner.runForResult(
      callIntent({ sideEffectClass: 'non-idempotent' }),
      callOptions(),
    );
    expect(run.outcome.kind).toBe('refused');
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0].toolEffectsCommitted).toBe(true);
  });

  it('configured refusal fallback forwards the bounded task once and preserves the refusal', async () => {
    const anthropic = mockProvider('anthropic', async () =>
      okResult({ text: REFUSAL_BANNER, stopReason: 'refusal' }),
    );
    const openai = mockProvider('openai', async () => okResult({ text: 'answered' }));
    const runner = new ProviderCallRunner(
      makeRouter([anthropic, openai], { refusalFallback: true }),
    );
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts).toHaveLength(2);
    expect(run.outcome.attempts[0].outcome).toBe('refused');
    expect(run.outcome.attempts[0].failure?.kind).toBe('policy_refusal');
    expect(run.outcome.attempts[1].routeReason).toContain('refusal-fallback');
  });

  it('uses only the pinned refusal fallback provider', async () => {
    const anthropic = mockProvider('anthropic', async () =>
      okResult({ text: REFUSAL_BANNER, stopReason: 'refusal' }),
    );
    let openaiCalls = 0;
    const openai = mockProvider('openai', async () => {
      openaiCalls += 1;
      return okResult({ text: 'wrong fallback' });
    });
    const kimi = mockProvider('kimi', async () => okResult({ text: 'pinned fallback' }));
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai, kimi],
      { refusalFallback: true, refusalFallbackProvider: 'kimi' },
    ));
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('completed');
    expect(run.result?.text).toBe('pinned fallback');
    expect(run.outcome.attempts.map((attempt) => attempt.provider)).toEqual(['anthropic', 'kimi']);
    expect(run.outcome.attempts[1].routeReason).toContain('pinned-fallback:kimi');
    expect(openaiCalls).toBe(0);
  });

  it('does not silently substitute another provider when the pinned refusal fallback is unavailable', async () => {
    const anthropic = mockProvider('anthropic', async () =>
      okResult({ text: REFUSAL_BANNER, stopReason: 'refusal' }),
    );
    let openaiCalls = 0;
    const openai = mockProvider('openai', async () => {
      openaiCalls += 1;
      return okResult({ text: 'unrequested fallback' });
    });
    const unavailableKimi = {
      ...mockProvider('kimi', async () => okResult()),
      isAvailable: () => false,
    };
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai, unavailableKimi],
      { refusalFallback: true, refusalFallbackProvider: 'kimi' },
    ));
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('refused');
    expect(run.outcome.attempts).toHaveLength(1);
    expect(openaiCalls).toBe(0);
  });

  it('does not route to a third provider when the pinned provider is also filtered', async () => {
    const filtered = (provider: ConcreteProvider, model = 'mock-model') =>
      attachProviderFailure(new Error(`${provider} filtered`), {
        kind: 'content_filter', provider, model,
        message: `${provider} filtered`,
        retryableSameProvider: false,
        fallbackEligible: true,
      });
    const anthropic = mockProvider('anthropic', async () => { throw filtered('anthropic'); });
    const kimi = mockProvider('kimi', async () => { throw filtered('kimi'); });
    let openaiCalls = 0;
    const openai = mockProvider('openai', async () => {
      openaiCalls += 1;
      return okResult({ text: 'unrequested third provider' });
    });
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai, kimi],
      {
        refusalFallbackProvider: 'kimi',
        providerFallback: true,
        maxAttemptsPerProvider: 1,
      },
    ));
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('failed');
    expect(run.outcome.attempts.map((attempt) => attempt.provider)).toEqual(['anthropic', 'kimi']);
    expect(openaiCalls).toBe(0);
  });

  it('classifies a thrown refusal as refused and applies the same one-time fallback policy', async () => {
    const refusal = classifyProviderError(new Error(REFUSAL_BANNER), 'anthropic', 'mock-model');
    const anthropic = mockProvider('anthropic', async () => {
      throw attachProviderFailure(new Error('provider was refused'), refusal);
    });
    const openai = mockProvider('openai', async () => okResult({ text: 'recovered' }));
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai],
      { refusalFallback: true, maxAttemptsPerProvider: 1 },
    ));
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts.map((attempt) => attempt.outcome)).toEqual(['refused', 'completed']);
    expect(run.outcome.attempts[0].failure?.kind).toBe('policy_refusal');
  });

  it('does not mistake a provider-internal AbortError string for caller cancellation', async () => {
    const anthropic = mockProvider('anthropic', async () => {
      throw new Error('AbortError: aborted by caller');
    });
    const openai = mockProvider('openai', async () => okResult());
    const runner = new ProviderCallRunner(
      makeRouter([anthropic, openai], { maxAttemptsPerProvider: 3 }),
    );
    const run = await runner.runForResult(
      callIntent({ providerMode: 'auto', requestedProvider: undefined }),
      callOptions(),
    );
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts).toHaveLength(2);
    expect(run.outcome.attempts[0].failure?.kind).toBe('provider_internal');
    expect(run.outcome.attempts[1].outcome).toBe('completed');
  });

  it('treats an aborted caller signal as terminal cancellation', async () => {
    const controller = new AbortController();
    const anthropic = mockProvider('anthropic', async () => {
      controller.abort();
      throw Object.assign(new Error('transport stopped'), { name: 'AbortError' });
    });
    const openai = mockProvider('openai', async () => okResult());
    const runner = new ProviderCallRunner(
      makeRouter([anthropic, openai], { maxAttemptsPerProvider: 3 }),
    );
    const run = await runner.runForResult(
      callIntent({ providerMode: 'auto', requestedProvider: undefined }),
      callOptions({ signal: controller.signal }),
    );
    expect(run.outcome.kind).toBe('failed');
    if (run.outcome.kind === 'failed') expect(run.outcome.failure.kind).toBe('cancelled');
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0].outcome).toBe('cancelled');
  });

  it('fails clearly when no provider supports the explicitly requested model', async () => {
    const anthropic = mockProvider('anthropic', async () => okResult());
    const runner = new ProviderCallRunner(makeRouter([anthropic]));
    const run = await runner.runForResult(
      callIntent({ requestedModel: 'no-such-model', modelSource: 'explicit' }),
      callOptions({ model: 'no-such-model' }),
    );
    expect(run.outcome.kind).toBe('failed');
    if (run.outcome.kind === 'failed') {
      expect(run.outcome.failure.kind).toBe('capability_mismatch');
      expect(run.outcome.failure.message).toContain('no-such-model');
    }
    // Route selection failed before any physical attempt.
    expect(run.outcome.attempts).toHaveLength(0);
  });

  it('fails a strict provider/model mismatch instead of silently rerouting', async () => {
    const anthropic = mockProvider('anthropic', async () => okResult(), { models: ['mock-model'] });
    const openai = mockProvider('openai', async () => okResult({ text: 'rerouted' }), {
      models: ['other-model'],
    });
    const runner = new ProviderCallRunner(makeRouter([anthropic, openai]));
    const run = await runner.runForResult(
      callIntent({ requestedModel: 'other-model', modelSource: 'explicit' }),
      callOptions({ model: 'other-model' }),
    );
    expect(run.outcome.kind).toBe('failed');
    expect(run.outcome.attempts).toHaveLength(0);
    if (run.outcome.kind === 'failed') {
      expect(run.outcome.failure.kind).toBe('capability_mismatch');
      expect(run.outcome.failure.provider).toBe('anthropic');
    }
  });

  it('preserves the initially resolved model and uses the next provider role default on fallback', async () => {
    const seenModels: string[] = [];
    const anthropic: ModelProvider = {
      ...mockProvider('anthropic', async (options) => {
        seenModels.push(options.model);
        throw new Error('529 overloaded_error');
      }, { models: ['claude-resolved'] }),
      defaultModelForRole: () => 'claude-default',
    };
    const openai: ModelProvider = {
      ...mockProvider('openai', async (options) => {
        seenModels.push(options.model);
        return okResult();
      }, { models: ['gpt-default'] }),
      defaultModelForRole: () => 'gpt-default',
    };
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai],
      { maxAttemptsPerProvider: 1 },
    ));
    const run = await runner.runForResult(
      callIntent({ providerMode: 'auto', requestedProvider: undefined, requestedModel: undefined }),
      callOptions({ model: 'claude-resolved' }),
    );
    expect(run.outcome.kind).toBe('completed');
    expect(seenModels).toEqual(['claude-resolved', 'gpt-default']);
    expect(run.outcome.attempts.map((attempt) => attempt.model)).toEqual(seenModels);
  });

  it('uses fine-grained fallback models without replacing the initial adversarial model', async () => {
    const seenModels: string[] = [];
    const anthropic = mockProvider('anthropic', async (options) => {
      seenModels.push(options.model);
      throw new Error('529 overloaded_error');
    }, { models: ['claude-opus-adversarial'] });
    const openai = mockProvider('openai', async (options) => {
      seenModels.push(options.model);
      return okResult();
    }, { models: ['gpt-adversarial'] });
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai],
      { maxAttemptsPerProvider: 1 },
    ));
    const run = await runner.runForResult(
      callIntent({
        providerMode: 'auto',
        requestedProvider: undefined,
        requestedModel: 'claude-opus-adversarial',
        fallbackModels: { anthropic: 'claude-opus-adversarial', openai: 'gpt-adversarial' },
      }),
      callOptions({ model: 'claude-opus-adversarial' }),
    );
    expect(run.outcome.kind).toBe('completed');
    expect(seenModels).toEqual(['claude-opus-adversarial', 'gpt-adversarial']);
  });

  it('honors providerFallback for a strict preflight model mismatch', async () => {
    let anthropicCalls = 0;
    const anthropic = mockProvider('anthropic', async () => {
      anthropicCalls++;
      return okResult();
    }, { models: ['claude-only'] });
    const openai = mockProvider('openai', async () => okResult({ text: 'rerouted' }), {
      models: ['gpt-only'],
    });
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai],
      { providerFallback: true },
    ));
    const run = await runner.runForResult(
      callIntent({ requestedModel: 'gpt-only', modelSource: 'explicit' }),
      callOptions({ model: 'gpt-only' }),
    );
    expect(run.outcome.kind).toBe('completed');
    expect(anthropicCalls).toBe(0);
    expect(run.outcome.attempts[0].provider).toBe('openai');
    expect(run.outcome.attempts[0].routeReason).toContain('preflight-model-fallback');
  });

  it('honors providerFallback for a strict preflight capability mismatch', async () => {
    let anthropicCalls = 0;
    const anthropic = mockProvider('anthropic', async () => {
      anthropicCalls++;
      return okResult();
    });
    const openai: ModelProvider = {
      ...mockProvider('openai', async () => okResult({ text: 'tool-capable' })),
      supportsCustomTools: () => true,
    };
    const runner = new ProviderCallRunner(makeRouter(
      [anthropic, openai],
      { providerFallback: true },
    ));
    const run = await runner.runForResult(
      callIntent({ requirements: { customTools: true } }),
      callOptions(),
    );
    expect(run.outcome.kind).toBe('completed');
    expect(anthropicCalls).toBe(0);
    expect(run.outcome.attempts[0].provider).toBe('openai');
    expect(run.outcome.attempts[0].routeReason).toContain('preflight-capability-fallback');
  });

  it('fails before invocation when a required capability is unavailable', async () => {
    let calls = 0;
    const anthropic = mockProvider('anthropic', async () => {
      calls++;
      return okResult();
    });
    const runner = new ProviderCallRunner(makeRouter([anthropic]));
    const run = await runner.runForResult(
      callIntent({ requirements: { structuredOutput: true } }),
      callOptions({ outputSchema: { type: 'object' } }),
    );
    expect(run.outcome.kind).toBe('failed');
    expect(run.outcome.attempts).toHaveLength(0);
    expect(calls).toBe(0);
    if (run.outcome.kind === 'failed') {
      expect(run.outcome.failure.kind).toBe('capability_mismatch');
    }
  });

  it('auto mode selects an alternate provider that satisfies hard requirements', async () => {
    let anthropicCalls = 0;
    const anthropic = mockProvider('anthropic', async () => {
      anthropicCalls++;
      return okResult();
    });
    const openai: ModelProvider = {
      ...mockProvider('openai', async () => okResult({ text: 'structured' })),
      supportsStructuredOutput: () => true,
    };
    const runner = new ProviderCallRunner(makeRouter([anthropic, openai]));
    const run = await runner.runForResult(
      callIntent({
        providerMode: 'auto',
        requestedProvider: undefined,
        requirements: { structuredOutput: true },
      }),
      callOptions({ outputSchema: { type: 'object' } }),
    );
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts[0].provider).toBe('openai');
    expect(run.outcome.attempts[0].routeReason).toContain('auto-capability-selection');
    expect(anthropicCalls).toBe(0);
  });

  it('never falls back when a non-idempotent call THROWS after the provider was attempted', async () => {
    // Conservative gate: a fallback-eligible error thrown mid-call may come
    // after the model already executed tools — replaying the task against
    // another provider could double-apply side effects.
    let openaiCalls = 0;
    const anthropic = mockProvider('anthropic', async () => {
      throw new Error('529 overloaded_error');
    });
    const openai = mockProvider('openai', async () => {
      openaiCalls++;
      return okResult();
    });
    const runner = new ProviderCallRunner(makeRouter([anthropic, openai]));
    const run = await runner.runForResult(
      callIntent({
        providerMode: 'auto',
        requestedProvider: undefined,
        sideEffectClass: 'non-idempotent',
      }),
      callOptions(),
    );
    expect(run.outcome.kind).toBe('failed');
    if (run.outcome.kind === 'failed') {
      expect(run.outcome.failure.kind).toBe('overloaded');
    }
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0].toolEffectsCommitted).toBe(true);
    expect(openaiCalls).toBe(0);
  });

  it('a post-processing error is failed-terminal: exactly one outcome, one attempt, no re-execution', async () => {
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    let calls = 0;
    // The result's `text` getter throws when refusal detection reads it —
    // an internal post-processing failure AFTER the provider returned.
    const poisoned: ModelCallResult = {
      ...okResult(),
      get text(): string {
        throw new Error('poisoned getter');
      },
    };
    const anthropic = mockProvider('anthropic', async () => {
      calls++;
      return poisoned;
    });
    const openai = mockProvider('openai', async () => okResult());
    const runner = new ProviderCallRunner(
      makeRouter([anthropic, openai], { maxAttemptsPerProvider: 3, providerFallback: true }),
    );
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('failed');
    if (run.outcome.kind === 'failed') {
      expect(run.outcome.failure.kind).toBe('provider_internal');
      expect(run.outcome.failure.retryableSameProvider).toBe(false);
      expect(run.outcome.failure.fallbackEligible).toBe(false);
    }
    // The physical attempt DID complete; no phantom second failed attempt,
    // and no retry/fallback re-execution despite both being configured on.
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0].outcome).toBe('completed');
    expect(calls).toBe(1);
    expect(run.error?.message).toContain('poisoned getter');
    expect(extractProviderFailure(run.error)?.kind).toBe('provider_internal');
    expect(summarizeAttemptLedger(ledger).failuresByKind.provider_internal).toBe(1);
  });

  it('does not reread a poisoned toolCalls getter while failing post-processing', async () => {
    let toolCallReads = 0;
    const poisoned = {
      ...okResult(),
      get toolCalls(): ModelCallResult['toolCalls'] {
        toolCallReads++;
        throw new Error('poisoned toolCalls getter');
      },
    } as ModelCallResult;
    const anthropic = mockProvider('anthropic', async () => poisoned);
    const runner = new ProviderCallRunner(
      makeRouter([anthropic], { maxAttemptsPerProvider: 3, providerFallback: true }),
    );

    const run = await runner.runForResult(
      callIntent({ sideEffectClass: 'non-idempotent' }),
      callOptions(),
    );

    expect(run.outcome.kind).toBe('failed');
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0]).toMatchObject({
      outcome: 'completed',
      toolEffectsCommitted: true,
    });
    expect(toolCallReads).toBe(1);
    expect(extractProviderFailure(run.error)?.kind).toBe('provider_internal');
  });

  it('records requested and provider-effective effort separately', async () => {
    const anthropic: ModelProvider = {
      ...mockProvider('anthropic', async () => okResult()),
      effectiveEffort: (_model, requested) => requested === 'max' ? 'high' : requested,
    };
    const runner = new ProviderCallRunner(makeRouter([anthropic]));

    const run = await runner.runForResult(
      callIntent(),
      callOptions({ effort: 'max' }),
    );

    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts[0].requestedEffort).toBe('max');
    expect(run.outcome.attempts[0].effectiveEffort).toBe('high');
  });

  it('records effective effort as null without failing a best-effort request', async () => {
    const anthropic: ModelProvider = {
      ...mockProvider('anthropic', async () => okResult()),
      effectiveEffort: () => null,
    };
    const runner = new ProviderCallRunner(makeRouter([anthropic]));

    const run = await runner.runForResult(
      callIntent(),
      callOptions({ effort: 'low' }),
    );

    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts[0].requestedEffort).toBe('low');
    expect(run.outcome.attempts[0].effectiveEffort).toBeNull();
  });

  it('a throwing adapter classifier degrades to provider_internal instead of escaping', async () => {
    const anthropic: ModelProvider = {
      ...mockProvider('anthropic', async () => {
        throw new Error('ECONNRESET');
      }),
      classifyError: () => {
        throw new Error('classifier bug');
      },
    };
    const runner = new ProviderCallRunner(makeRouter([anthropic]));
    const run = await runner.runForResult(callIntent(), callOptions());
    expect(run.outcome.kind).toBe('failed');
    if (run.outcome.kind === 'failed') {
      expect(run.outcome.failure.kind).toBe('provider_internal');
      expect(run.outcome.failure.message).toContain('ECONNRESET');
    }
    expect(run.outcome.attempts).toHaveLength(1);
    expect(run.outcome.attempts[0].outcome).toBe('failed');
  });

  it('refusal banner in providerStatus alone ledgers the call as refused', async () => {
    // Aligned with normalizePolicyStopReason: isPolicyRefusalText on the
    // providerStatus is a refusal signal, not just on stopReason/text.
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    const anthropic = mockProvider('anthropic', async () =>
      okResult({ text: 'partial answer', stopReason: 'end_turn', providerStatus: REFUSAL_BANNER }),
    );
    const runner = new ProviderCallRunner(makeRouter([anthropic]));
    const run = await runner.runForResult(callIntent(), callOptions({ callName: 'hunter-banner' }));
    expect(run.outcome.kind).toBe('refused');
    expect(ledger.getAll().at(-1)?.outcome.kind).toBe('refused');
  });

  it('route failures are attributed to the actual failed selection, never a guessed provider', async () => {
    const savedKey = process.env.ANTHROPIC_API_KEY;
    delete process.env.ANTHROPIC_API_KEY;
    try {
      // Role override points at claude-direct, which is NOT registered
      // (no API key) — the failure must name claude-direct, not 'anthropic'.
      const anthropic = mockProvider('anthropic', async () => okResult());
      const runner = new ProviderCallRunner(
        makeRouter([anthropic], { providerOverrides: { hunter: 'claude-direct' } }),
      );
      const run = await runner.runForResult(
        callIntent({ providerMode: 'strict', requestedProvider: undefined }),
        callOptions(),
      );
      expect(run.outcome.kind).toBe('failed');
      if (run.outcome.kind === 'failed') {
        expect(run.outcome.failure.kind).toBe('capability_mismatch');
        expect(run.outcome.failure.provider).toBe('claude-direct');
      }
      expect(run.outcome.attempts).toHaveLength(0);
    } finally {
      if (savedKey === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = savedKey;
    }
  });

  it('records attempt costUsd in the ledger for in-band attempts', async () => {
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    const anthropic = mockProvider('anthropic', async () => okResult({ costUsd: 0.42 }));
    const runner = new ProviderCallRunner(makeRouter([anthropic]));
    await runner.run(callIntent(), callOptions({ callName: 'hunter-cost' }));
    expect(ledger.getAll().at(-1)?.outcome.attempts[0].costUsd).toBe(0.42);
  });
});

// ─── Attempt ledger (roadmap §2.2) ──────────────────────────────────────────

describe('attempt ledger', () => {
  it('records every logical call with exactly one terminal outcome and all attempts', async () => {
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    expect(getAttemptLedger()).toBe(ledger);

    let flakyCalls = 0;
    const anthropic = mockProvider('anthropic', async () => {
      flakyCalls++;
      if (flakyCalls === 1) return okResult();
      if (flakyCalls === 2) throw new Error('invalid_request: bad');
      return okResult({ stopReason: 'refusal', providerStatus: 'refusal' });
    });
    const router = makeRouter([anthropic]);
    const runner = new ProviderCallRunner(router);

    const first = await runner.run(callIntent(), callOptions({ callName: 'hunter-a' }));
    const second = await runner.run(callIntent(), callOptions({ callName: 'hunter-b' }));
    const third = await runner.run(callIntent(), callOptions({ callName: 'hunter-c' }));

    expect(first.kind).toBe('completed');
    expect(second.kind).toBe('failed');
    expect(third.kind).toBe('refused');

    const records = ledger.getAll();
    expect(records).toHaveLength(3);
    expect(new Set(records.map((r) => r.callId)).size).toBe(3);
    for (const record of records) {
      expect(['completed', 'refused', 'failed']).toContain(record.outcome.kind);
      expect(record.outcome.attempts.length).toBeGreaterThanOrEqual(1);
      for (const attempt of record.outcome.attempts) {
        expect(attempt.attemptId).toContain(record.callId);
        expect(typeof attempt.startedAt).toBe('string');
        expect(typeof attempt.durationMs).toBe('number');
        expect(typeof attempt.toolEffectsCommitted).toBe('boolean');
        expect(attempt.routeReason.length).toBeGreaterThan(0);
      }
    }
    expect(records.map((r) => r.callName)).toEqual(['hunter-a', 'hunter-b', 'hunter-c']);
    expect(records.map((r) => r.outcome.kind)).toEqual(['completed', 'failed', 'refused']);
    const summary = summarizeAttemptLedger(ledger, router.getConfig());
    expect(summary.routingPolicy).toMatchObject({
      defaultProvider: 'anthropic',
      refusalFallback: false,
      refusalFallbackProvider: null,
    });
    expect(summary.logicalCalls[0].attempts[0]).toMatchObject({
      routeReason: 'explicit-provider',
      durationMs: expect.any(Number),
    });
    expect(summary.logicalCalls[1].attempts[0]).toMatchObject({
      failureKind: 'invalid_request',
      durationMs: expect.any(Number),
    });
  });

  it('clearAttemptLedger detaches the ledger; runs without one do not throw', async () => {
    clearAttemptLedger();
    expect(getAttemptLedger()).toBeNull();
    const anthropic = mockProvider('anthropic', async () => okResult());
    const runner = new ProviderCallRunner(makeRouter([anthropic]));
    const run = await runner.run(callIntent(), callOptions());
    expect(run.kind).toBe('completed');
  });
});
