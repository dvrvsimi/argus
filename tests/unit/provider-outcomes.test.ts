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
} from '../../src/providers/attempt-ledger.js';
import {
  attachProviderFailure,
  classifyProviderError,
  extractProviderFailure,
  redactDiagnostics,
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
  const router = new ModelRouter({ defaultProvider: 'anthropic', ...config });
  for (const provider of providers) router.register(provider);
  return router;
}

afterEach(() => {
  clearAttemptLedger();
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
    const runner = new ProviderCallRunner(makeRouter([anthropic, openai]));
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
      if (calls === 1) throw new Error('429 rate limit exceeded');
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
    const runner = new ProviderCallRunner(makeRouter([anthropic, openai]));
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

    const strictRunner = new ProviderCallRunner(makeRouter([anthropic, openai]));
    const strictRun = await strictRunner.runForResult(callIntent(), callOptions());
    expect(strictRun.outcome.kind).toBe('failed');
    expect(strictRun.outcome.attempts).toHaveLength(1);

    const optInRunner = new ProviderCallRunner(
      makeRouter([anthropic, openai], { providerFallback: true }),
    );
    const optInRun = await optInRunner.runForResult(callIntent(), callOptions());
    expect(optInRun.outcome.kind).toBe('completed');
    expect(optInRun.outcome.attempts).toHaveLength(2);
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

  it('cancelled attempts are never retried or replayed elsewhere', async () => {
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
    expect(run.outcome.kind).toBe('failed');
    if (run.outcome.kind === 'failed') {
      expect(run.outcome.failure.kind).toBe('cancelled');
    }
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

  it('preserves the intentional model-based reroute to a supporting provider', async () => {
    const anthropic = mockProvider('anthropic', async () => okResult(), { models: ['mock-model'] });
    const openai = mockProvider('openai', async () => okResult({ text: 'rerouted' }), {
      models: ['other-model'],
    });
    const runner = new ProviderCallRunner(makeRouter([anthropic, openai]));
    const run = await runner.runForResult(
      callIntent({ requestedModel: 'other-model', modelSource: 'explicit' }),
      callOptions({ model: 'other-model' }),
    );
    expect(run.outcome.kind).toBe('completed');
    expect(run.outcome.attempts[0].provider).toBe('openai');
    expect(run.outcome.attempts[0].routeReason).toBe('model-reroute');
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
        callIntent({ providerMode: 'auto', requestedProvider: undefined }),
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
