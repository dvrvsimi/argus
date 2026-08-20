import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// Offline tests for the provider adapters' degenerate-termination handling:
// a call that ends without success (SDK error subtype, non-completed terminal
// status, or a genuinely empty terminal response) must surface as a typed
// ProviderFailure instead of an empty "completed" lane.

import { AnthropicProvider } from '../../src/providers/anthropic.js';
import { ClaudeDirectProvider } from '../../src/providers/claude-direct.js';
import { OpenAIProvider } from '../../src/providers/openai.js';
import { extractProviderFailure } from '../../src/providers/outcomes.js';
import type { ModelCallOptions } from '../../src/providers/types.js';

// ─── SDK mocks ────────────────────────────────────────────────────────────────
// The Agent SDK module is imported statically by anthropic.ts; the mock must
// define every named export the module imports.

function resultMessage(message: Record<string, unknown>): Record<string, unknown> {
  return { type: 'result', ...message };
}

const queryMock = vi.fn<(params: unknown) => unknown>((_params: unknown) => {
  throw new Error('query mock not configured');
});

vi.mock('@anthropic-ai/claude-agent-sdk', () => ({
  AbortError: class AbortError extends Error {},
  createSdkMcpServer: vi.fn(),
  query: (params: unknown) => queryMock(params),
  tool: vi.fn(),
}));

vi.mock('@anthropic-ai/sdk', () => {
  class APIError extends Error {}
  class RateLimitError extends APIError {}
  class AuthenticationError extends APIError {}
  const createMock = vi.fn();
  class FakeAnthropic {
    static APIError = APIError;
    static RateLimitError = RateLimitError;
    static AuthenticationError = AuthenticationError;
    messages = { create: createMock };
  }
  return { default: FakeAnthropic, __createMock: createMock };
});

const responsesCreateMock = vi.fn();
const chatCreateMock = vi.fn();
vi.mock('openai', () => {
  class FakeOpenAI {
    responses = { create: responsesCreateMock };
    chat = { completions: { create: chatCreateMock } };
  }
  return { default: FakeOpenAI };
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

function callOptions(overrides: Partial<ModelCallOptions> = {}): ModelCallOptions {
  return {
    prompt: 'synthetic probe',
    systemPrompt: 'synthetic system prompt',
    model: 'synthetic-model',
    callName: 'terminal_failure_test',
    ...overrides,
  };
}

function asyncQueryOf(messages: Array<Record<string, unknown>>) {
  return {
    [Symbol.asyncIterator]() {
      let i = 0;
      return {
        next: async (): Promise<IteratorResult<unknown>> =>
          i < messages.length
            ? { value: messages[i++], done: false }
            : { value: undefined, done: true },
      };
    },
  };
}

async function expectFailureKind(promise: Promise<unknown>, kind: string): Promise<void> {
  try {
    await promise;
  } catch (err) {
    const failure = extractProviderFailure(err);
    expect(failure, `expected a typed ProviderFailure, got: ${String(err)}`).not.toBeNull();
    expect(failure!.kind).toBe(kind);
    return;
  }
  throw new Error(`expected call to reject with a ${kind} failure, but it resolved`);
}

// ─── anthropic (Agent SDK transport) ──────────────────────────────────────────

describe('AnthropicProvider error terminations', () => {
  beforeEach(() => {
    queryMock.mockReset();
  });

  it.each([
    'error_max_turns',
    'error_during_execution',
    'error_max_budget_usd',
  ])('treats result subtype %s as provider_internal, not an empty success', async (subtype) => {
    queryMock.mockReturnValue(
      asyncQueryOf([
        resultMessage({
          subtype,
          total_cost_usd: 0,
          num_turns: 1,
          stop_reason: null,
          usage: { input_tokens: 1, output_tokens: 1 },
        }),
      ]),
    );
    const provider = new AnthropicProvider();
    await expectFailureKind(
      provider.call(callOptions({ model: 'claude-sonnet-4-6' })),
      'provider_internal',
    );
  });

  it('still resolves a successful result message normally', async () => {
    queryMock.mockReturnValue(
      asyncQueryOf([
        resultMessage({
          subtype: 'success',
          result: 'synthetic answer',
          total_cost_usd: 0,
          num_turns: 1,
          stop_reason: 'end_turn',
          usage: { input_tokens: 1, output_tokens: 1 },
        }),
      ]),
    );
    const provider = new AnthropicProvider();
    const result = await provider.call(callOptions({ model: 'claude-sonnet-4-6' }));
    expect(result.text).toBe('synthetic answer');
  });

  it('treats a successful-but-empty terminal response as provider_internal', async () => {
    queryMock.mockReturnValue(
      asyncQueryOf([
        resultMessage({
          subtype: 'success',
          total_cost_usd: 0,
          num_turns: 1,
          stop_reason: 'end_turn',
          usage: { input_tokens: 1, output_tokens: 0 },
        }),
      ]),
    );
    const provider = new AnthropicProvider();
    await expectFailureKind(
      provider.call(callOptions({ model: 'claude-sonnet-4-6' })),
      'provider_internal',
    );
  });

  it('does not flag a max_tokens terminal response as provider_internal', async () => {
    queryMock.mockReturnValue(
      asyncQueryOf([
        resultMessage({
          subtype: 'success',
          total_cost_usd: 0,
          num_turns: 1,
          stop_reason: 'max_tokens',
          usage: { input_tokens: 1, output_tokens: 1 },
        }),
      ]),
    );
    const provider = new AnthropicProvider();
    const result = await provider.call(callOptions({ model: 'claude-sonnet-4-6' }));
    expect(result.stopReason).toBe('max_tokens');
  });
});

// ─── claude-direct (Messages API transport) ───────────────────────────────────

describe('ClaudeDirectProvider empty terminal responses', () => {
  let anthropicSdk: { __createMock: ReturnType<typeof vi.fn> };
  let previousAnthropicApiKey: string | undefined;

  beforeEach(async () => {
    anthropicSdk = (await import('@anthropic-ai/sdk')) as unknown as {
      __createMock: ReturnType<typeof vi.fn>;
    };
    anthropicSdk.__createMock.mockReset();
    previousAnthropicApiKey = process.env.ANTHROPIC_API_KEY;
    process.env.ANTHROPIC_API_KEY = 'synthetic-key';
  });

  afterEach(() => {
    if (previousAnthropicApiKey === undefined) delete process.env.ANTHROPIC_API_KEY;
    else process.env.ANTHROPIC_API_KEY = previousAnthropicApiKey;
  });

  it('treats an empty terminal response as provider_internal', async () => {
    anthropicSdk.__createMock.mockResolvedValue({
      content: [],
      stop_reason: 'end_turn',
      usage: { input_tokens: 1, output_tokens: 1 },
    });
    const provider = new ClaudeDirectProvider();
    await expectFailureKind(
      provider.call(callOptions({ model: 'claude-sonnet-4-6' })),
      'provider_internal',
    );
  });

  it('does not flag a max_tokens truncation as provider_internal', async () => {
    anthropicSdk.__createMock.mockResolvedValue({
      content: [],
      stop_reason: 'max_tokens',
      usage: { input_tokens: 1, output_tokens: 10 },
    });
    const provider = new ClaudeDirectProvider();
    const result = await provider.call(callOptions({ model: 'claude-sonnet-4-6' }));
    expect(result.stopReason).toBe('max_tokens');
  });

  it('classifies an exhausted 429 quota as terminal quota_exhausted', () => {
    const provider = new ClaudeDirectProvider();
    expect(provider.classifyError?.({
      status: 429,
      type: 'insufficient_quota',
      message: 'usage limit reached',
    }, 'claude-sonnet-4-6')).toMatchObject({
      kind: 'quota_exhausted',
      retryableSameProvider: false,
    });
  });
});

// ─── openai (Responses / Chat Completions transports) ─────────────────────────

describe('OpenAIProvider terminal statuses', () => {
  let previousOpenAiApiKey: string | undefined;
  let previousOpenAiApiMode: string | undefined;

  beforeEach(() => {
    responsesCreateMock.mockReset();
    chatCreateMock.mockReset();
    previousOpenAiApiKey = process.env.OPENAI_API_KEY;
    previousOpenAiApiMode = process.env.ARGUS_OPENAI_API_MODE;
    process.env.OPENAI_API_KEY = 'synthetic-key';
    delete process.env.ARGUS_OPENAI_API_MODE;
  });

  afterEach(() => {
    if (previousOpenAiApiKey === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = previousOpenAiApiKey;
    if (previousOpenAiApiMode === undefined) delete process.env.ARGUS_OPENAI_API_MODE;
    else process.env.ARGUS_OPENAI_API_MODE = previousOpenAiApiMode;
  });

  it("treats Responses status 'failed' as provider_internal", async () => {
    responsesCreateMock.mockResolvedValue({
      id: 'r1',
      status: 'failed',
      error: { message: 'synthetic internal error' },
      output: [],
      usage: { input_tokens: 1, output_tokens: 1 },
    });
    const provider = new OpenAIProvider();
    await expectFailureKind(
      provider.call(callOptions({ model: 'gpt-5' })),
      'provider_internal',
    );
  });

  it("treats Responses status 'cancelled' as cancelled", async () => {
    responsesCreateMock.mockResolvedValue({
      id: 'r1',
      status: 'cancelled',
      output: [],
      usage: { input_tokens: 1, output_tokens: 1 },
    });
    const provider = new OpenAIProvider();
    await expectFailureKind(provider.call(callOptions({ model: 'gpt-5' })), 'cancelled');
  });

  it('treats a completed-but-empty Responses reply as provider_internal', async () => {
    responsesCreateMock.mockResolvedValue({
      id: 'r1',
      status: 'completed',
      incomplete_details: null,
      output: [],
      usage: { input_tokens: 1, output_tokens: 1 },
    });
    const provider = new OpenAIProvider();
    await expectFailureKind(
      provider.call(callOptions({ model: 'gpt-5' })),
      'provider_internal',
    );
  });

  it('does not flag a max_output_tokens truncation as provider_internal', async () => {
    responsesCreateMock.mockResolvedValue({
      id: 'r1',
      status: 'incomplete',
      incomplete_details: { reason: 'max_output_tokens' },
      output: [],
      usage: { input_tokens: 1, output_tokens: 10 },
    });
    const provider = new OpenAIProvider();
    const result = await provider.call(callOptions({ model: 'gpt-5' }));
    expect(result.stopReason).toBe('max_output_tokens');
  });

  it('treats an empty Chat Completions terminal reply as provider_internal', async () => {
    process.env.ARGUS_OPENAI_API_MODE = 'chat';
    chatCreateMock.mockResolvedValue({
      id: 'c1',
      choices: [
        {
          index: 0,
          message: { role: 'assistant', content: null },
          finish_reason: 'stop',
        },
      ],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
    });
    const provider = new OpenAIProvider();
    await expectFailureKind(
      provider.call(callOptions({ model: 'gpt-5' })),
      'provider_internal',
    );
  });
});
