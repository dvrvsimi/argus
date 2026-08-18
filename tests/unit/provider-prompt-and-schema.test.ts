import { describe, expect, it } from 'vitest';

import { ClaudeDirectProvider } from '../../src/providers/claude-direct.js';
import { OpenAIProvider } from '../../src/providers/openai.js';
import {
  normalizeSchemaForCodex,
  salvageCodexStructuredOutput,
  salvageCodexStructuredOutputFromJsonl,
  shouldTerminateCodexForIdle,
} from '../../src/providers/codex.js';
import { joinCacheableUserPrompt } from '../../src/providers/prompt-utils.js';
import { extractProviderFailure } from '../../src/providers/outcomes.js';
import { normalizeJsonSchemaForOpenAI } from '../../src/providers/transport-helpers.js';

describe('provider prompt contracts', () => {
  it('disables hidden OpenAI SDK retries so the runner owns every physical attempt', async () => {
    const previousKey = process.env.OPENAI_API_KEY;
    process.env.OPENAI_API_KEY = 'test-key';
    try {
      const provider = new OpenAIProvider() as any;
      const client = await provider.getClient();
      expect(client.maxRetries).toBe(0);
    } finally {
      if (previousKey === undefined) delete process.env.OPENAI_API_KEY;
      else process.env.OPENAI_API_KEY = previousKey;
    }
  });

  it('marks a rejecting Claude Direct tool handler as possibly committed', async () => {
    const previousKey = process.env.ANTHROPIC_API_KEY;
    process.env.ANTHROPIC_API_KEY = 'test-key';
    try {
      const provider = new ClaudeDirectProvider() as any;
      provider.client = {
        messages: {
          create: async () => ({
            content: [{
              type: 'tool_use',
              id: 'tool-1',
              name: 'commit',
              input: {},
            }],
            stop_reason: 'tool_use',
            usage: { input_tokens: 1, output_tokens: 1 },
          }),
        },
      };

      const error = await provider.call({
        prompt: 'x',
        systemPrompt: 'system',
        model: 'claude-sonnet-4-6',
        callName: 'direct_tool_effect_unit',
        maxTurns: 1,
        tools: [{
          name: 'commit',
          description: 'commit state',
          inputSchema: { type: 'object' },
          effect: 'non-idempotent',
          handler: async () => {
            throw new Error('handler rejected after commit');
          },
        }],
      }).then(
        () => undefined,
        (caught: unknown) => caught,
      );

      expect(error).toBeInstanceOf(Error);
      expect((error as { toolEffectsCommitted?: boolean }).toolEffectsCommitted).toBe(true);
      expect(extractProviderFailure(error)?.kind).toBe('provider_internal');
    } finally {
      if (previousKey === undefined) delete process.env.ANTHROPIC_API_KEY;
      else process.env.ANTHROPIC_API_KEY = previousKey;
    }
  });

  it('joins cacheable prefix and prompt tail consistently', () => {
    expect(joinCacheableUserPrompt({
      cacheableUserPrefix: 'stable prefix',
      prompt: 'variable tail',
    })).toBe('stable prefix\n\nvariable tail');

    expect(joinCacheableUserPrompt({
      prompt: 'tail only',
    })).toBe('tail only');
  });

  it('preserves the cacheable prefix in OpenAI Responses calls', async () => {
    const seenBodies: Array<Record<string, unknown>> = [];
    const provider = new OpenAIProvider() as any;
    provider.getClient = async () => ({
      responses: {
        create: async (body: Record<string, unknown>) => {
          seenBodies.push(body);
          return {
            id: 'resp-1',
            output_text: 'ok',
            output: [],
            usage: { input_tokens: 10, output_tokens: 2 },
            status: 'completed',
          };
        },
      },
    });

    await provider.call({
      prompt: 'variable tail',
      cacheableUserPrefix: 'stable prefix',
      systemPrompt: 'system',
      model: 'gpt-5',
      callName: 'unit_test',
    });

    expect((seenBodies[0].input as Array<{ content: string }>)[0].content).toBe(
      'stable prefix\n\nvariable tail',
    );
  });

  it('preserves the cacheable prefix in OpenAI Chat calls', async () => {
    const prevMode = process.env.ARGUS_OPENAI_API_MODE;
    process.env.ARGUS_OPENAI_API_MODE = 'chat';
    try {
      const seenBodies: Array<Record<string, unknown>> = [];
      const provider = new OpenAIProvider() as any;
      provider.getClient = async () => ({
        chat: {
          completions: {
            create: async (body: Record<string, unknown>) => {
              seenBodies.push(body);
              return {
                id: 'chat-1',
                choices: [{
                  index: 0,
                  message: { role: 'assistant', content: 'ok' },
                  finish_reason: 'stop',
                }],
                usage: { prompt_tokens: 7, completion_tokens: 1, total_tokens: 8 },
              };
            },
          },
        },
      });

      await provider.call({
        prompt: 'variable tail',
        cacheableUserPrefix: 'stable prefix',
        systemPrompt: 'system',
        model: 'gpt-5',
        callName: 'unit_test',
      });

      const messages = seenBodies[0].messages as Array<{ role: string; content: string }>;
      expect(messages[1].content).toBe('stable prefix\n\nvariable tail');
    } finally {
      if (prevMode === undefined) delete process.env.ARGUS_OPENAI_API_MODE;
      else process.env.ARGUS_OPENAI_API_MODE = prevMode;
    }
  });
});

describe('Codex schema normalization', () => {
  it('makes nested object schemas strict for Codex structured output', () => {
    const normalized = normalizeSchemaForCodex({
      type: 'object',
      properties: {
        optionalText: { type: 'string' },
        nested: {
          type: 'object',
          properties: {
            requiredLeaf: { type: 'string' },
            optionalLeaf: { type: 'number' },
          },
          required: ['requiredLeaf'],
        },
      },
      required: ['nested'],
    });

    expect(normalized.required).toEqual(['optionalText', 'nested']);
    expect((normalized.properties as Record<string, unknown>).optionalText).toBeDefined();
    expect(
      ((normalized.properties as Record<string, unknown>).nested as Record<string, unknown>).required,
    ).toEqual(['requiredLeaf', 'optionalLeaf']);
  });
});

describe('strict provider schema normalization', () => {
  it('makes optional properties required-but-nullable for OpenAI strict mode', () => {
    const normalized = normalizeJsonSchemaForOpenAI({
      type: 'object',
      properties: {
        requiredText: { type: 'string' },
        optionalText: { type: 'string' },
        nested: {
          type: 'object',
          properties: {
            optionalLeaf: { type: 'number' },
          },
        },
      },
      required: ['requiredText'],
    });

    expect(normalized.required).toEqual(['requiredText', 'optionalText', 'nested']);
    const props = normalized.properties as Record<string, Record<string, unknown>>;
    expect(props.optionalText.type).toEqual(['string', 'null']);
    const nested = props.nested;
    expect(nested.type).toEqual(['object', 'null']);
    expect((nested.properties as Record<string, Record<string, unknown>>).optionalLeaf.type).toEqual(['number', 'null']);
  });

  it('does not retry OpenAI structured output calls without schema on schema failures', async () => {
    const provider = new OpenAIProvider() as any;
    let calls = 0;
    provider.getClient = async () => ({
      responses: {
        create: async () => {
          calls += 1;
          throw new Error('invalid_json_schema');
        },
      },
    });

    await expect(provider.call({
      prompt: 'x',
      systemPrompt: 'system',
      model: 'gpt-5',
      callName: 'schema_failure_unit',
      outputSchema: {
        type: 'object',
        properties: { findings: { type: 'array', items: { type: 'object' } } },
        required: ['findings'],
      },
    })).rejects.toThrow(/refusing schema-less retry/);
    expect(calls).toBe(1);
  });

  it('never replays a Responses tool turn through Chat Completions', async () => {
    const previousMode = process.env.ARGUS_OPENAI_API_MODE;
    delete process.env.ARGUS_OPENAI_API_MODE;
    try {
      const provider = new OpenAIProvider() as any;
      let responseCalls = 0;
      let chatCalls = 0;
      provider.getClient = async () => ({
        responses: {
          create: async () => {
            responseCalls++;
            if (responseCalls === 1) {
              return {
                id: 'resp-tool',
                output: [{
                  type: 'function_call',
                  call_id: 'call-1',
                  name: 'remember',
                  arguments: '{}',
                }],
                usage: { input_tokens: 1, output_tokens: 1 },
                status: 'completed',
              };
            }
            throw new Error('unsupported_parameter');
          },
        },
        chat: {
          completions: {
            create: async () => {
              chatCalls++;
              throw new Error('chat must not execute');
            },
          },
        },
      });

      const error = await provider.call({
        prompt: 'x',
        systemPrompt: 'system',
        model: 'gpt-5',
        callName: 'tool_replay_unit',
        maxTurns: 2,
        tools: [{
          name: 'remember',
          description: 'record one value',
          inputSchema: { type: 'object' },
          handler: async () => ({ content: [{ type: 'text', text: 'ok' }] }),
        }],
      }).then(
        () => undefined,
        (caught: unknown) => caught,
      );
      expect(error).toBeInstanceOf(Error);
      expect((error as Error).message).toContain('unsupported_parameter');
      expect((error as { toolEffectsCommitted?: boolean }).toolEffectsCommitted).toBe(true);
      expect(responseCalls).toBe(2);
      expect(chatCalls).toBe(0);
    } finally {
      if (previousMode === undefined) delete process.env.ARGUS_OPENAI_API_MODE;
      else process.env.ARGUS_OPENAI_API_MODE = previousMode;
    }
  });
});

describe('Codex idle timeout handling', () => {
  it('only terminates truly idle startup attempts, not progressed silent attempts', () => {
    const nowMs = 1_000_000;
    const idleTimeoutMs = 180_000;

    expect(shouldTerminateCodexForIdle({
      lastActivityMs: nowMs - idleTimeoutMs - 1,
      progressEvents: 0,
      startedItems: 0,
      completedItems: 0,
    }, idleTimeoutMs, nowMs)).toBe(true);

    expect(shouldTerminateCodexForIdle({
      lastActivityMs: nowMs - idleTimeoutMs - 1,
      progressEvents: 126,
      startedItems: 62,
      completedItems: 62,
    }, idleTimeoutMs, nowMs)).toBe(false);

    expect(shouldTerminateCodexForIdle({
      lastActivityMs: nowMs - idleTimeoutMs - 1,
      progressEvents: 126,
      startedItems: 62,
      completedItems: 62,
    }, 0, nowMs)).toBe(false);
  });
});

describe('Codex nonzero output salvage', () => {
  const hunterSchema = {
    type: 'object',
    properties: {
      findings: {
        type: 'array',
        items: { type: 'object' },
      },
      candidates: {
        type: 'array',
        items: { type: 'object' },
      },
    },
    required: ['findings', 'candidates'],
    additionalProperties: false,
  };

  it('keeps schema-valid final output from a later nonzero Codex exit', () => {
    const salvaged = salvageCodexStructuredOutput(
      '{"findings":[],"candidates":[]}',
      hunterSchema,
    );

    expect(salvaged).toEqual({
      rawText: '{"findings":[],"candidates":[]}',
      parsedJson: { findings: [], candidates: [] },
    });
  });

  it('rejects nonzero final output that does not satisfy the schema', () => {
    expect(salvageCodexStructuredOutput(
      '{"findings":[]}',
      hunterSchema,
    )).toBeNull();
  });

  it('does not salvage earlier agent messages from a refused Codex JSONL turn', () => {
    const stdout = [
      '{"type":"thread.started","thread_id":"t"}',
      '{"type":"turn.started"}',
      '{"type":"item.completed","item":{"id":"item_0","type":"agent_message","text":"{\\"findings\\":[],\\"candidates\\":[]}"}}',
      '{"type":"error","message":"This content was flagged for possible cybersecurity risk."}',
      '{"type":"turn.failed","error":{"message":"This content was flagged for possible cybersecurity risk."}}',
    ].join('\n');

    expect(salvageCodexStructuredOutputFromJsonl(stdout, hunterSchema)).toBeNull();
  });
});
