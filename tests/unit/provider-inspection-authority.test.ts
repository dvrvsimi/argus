import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { OpenAIProvider } from '../../src/providers/openai.js';
import { ClaudeDirectProvider } from '../../src/providers/claude-direct.js';
import { KimiProvider } from '../../src/providers/kimi.js';
import { AnthropicProvider } from '../../src/providers/anthropic.js';
import { getInspectionSession } from '../../src/inspection/inspection-session.js';
import { inspectionToolsForCall } from '../../src/providers/transport-helpers.js';
import type { ModelCallOptions, ModelProvider } from '../../src/providers/types.js';

const sdk = vi.hoisted(() => ({ query: vi.fn() }));
vi.mock('@anthropic-ai/claude-agent-sdk', () => ({
  AbortError: class extends Error {}, query: (options: unknown) => sdk.query(options),
  createSdkMcpServer: (options: unknown) => options,
  tool: (name: string, description: string, schema: unknown, handler: unknown) => ({ name, description, schema, handler }),
}));
const disposable: string[] = [];
afterEach(async () => {
  for (const root of disposable.splice(0)) await rm(root, { recursive: true, force: true });
  vi.unstubAllEnvs(); vi.clearAllMocks();
});
async function rootFixture() {
  const root = await mkdtemp(join(tmpdir(), 'argus-authority-test-')); disposable.push(root);
  await writeFile(join(root, 'Source.sol'), 'contract FreshSyntheticSource {}\n');
  return root;
}
function options(root: string): ModelCallOptions {
  return { model: 'gpt-5', prompt: 'synthetic', systemPrompt: 'synthetic', callName: 'synthetic-authority', cwd: root, maxTurns: 2 };
}

describe('explicit provider inspection authority', () => {
  it.each(['openai', 'claude-direct', 'kimi'] as const)('%s preserves broker tool-result iteration and disables implicit files in source-only mode', async (name) => {
    const root = await rootFixture();
    const session = getInspectionSession(root);
    for (const brokered of [false, true]) {
      const requests: Record<string, unknown>[] = [];
      const create = vi.fn(async (request: Record<string, unknown>) => {
        requests.push(request);
        const tools = request.tools as Array<{ name?: string; function?: { name: string } }> | undefined;
        expect(tools?.some((tool) => (tool.name ?? tool.function?.name) === 'Read') ?? false).toBe(brokered);
        const read = brokered && requests.length === 1;
        if (name === 'openai') return { id: `synthetic-${requests.length}`, status: 'completed', output: read
          ? [{ type: 'function_call', name: 'Read', call_id: 'read-1', arguments: JSON.stringify({ file_path: 'Source.sol' }) }]
          : [{ type: 'message', content: [{ type: 'output_text', text: 'complete' }] }], usage: { input_tokens: 1, output_tokens: 1 } };
        if (name === 'claude-direct') return { content: read
          ? [{ type: 'tool_use', name: 'Read', id: 'read-1', input: { file_path: 'Source.sol' } }]
          : [{ type: 'text', text: 'complete' }], stop_reason: read ? 'tool_use' : 'end_turn', usage: { input_tokens: 1, output_tokens: 1 } };
        return { id: `synthetic-${requests.length}`, choices: [{ finish_reason: read ? 'tool_calls' : 'stop', message: read
          ? { content: '', tool_calls: [{ id: 'read-1', type: 'function', function: { name: 'Read', arguments: JSON.stringify({ file_path: 'Source.sol' }) } }] }
          : { content: 'complete' } }], usage: { prompt_tokens: 1, completion_tokens: 1 } };
      });
      let provider: ModelProvider;
      if (name === 'openai') {
        const value = new OpenAIProvider();
        (value as unknown as { clientPromise: Promise<unknown> }).clientPromise = Promise.resolve({ responses: { create } }); provider = value;
      } else if (name === 'claude-direct') {
        vi.stubEnv('ANTHROPIC_API_KEY', 'synthetic-key');
        const value = new ClaudeDirectProvider(); (value as unknown as { client: unknown }).client = { messages: { create } }; provider = value;
      } else provider = new KimiProvider({
        loadConfig: () => ({ surface: 'kimi-code', apiKey: 'synthetic-key', baseUrl: 'https://api.kimi.com/coding/v1', model: 'k3', streaming: false,
          maxCompletionTokens: 100, idleTimeoutMs: 1000, absoluteTimeoutMs: 5000, toolResultMaxBytes: 1000, historyWarningBytes: 10000 }),
        createClient: () => ({ chat: { completions: { create } } }),
      });
      const result = await provider.call({ ...options(root), model: name === 'kimi' ? 'k3' : name === 'claude-direct' ? 'claude-sonnet-4-6' : 'gpt-5',
        inspection: brokered ? { mode: 'brokered', session } : { mode: 'supplied-source-only' } });
      expect(result.text).toContain('complete');
      expect(create).toHaveBeenCalledTimes(brokered ? 2 : 1);
      if (brokered) expect(JSON.stringify(requests[1])).toContain('FreshSyntheticSource');
    }
  });

  it.each([false, true])('Agent SDK uses no native file tools with explicit authority (brokered=%s)', async (brokered) => {
    const root = await rootFixture();
    const session = getInspectionSession(root);
    sdk.query.mockImplementation((request: { options: { tools: string[]; settingSources: string[]; mcpServers?: Record<string, { tools: Array<{ name: string; handler: (args: unknown) => Promise<unknown> }> }> } }) => ({
      async *[Symbol.asyncIterator]() {
        expect(request.options.tools).toEqual([]);
        expect(request.options.settingSources).toEqual([]);
        if (brokered) {
          const read = request.options.mcpServers!.argus_scope.tools.find((tool) => tool.name === 'Read')!;
          const result = await read.handler({ file_path: 'Source.sol' });
          expect(JSON.stringify(result)).toContain('FreshSyntheticSource');
        } else expect(request.options.mcpServers).toBeUndefined();
        yield { type: 'result', subtype: 'success', result: 'complete', num_turns: 1, total_cost_usd: 0, stop_reason: 'end_turn', usage: { input_tokens: 1, output_tokens: 1 } };
      },
    }));
    const result = await new AnthropicProvider().call({ ...options(root), model: 'claude-sonnet-4-6',
      inspection: brokered ? { mode: 'brokered', session } : { mode: 'supplied-source-only' } });
    expect(result.text).toBe('complete');
  });

  it('rejects fabricated broker authority and allows source-only calls without filesystem setup', async () => {
    const root = await rootFixture();
    const session = getInspectionSession(root);
    expect(() => inspectionToolsForCall({ ...options(root), inspection: { mode: 'brokered', session: { ...session } } })).toThrow('session');
    expect(inspectionToolsForCall({ ...options('/nonexistent-synthetic-root'), inspection: { mode: 'supplied-source-only' } })).toEqual([]);
  });

  it('Agent SDK schemas preserve cursor and hash-bound byte-range recovery arguments', async () => {
    const root = await rootFixture();
    const session = getInspectionSession(root);
    await writeFile(join(root, 'Source.sol'), 'hit hit hit');
    sdk.query.mockImplementation((request: { options: { mcpServers: Record<string, { tools: Array<{ name: string; schema: z.ZodRawShape; handler: (args: unknown) => Promise<{ content: Array<{ text: string }> }> }> }> } }) => ({
      async *[Symbol.asyncIterator]() {
        const tools = request.options.mcpServers.argus_scope.tools;
        const read = tools.find((tool) => tool.name === 'Read')!;
        const grep = tools.find((tool) => tool.name === 'Grep')!;
        const glob = tools.find((tool) => tool.name === 'Glob')!;
        const parsed = z.object(read.schema).parse({ file_path: 'Source.sol', byte_offset: 4, max_bytes: 3 });
        expect(parsed).toMatchObject({ byte_offset: 4, max_bytes: 3 });
        const page = await read.handler(parsed);
        expect(page.content[0].text).toContain('hit');
        expect(page.content[0].text).toContain('"startByte":4');
        const search = { pattern: 'hit', path: 'Source.sol', head_limit: 1, output_mode: 'content' };
        const first = await grep.handler(z.object(grep.schema).parse(search));
        const metadata = JSON.parse(first.content[0].text.split('\nInspection: ')[1]) as { next_cursor: string };
        const continuation = z.object(grep.schema).parse({ ...search, cursor: metadata.next_cursor });
        expect(continuation.cursor).toBe(metadata.next_cursor);
        const second = await grep.handler(continuation);
        expect(second.content[0].text).toContain('Source.sol:1:5');
        expect(z.object(glob.schema).parse({ pattern: '*.sol', cursor: 'synthetic-cursor', head_limit: 1 })).toMatchObject({ cursor: 'synthetic-cursor', head_limit: 1 });
        expect(z.object(read.schema).parse({ file_path: 'Source.sol', source_hash: 'synthetic-hash' })).toHaveProperty('source_hash', 'synthetic-hash');
        yield { type: 'result', subtype: 'success', result: 'complete', num_turns: 1, total_cost_usd: 0, stop_reason: 'end_turn', usage: { input_tokens: 1, output_tokens: 1 } };
      },
    }));
    await new AnthropicProvider().call({ ...options(root), model: 'claude-sonnet-4-6', inspection: { mode: 'brokered', session } });
  });
});
