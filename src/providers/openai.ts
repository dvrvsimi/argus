/**
 * OpenAI Provider
 *
 * Raw openai package — no agent framework. Argus's coordinator IS the agent
 * loop; this provider is a thin transport layer that sends messages with
 * tool definitions and returns responses.
 *
 * Architecture:
 *   - Single-turn calls (hunters): send prompt → get tool_calls → done.
 *   - Multi-turn calls (falsifier with Read/Grep/Glob): loop until the
 *     model stops calling tools or maxTurns is reached.
 *   - Tool schemas are JSON Schema (from ToolDefinition.inputSchema).
 *     No Zod at the provider boundary — eliminates the v3/v4 conflict.
 *
 * Requires OPENAI_API_KEY environment variable.
 */

import { readFile, stat } from 'fs/promises';
import { isAbsolute, resolve, relative } from 'path';
import { execSync } from 'child_process';
import { glob } from 'glob';
import type {
  ModelProvider,
  ModelCallOptions,
  ModelCallResult,
  ToolCallRecord,
  ToolDefinition,
  ToolResult,
  EffortLevel,
} from './types.js';
import type { Tracer } from '../trace/tracer.js';

// ─── Types for OpenAI Chat Completions API ─────────────────────────────────

/** Minimal types for the OpenAI Chat Completions response. */
interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_calls?: ChatToolCall[];
  tool_call_id?: string;
}

interface ChatToolCall {
  id: string;
  type: 'function';
  function: {
    name: string;
    arguments: string;
  };
}

interface ChatCompletionResponse {
  id: string;
  choices: Array<{
    index: number;
    message: ChatMessage;
    finish_reason: string | null;
  }>;
  usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
  };
}

/** OpenAI tool definition format for Chat Completions. */
interface OpenAIToolDef {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

// ─── Retry Configuration ───────────────────────────────────────────────────

const MAX_RETRIES = 3;
const INITIAL_BACKOFF_MS = 5_000;
const PER_CALL_TIMEOUT_MS = 300_000; // 5 min

function isRetryable(err: unknown): boolean {
  if (err instanceof Error) {
    const msg = err.message;
    return (
      msg.includes('429') ||
      msg.includes('rate_limit') ||
      msg.includes('overloaded') ||
      msg.includes('timeout') ||
      msg.includes('ECONNRESET') ||
      msg.includes('ETIMEDOUT') ||
      msg.includes('502') ||
      msg.includes('503')
    );
  }
  return false;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`timeout: ${label} exceeded ${ms / 1000}s`)),
      ms,
    );
    promise.then(
      (val) => { clearTimeout(timer); resolve(val); },
      (err) => { clearTimeout(timer); reject(err); },
    );
  });
}

// ─── OpenAI Provider ───────────────────────────────────────────────────────

export class OpenAIProvider implements ModelProvider {
  readonly name = 'openai';

  /** Lazily resolved — avoids import when provider is not used. */
  private clientPromise: Promise<any> | null = null;

  supportsModel(model: string): boolean {
    return (
      model.startsWith('gpt-') ||
      model.startsWith('o3') ||
      model.startsWith('o4') ||
      model.startsWith('o1')
    );
  }

  supportsEffort(): boolean {
    return true;
  }

  supportsBuiltInTools(): boolean {
    // No native file tools — we provide custom ToolDefinitions instead.
    return false;
  }

  async call(
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ModelCallResult> {
    let spanId: string | undefined;

    if (tracer && parentSpanId) {
      spanId = tracer.startSpan('agent_call', options.callName, parentSpanId);
    }

    try {
      const result = await this.callWithRetry(options);

      if (spanId && tracer) {
        tracer.endSpan(spanId, {
          model: options.model,
          provider: 'openai',
          effort: options.effort,
          token_usage: result.usage,
          cost_usd: result.costUsd,
          stop_reason: result.stopReason,
          findings_count: result.toolCalls.filter(
            (t) => t.toolName === 'report_finding',
          ).length,
          num_turns: result.numTurns,
          retries: 0,
        });
      }

      return result;
    } catch (err) {
      const errorMsg = err instanceof Error ? err.message : String(err);
      if (spanId && tracer) {
        tracer.endSpan(spanId, { error: errorMsg });
      }
      throw err;
    }
  }

  // ─── Core API Call ─────────────────────────────────────────────────────────

  private async callWithRetry(options: ModelCallOptions): Promise<ModelCallResult> {
    const startMs = Date.now();

    // Collect all available tools: user-provided + file tools if cwd is set
    const allTools: ToolDefinition[] = [...(options.tools ?? [])];
    if (options.cwd) {
      allTools.push(
        ...createFileTools(options.cwd),
      );
    }

    // Build handler map for tool execution
    const toolHandlers = new Map<string, ToolDefinition['handler']>();
    for (const t of allTools) {
      toolHandlers.set(t.name, t.handler);
    }

    // Convert to OpenAI format
    const openaiTools: OpenAIToolDef[] = allTools.map((t) => ({
      type: 'function' as const,
      function: {
        name: t.name,
        description: t.description,
        parameters: t.inputSchema,
      },
    }));

    // Build initial messages
    const messages: ChatMessage[] = [
      { role: 'system', content: options.systemPrompt },
      { role: 'user', content: options.prompt },
    ];

    // Build request body
    const maxTurns = options.maxTurns ?? 1;
    const allToolCalls: ToolCallRecord[] = [];
    let totalInputTokens = 0;
    let totalOutputTokens = 0;
    let lastText = '';
    let stopReason: string | null = null;
    let turnCount = 0;

    // Multi-turn loop: send → get tool_calls → execute → send results → repeat
    for (let turn = 0; turn < maxTurns; turn++) {
      turnCount++;

      const requestBody: Record<string, unknown> = {
        model: options.model,
        messages,
        ...(openaiTools.length > 0 ? { tools: openaiTools, tool_choice: 'auto' } : {}),
      };

      // Reasoning effort for o-series / GPT-5+ models
      if (options.effort) {
        const mapped = mapEffort(options.effort);
        if (mapped) {
          requestBody.reasoning_effort = mapped;
        }
      }

      // API call with retry
      let response: ChatCompletionResponse | null = null;
      for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
        if (attempt > 0) {
          const backoffMs = INITIAL_BACKOFF_MS * Math.pow(2, attempt - 1);
          console.error(`[OpenAI RETRY] Attempt ${attempt + 1}/${MAX_RETRIES + 1}, waiting ${backoffMs / 1000}s...`);
          await sleep(backoffMs);
        }

        try {
          const client = await this.getClient();
          response = await withTimeout(
            client.chat.completions.create(requestBody) as Promise<ChatCompletionResponse>,
            PER_CALL_TIMEOUT_MS,
            `openai_${options.callName}_turn${turn}`,
          );
          break;
        } catch (err) {
          if (!isRetryable(err) || attempt === MAX_RETRIES) {
            throw err;
          }
          console.error(
            `[OpenAI RETRY] ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }

      if (!response) {
        throw new Error('OpenAI: no response after retries');
      }

      // Accumulate usage
      if (response.usage) {
        totalInputTokens += response.usage.prompt_tokens;
        totalOutputTokens += response.usage.completion_tokens;
      }

      const choice = response.choices[0];
      if (!choice) {
        throw new Error('OpenAI: empty choices array');
      }

      stopReason = choice.finish_reason;
      const assistantMsg = choice.message;

      // Capture text output
      if (assistantMsg.content) {
        lastText = assistantMsg.content;
      }

      // If no tool calls, we're done
      if (!assistantMsg.tool_calls || assistantMsg.tool_calls.length === 0) {
        break;
      }

      // Append the assistant message (with tool_calls) to the conversation
      messages.push({
        role: 'assistant',
        content: assistantMsg.content,
        tool_calls: assistantMsg.tool_calls,
      });

      // Execute each tool call and append results
      for (const tc of assistantMsg.tool_calls) {
        const toolName = tc.function.name;
        const handler = toolHandlers.get(toolName);

        let toolResultText: string;
        if (handler) {
          let parsedArgs: Record<string, unknown>;
          try {
            parsedArgs = JSON.parse(tc.function.arguments);
          } catch {
            parsedArgs = {};
          }

          const result: ToolResult = await handler(parsedArgs);
          toolResultText = result.content.map((c) => c.text).join('\n');

          // Record for Argus's findings collection
          allToolCalls.push({
            toolName,
            input: parsedArgs,
          });
        } else {
          toolResultText = `Error: unknown tool '${toolName}'`;
        }

        // Append tool result to conversation for next turn
        messages.push({
          role: 'tool',
          content: toolResultText,
          tool_call_id: tc.id,
        });
      }

      // If finish_reason was 'stop' (model chose to stop), don't loop
      if (stopReason === 'stop') {
        break;
      }
    }

    const durationMs = Date.now() - startMs;

    return {
      text: lastText,
      toolCalls: allToolCalls,
      costUsd: estimateCost(options.model, totalInputTokens, totalOutputTokens),
      usage: {
        input_tokens: totalInputTokens,
        output_tokens: totalOutputTokens,
      },
      durationMs,
      stopReason,
      sessionId: null,
      numTurns: turnCount,
    };
  }

  // ─── Client Management ─────────────────────────────────────────────────────

  private async getClient(): Promise<any> {
    if (!this.clientPromise) {
      this.clientPromise = import('openai').then((mod) => {
        const OpenAI = mod.default;
        return new OpenAI(); // reads OPENAI_API_KEY from env
      });
    }
    return this.clientPromise;
  }
}

// ─── Effort Mapping ────────────────────────────────────────────────────────

/**
 * Map Argus effort levels to OpenAI reasoning_effort parameter.
 * Returns null for models that don't support it (the API ignores unknown params
 * but better to be explicit).
 */
function mapEffort(effort: EffortLevel): 'low' | 'medium' | 'high' | null {
  switch (effort) {
    case 'low':
      return 'low';
    case 'medium':
      return 'medium';
    case 'high':
    case 'xhigh':
    case 'max':
      return 'high';
  }
}

// ─── Cost Estimation ───────────────────────────────────────────────────────

/**
 * Rough cost estimation based on known OpenAI pricing.
 * Updated as pricing changes — this is best-effort, not billing-accurate.
 */
function estimateCost(model: string, inputTokens: number, outputTokens: number): number {
  // Prices per 1M tokens (approximate, as of early 2026)
  let inputPricePer1M = 5.0;
  let outputPricePer1M = 15.0;

  if (model.includes('mini')) {
    inputPricePer1M = 0.4;
    outputPricePer1M = 1.6;
  } else if (model.startsWith('o3') || model.startsWith('o4')) {
    inputPricePer1M = 10.0;
    outputPricePer1M = 40.0;
  }

  return (
    (inputTokens / 1_000_000) * inputPricePer1M +
    (outputTokens / 1_000_000) * outputPricePer1M
  );
}

// ─── File Tools (Read / Grep / Glob) ───────────────────────────────────────

/**
 * Create Read/Grep/Glob tool definitions for use with any provider.
 * These are ToolDefinitions (JSON Schema + handler), not SDK-specific.
 */
export function createFileTools(cwd: string): ToolDefinition[] {
  const hasRipgrep = checkRipgrepAvailable();

  return [
    {
      name: 'Read',
      description: 'Read file contents from the codebase',
      inputSchema: {
        type: 'object',
        properties: {
          file_path: { type: 'string', description: 'Path to file (relative or absolute)' },
          offset: { type: 'number', description: 'Line offset to start from (1-indexed)' },
          limit: { type: 'number', description: 'Max lines to read' },
        },
        required: ['file_path'],
      },
      handler: async (args) => readFileHandler(cwd, args),
    },
    {
      name: 'Grep',
      description: 'Search file contents with regex pattern',
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { type: 'string', description: 'Regex pattern to search for' },
          path: { type: 'string', description: 'File or directory to search in' },
          glob: { type: 'string', description: 'File pattern filter (e.g., "*.sol")' },
        },
        required: ['pattern'],
      },
      handler: async (args) =>
        hasRipgrep
          ? grepWithRipgrep(cwd, args)
          : grepWithNodeJs(cwd, args),
    },
    {
      name: 'Glob',
      description: 'Find files matching a glob pattern',
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { type: 'string', description: 'Glob pattern (e.g., "**/*.sol", "src/**/*.ts")' },
        },
        required: ['pattern'],
      },
      handler: async (args) => globHandler(cwd, args),
    },
  ];
}

// ─── File Tool Handlers ────────────────────────────────────────────────────

function textResult(text: string): ToolResult {
  return { content: [{ type: 'text', text }] };
}

function errorResult(text: string): ToolResult {
  return { content: [{ type: 'text', text }], isError: true };
}

async function readFileHandler(
  cwd: string,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  const filePath = String(args.file_path ?? '');
  const offset = typeof args.offset === 'number' ? args.offset : undefined;
  const limit = typeof args.limit === 'number' ? args.limit : undefined;

  const fullPath = isAbsolute(filePath) ? filePath : resolve(cwd, filePath);

  try {
    const content = await readFile(fullPath, 'utf-8');
    const lines = content.split('\n');
    const start = (offset ?? 1) - 1;
    const end = limit ? start + limit : lines.length;

    return textResult(
      lines
        .slice(start, end)
        .map((l, i) => `${start + i + 1}\t${l}`)
        .join('\n'),
    );
  } catch (err) {
    return errorResult(`Error reading file: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function checkRipgrepAvailable(): boolean {
  try {
    execSync('rg --version', { encoding: 'utf-8', stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
}

async function grepWithRipgrep(
  cwd: string,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  const pattern = String(args.pattern ?? '');
  const searchPath = String(args.path ?? cwd);
  const globPattern = args.glob ? String(args.glob) : undefined;

  const globArg = globPattern ? `--glob '${globPattern}'` : '';

  try {
    const result = execSync(
      `rg -n '${pattern.replace(/'/g, "\\'")}' ${globArg} '${searchPath}'`,
      { encoding: 'utf-8', maxBuffer: 10 * 1024 * 1024, cwd },
    );
    return textResult(result || 'No matches found');
  } catch {
    return textResult('No matches found');
  }
}

async function grepWithNodeJs(
  cwd: string,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  const pattern = String(args.pattern ?? '');
  const searchPath = String(args.path ?? cwd);
  const globPattern = args.glob ? String(args.glob) : undefined;

  try {
    const regex = new RegExp(pattern, 'g');
    const results: string[] = [];

    const fullSearchPath = isAbsolute(searchPath)
      ? searchPath
      : resolve(cwd, searchPath);

    const fileStat = await stat(fullSearchPath);
    let files: string[];

    if (fileStat.isDirectory()) {
      const searchGlob = globPattern ?? '**/*';
      files = await glob(searchGlob, {
        cwd: fullSearchPath,
        nodir: true,
        absolute: true,
      });
    } else {
      files = [fullSearchPath];
    }

    const maxFiles = 1000;
    const maxResultsPerFile = 100;

    for (const file of files.slice(0, maxFiles)) {
      try {
        const content = await readFile(file, 'utf-8');
        const lines = content.split('\n');
        let fileResults = 0;

        for (let i = 0; i < lines.length && fileResults < maxResultsPerFile; i++) {
          if (regex.test(lines[i])) {
            results.push(`${relative(cwd, file)}:${i + 1}:${lines[i]}`);
            fileResults++;
          }
          regex.lastIndex = 0;
        }
      } catch {
        // Skip unreadable files
      }
    }

    return textResult(results.length > 0 ? results.join('\n') : 'No matches found');
  } catch (err) {
    return errorResult(`Error: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function globHandler(
  cwd: string,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  const pattern = String(args.pattern ?? '');

  try {
    const matches = await glob(pattern, { cwd, nodir: true });
    if (matches.length === 0) {
      return textResult('No files found');
    }
    return textResult(matches.sort().join('\n'));
  } catch (err) {
    return errorResult(`Error: ${err instanceof Error ? err.message : String(err)}`);
  }
}
