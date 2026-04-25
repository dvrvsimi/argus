import Anthropic from '@anthropic-ai/sdk';
import type {
  CacheControlEphemeral,
  MessageParam,
  Messages,
  ThinkingConfigEnabled,
  Tool,
  ToolResultBlockParam,
  ToolUseBlock,
} from '@anthropic-ai/sdk/resources/messages';
import type {
  ModelProvider,
  ModelCallOptions,
  ModelCallResult,
  ToolCallRecord,
  ToolDefinition,
  ToolResult,
} from './types.js';
import { createFileTools } from '../utils/file-tools.js';
import type { Tracer } from '../trace/tracer.js';

const MAX_RETRIES = 3;
const INITIAL_BACKOFF_MS = 5_000;
const PER_CALL_TIMEOUT_MS = 300_000;
const DEFAULT_MAX_TOKENS = 16_000;
const PROMPT_CACHE_CONTROL: CacheControlEphemeral = { type: 'ephemeral' };
const warnedDirectOptions = new Set<string>();

function normalizeAllowedToolName(name: string): string {
  if (name.startsWith('mcp__argus__')) {
    return name.slice('mcp__argus__'.length);
  }
  return name;
}

function isRetryable(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const msg = err.message;
  return (
    msg.includes('429') ||
    msg.includes('rate_limit') ||
    msg.includes('overloaded') ||
    msg.includes('529') ||
    msg.includes('timeout') ||
    msg.includes('ECONNRESET') ||
    msg.includes('ETIMEDOUT') ||
    msg.includes('502') ||
    msg.includes('503')
  );
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`timeout: ${label} exceeded ${ms / 1000}s`)),
      ms,
    );
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      },
    );
  });
}

function toolResultToText(result: ToolResult): string {
  return result.content.map((block) => block.text).join('\n');
}

function toAnthropicTools(tools: ToolDefinition[]): Tool[] {
  return tools.map((tool) => ({
    name: tool.name,
    description: tool.description,
    input_schema: tool.inputSchema as Tool.InputSchema,
  }));
}

function supportsThinking(model: string): boolean {
  return (
    model.startsWith('claude-opus-4') ||
    model.startsWith('claude-sonnet-4') ||
    model.startsWith('claude-3-7-sonnet')
  );
}

function mapThinkingBudget(
  effort: ModelCallOptions['effort'],
): ThinkingConfigEnabled | undefined {
  switch (effort) {
    case 'low':
      return { type: 'enabled', budget_tokens: 1_024 };
    case 'medium':
      return { type: 'enabled', budget_tokens: 2_048 };
    case 'high':
      return { type: 'enabled', budget_tokens: 4_096 };
    case 'xhigh':
      return { type: 'enabled', budget_tokens: 8_192 };
    case 'max':
      return { type: 'enabled', budget_tokens: 16_384 };
    default:
      return undefined;
  }
}

function estimateCost(model: string, inputTokens: number, outputTokens: number): number {
  let inputPricePer1M = 3.0;
  let outputPricePer1M = 15.0;

  if (model.includes('opus')) {
    inputPricePer1M = 15.0;
    outputPricePer1M = 75.0;
  } else if (model.includes('haiku')) {
    inputPricePer1M = 0.8;
    outputPricePer1M = 4.0;
  }

  return (
    (inputTokens / 1_000_000) * inputPricePer1M +
    (outputTokens / 1_000_000) * outputPricePer1M
  );
}

function totalUsageInputTokens(
  usage: Messages.Usage,
): number {
  return (
    usage.input_tokens +
    ('cache_creation_input_tokens' in usage && typeof usage.cache_creation_input_tokens === 'number'
      ? usage.cache_creation_input_tokens
      : 0) +
    ('cache_read_input_tokens' in usage && typeof usage.cache_read_input_tokens === 'number'
      ? usage.cache_read_input_tokens
      : 0)
  );
}

export class ClaudeDirectProvider implements ModelProvider {
  readonly name = 'claude-direct';
  private client: Anthropic;

  constructor() {
    const apiKey = process.env.ANTHROPIC_API_KEY;
    if (!apiKey) {
      throw new Error('ANTHROPIC_API_KEY required for claude-direct provider');
    }

    this.client = new Anthropic({ apiKey });
  }

  supportsModel(model: string): boolean {
    return model.startsWith('claude-');
  }

  supportsEffort(): boolean {
    return true;
  }

  supportsBuiltInTools(): boolean {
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
          provider: 'claude-direct',
          token_usage: result.usage,
          cost_usd: result.costUsd,
          stop_reason: result.stopReason,
          findings_count: result.toolCalls.filter((t) => t.toolName === 'report_finding').length,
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

  private async callWithRetry(options: ModelCallOptions): Promise<ModelCallResult> {
    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      if (attempt > 0) {
        const backoffMs = INITIAL_BACKOFF_MS * Math.pow(2, attempt - 1);
        console.error(`[Claude Direct RETRY] Attempt ${attempt + 1}/${MAX_RETRIES + 1}, waiting ${backoffMs / 1000}s...`);
        await sleep(backoffMs);
      }

      try {
        return await this.callOnce(options);
      } catch (err) {
        if (!isRetryable(err) || attempt === MAX_RETRIES) {
          throw err;
        }
        console.error(`[Claude Direct RETRY] ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    throw new Error('Claude Direct: no response after retries');
  }

  private async callOnce(options: ModelCallOptions): Promise<ModelCallResult> {
    const startMs = Date.now();
    if (options.resume) {
      const key = 'resume';
      if (!warnedDirectOptions.has(key)) {
        warnedDirectOptions.add(key);
        console.warn(
          "[Claude Direct] 'resume' from the Agent SDK is not available on the direct Messages API path; using API prompt caching instead.",
        );
      }
    }
    if (options.maxBudgetUsd !== undefined) {
      const key = 'maxBudgetUsd';
      if (!warnedDirectOptions.has(key)) {
        warnedDirectOptions.add(key);
        console.warn(
          "[Claude Direct] 'maxBudgetUsd' is not supported on the direct Messages API path and will be ignored.",
        );
      }
    }
    if (options.mcpServers && Object.keys(options.mcpServers).length > 0) {
      const key = 'mcpServers';
      if (!warnedDirectOptions.has(key)) {
        warnedDirectOptions.add(key);
        console.warn(
          "[Claude Direct] Agent SDK MCP server configs are not portable to the direct Messages API path; relying on custom client tools instead.",
        );
      }
    }

    const allTools: ToolDefinition[] = [...(options.tools ?? [])];
    if (options.cwd) {
      allTools.push(...createFileTools(options.cwd));
    }

    const allowedToolSet = options.allowedTools
      ? new Set(options.allowedTools.map(normalizeAllowedToolName))
      : null;
    const availableTools = allowedToolSet
      ? allTools.filter((tool) => allowedToolSet.has(tool.name))
      : allTools;

    const toolHandlers = new Map<string, ToolDefinition['handler']>();
    for (const tool of availableTools) {
      toolHandlers.set(tool.name, tool.handler);
    }

    const messages: MessageParam[] = [
      { role: 'user', content: options.prompt },
    ];

    const anthropicTools = availableTools.length > 0 ? toAnthropicTools(availableTools) : undefined;
    const allToolCalls: ToolCallRecord[] = [];
    const maxTurns = options.maxTurns ?? 1;
    let totalInputTokens = 0;
    let totalOutputTokens = 0;
    let totalCacheCreationInputTokens = 0;
    let totalCacheReadInputTokens = 0;
    let lastText = '';
    let stopReason: string | null = null;
    let turnCount = 0;
    const toolNames = availableTools.map((tool) => tool.name).join(', ') || 'none';
    if (allowedToolSet) {
      const missingAllowed = [...allowedToolSet].filter(
        (name) => !availableTools.some((tool) => tool.name === name),
      );
      if (missingAllowed.length > 0) {
        console.warn(
          `[Claude Direct] ${options.callName} allowed tools not exposed: ${missingAllowed.join(', ')}`,
        );
      }
    }

    console.log(
      `[Claude Direct] ${options.callName} start model=${options.model} maxTurns=${maxTurns} tools=${toolNames}`,
    );

    for (let turn = 0; turn < maxTurns; turn++) {
      turnCount++;
      const turnStartMs = Date.now();

      const thinking = supportsThinking(options.model)
        ? mapThinkingBudget(options.effort)
        : undefined;
      console.log(
        `[Claude Direct] ${options.callName} turn ${turn + 1}/${maxTurns} request thinking=${thinking ? thinking.budget_tokens : 'off'}`,
      );
      const maxTokens = Math.max(
        DEFAULT_MAX_TOKENS,
        thinking ? thinking.budget_tokens + 2_048 : DEFAULT_MAX_TOKENS,
      );

      const request: Messages.MessageCreateParamsNonStreaming = {
        model: options.model,
        system: options.systemPrompt,
        messages,
        max_tokens: maxTokens,
        cache_control: PROMPT_CACHE_CONTROL,
        ...(anthropicTools ? { tools: anthropicTools } : {}),
        ...(thinking ? { thinking } : {}),
      };

      const response = await withTimeout(
        this.client.messages.create(request),
        PER_CALL_TIMEOUT_MS,
        `claude_direct_${options.callName}_turn${turn}`,
      );

      totalInputTokens += totalUsageInputTokens(response.usage);
      totalOutputTokens += response.usage.output_tokens;
      totalCacheCreationInputTokens +=
        'cache_creation_input_tokens' in response.usage && typeof response.usage.cache_creation_input_tokens === 'number'
          ? response.usage.cache_creation_input_tokens
          : 0;
      totalCacheReadInputTokens +=
        'cache_read_input_tokens' in response.usage && typeof response.usage.cache_read_input_tokens === 'number'
          ? response.usage.cache_read_input_tokens
          : 0;
      stopReason = response.stop_reason;

      const textBlocks = response.content
        .filter((block) => block.type === 'text')
        .map((block) => block.text);
      if (textBlocks.length > 0) {
        lastText = textBlocks.join('\n');
      }

      const toolUseBlocks = response.content.filter(
        (block): block is ToolUseBlock => block.type === 'tool_use',
      );

      console.log(
        `[Claude Direct] ${options.callName} turn ${turn + 1}/${maxTurns} response stop=${response.stop_reason ?? 'unknown'} tool_uses=${toolUseBlocks.length} in=${totalUsageInputTokens(response.usage)} out=${response.usage.output_tokens} duration_ms=${Date.now() - turnStartMs}`,
      );

      if (toolUseBlocks.length === 0) {
        break;
      }

      messages.push({
        role: 'assistant',
        content: response.content,
      });

      const toolResults: ToolResultBlockParam[] = [];
      for (const block of toolUseBlocks) {
        const handler = toolHandlers.get(block.name);
        let result: ToolResult;

        if (handler) {
          result = await handler((block.input as Record<string, unknown>) ?? {});
          allToolCalls.push({
            toolName: block.name,
            input: (block.input as Record<string, unknown>) ?? {},
          });
        } else {
          result = {
            content: [{ type: 'text', text: `Unknown tool '${block.name}'` }],
            isError: true,
          };
        }

        toolResults.push({
          type: 'tool_result',
          tool_use_id: block.id,
          content: toolResultToText(result),
          ...(result.isError ? { is_error: true } : {}),
        });
      }

      console.log(
        `[Claude Direct] ${options.callName} turn ${turn + 1}/${maxTurns} executed_tools=${toolResults.length}`,
      );

      messages.push({
        role: 'user',
        content: toolResults,
      });
    }

    console.log(
      `[Claude Direct] ${options.callName} done turns=${turnCount} stop=${stopReason ?? 'unknown'} total_in=${totalInputTokens} total_out=${totalOutputTokens} duration_ms=${Date.now() - startMs}`,
    );

    return {
      text: lastText,
      toolCalls: allToolCalls,
      costUsd: estimateCost(options.model, totalInputTokens, totalOutputTokens),
      usage: {
        input_tokens: totalInputTokens,
        output_tokens: totalOutputTokens,
        cache_creation_input_tokens: totalCacheCreationInputTokens,
        cache_read_input_tokens: totalCacheReadInputTokens,
      },
      durationMs: Date.now() - startMs,
      stopReason,
      sessionId: null,
      numTurns: turnCount,
    };
  }
}
