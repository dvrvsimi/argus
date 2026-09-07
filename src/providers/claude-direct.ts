/**
 * Claude Direct Provider
 *
 * Talks to the Anthropic Messages API directly via `@anthropic-ai/sdk`,
 * using the ANTHROPIC_API_KEY environment variable for auth. Billing is
 * per-token via the Platform Console (NOT the Claude Max subscription —
 * see `anthropic.ts` for the OAuth subprocess path).
 *
 * Active when selected through audit-scoped provider configuration or when
 * the runner chooses it as an eligible fallback.
 *
 * Differences from the agent SDK path:
 *   - Uses Anthropic's prompt-cache breakpoints (explicit `cache_control`
 *     on the system prompt) to reuse the ~30K-token profile prefix across
 *     hunter calls. Caches expire after 5 minutes by default; with this
 *     wiring, repeat calls within a sweep pay ~0.1× of input cost on the
 *     cached prefix instead of full price.
 *   - Adaptive thinking on Opus 4.6/4.7 and Sonnet 4.6 (no `budget_tokens`).
 *     Older models keep the deprecated budget API.
 *   - Effort is forwarded via `output_config.effort` for models that
 *     support it.
 *   - Typed exception classes (`RateLimitError`, `APIError`) drive retry
 *     classification — no string-matching against error messages.
 */

import Anthropic from '@anthropic-ai/sdk';
import { hasStandardContextEndpoint } from './model-context-limits.js';
import type {
  CacheControlEphemeral,
  MessageParam,
  Messages,
  TextBlockParam,
  ThinkingConfigParam,
  Tool,
  ToolResultBlockParam,
  ToolUseBlock,
} from '@anthropic-ai/sdk/resources/messages';
import type {
  ModelProvider,
  ModelCallOptions,
  ModelCallResult,
  EffortLevel,
  ToolCallRecord,
  ToolDefinition,
  ToolResult,
} from './types.js';
import { inspectionToolsForCall } from './transport-helpers.js';
import type { Tracer } from '../trace/tracer.js';
import {
  linkAbortSignal,
  normalizeSchemaForCodex,
  observeProviderRequest,
  providerCorrelationAttributes,
} from './transport-helpers.js';
import {
  attachProviderFailure,
  classifyErrorKind,
  classifyProviderError,
  providerFailureKindDefaults,
  retryAfterMsFromError,
  type ProviderFailure,
  type ProviderFailureKind,
} from './outcomes.js';

// Physical retries are owned by ProviderCallRunner. This adapter does not
// retry; its multi-turn loop remains one runner attempt pending per-turn
// continuation/accounting support.
const PER_CALL_TIMEOUT_MS = 300_000;
const DEFAULT_MAX_TOKENS = 16_000;
const PROMPT_CACHE_CONTROL: CacheControlEphemeral = { type: 'ephemeral' };
const warnedDirectOptions = new Set<string>();
const warnedEffortDowngrades = new Set<string>();

function normalizeAllowedToolName(name: string): string {
  if (name.startsWith('mcp__argus__')) {
    return name.slice('mcp__argus__'.length);
  }
  return name;
}

/**
 * The Messages API returned a terminal response with no text blocks and no
 * tool uses — a degenerate completion. Thrown so the runner records a typed
 * coverage failure instead of an empty "completed" lane (roadmap §2.4;
 * mirrors the Kimi adapter's empty-terminal protocol error).
 */
class EmptyTerminalResponseError extends Error {
  constructor(stopReason: string | null) {
    super(
      `claude-direct returned an empty terminal response (stop_reason=${stopReason ?? 'null'})`,
    );
    this.name = 'EmptyTerminalResponseError';
  }
}

function markToolEffectsCommitted<T>(error: T): T {
  if (error !== null && (typeof error === 'object' || typeof error === 'function')) {
    (error as { toolEffectsCommitted?: boolean }).toolEffectsCommitted = true;
  }
  return error;
}

async function withAbortableTimeout<T>(
  start: (signal: AbortSignal) => Promise<T>,
  ms: number,
  label: string,
  externalSignal?: AbortSignal,
): Promise<T> {
  const controller = new AbortController();
  const unlink = linkAbortSignal(controller, externalSignal);
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise<T>((resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error(`timeout: ${label} exceeded ${ms / 1000}s`));
      }, ms);
      start(controller.signal).then(resolve, reject);
    });
  } finally {
    if (timer) clearTimeout(timer);
    unlink();
  }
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

// ─── Model capability matrix ────────────────────────────────────────────────
//
// Pulled from platform.claude.com migration guide. The matrix encodes which
// API knobs are supported per model family. Wrong knob → 400 from the API.
//
//   Adaptive thinking:  Opus 4.6+, Sonnet 4.6
//   budget_tokens:      Opus 4.5 and older, Sonnet 4.5/3.7 (deprecated on 4.6)
//   effort parameter:   Opus 4.5+, Sonnet 4.6 (errors on Sonnet 4.5/Haiku 4.5)
//   effort=xhigh:       Opus 4.7 only
//   effort=max:         Opus-tier only (Opus 4.5+)
//   thinking at all:    not on Haiku models

function isOpus47(model: string): boolean {
  return model.startsWith('claude-opus-4-7');
}

function isOpus46Plus(model: string): boolean {
  // Opus 4.6 and Opus 4.7 both support adaptive thinking.
  return model.startsWith('claude-opus-4-6') || isOpus47(model);
}

function isSonnet46(model: string): boolean {
  return model.startsWith('claude-sonnet-4-6');
}

function supportsAdaptiveThinking(model: string): boolean {
  return isOpus46Plus(model) || isSonnet46(model);
}

function supportsBudgetThinking(model: string): boolean {
  // Older Claude 4.x + 3.7 support the legacy budget_tokens API.
  return (
    model.startsWith('claude-opus-4-5') ||
    model.startsWith('claude-opus-4-1') ||
    model.startsWith('claude-opus-4-0') ||
    model.startsWith('claude-sonnet-4-5') ||
    model.startsWith('claude-sonnet-4-0') ||
    model.startsWith('claude-3-7-sonnet')
  );
}

function supportsEffortParam(model: string): boolean {
  // effort=low|medium|high works on Opus 4.5+ and Sonnet 4.6.
  return (
    model.startsWith('claude-opus-4-5') ||
    model.startsWith('claude-opus-4-6') ||
    isOpus47(model) ||
    isSonnet46(model)
  );
}

function isOpusModel(model: string): boolean {
  return model.startsWith('claude-opus-');
}

/**
 * Map our internal effort enum to the model-appropriate API value, with
 * silent downgrades for unsupported levels. Logs a warning once per
 * (model, requested) pair so the user knows what was downgraded.
 */
function effectiveEffortForModel(
  model: string,
  effort: ModelCallOptions['effort'],
): EffortLevel | null {
  if (!effort || !supportsEffortParam(model)) return null;

  if (effort === 'xhigh' && !isOpus47(model)) return 'high';
  if (effort === 'max' && !isOpusModel(model)) return 'high';
  return effort;
}

function mapEffort(
  model: string,
  effort: ModelCallOptions['effort'],
): 'low' | 'medium' | 'high' | 'xhigh' | 'max' | undefined {
  const effective = effectiveEffortForModel(model, effort);
  if (!effort || effective === null) return undefined;

  // xhigh is Opus 4.7-only. Downgrade to high on 4.6/4.5, max on no model.
  if (effort === 'xhigh' && effective !== effort) {
    const key = `${model}:xhigh-downgrade`;
    if (!warnedEffortDowngrades.has(key)) {
      warnedEffortDowngrades.add(key);
      console.warn(
        `[Claude Direct] effort=xhigh requested on ${model}; downgrading to "high" (xhigh is Opus 4.7-only).`,
      );
    }
  }

  // max is Opus-tier only. Downgrade to high on Sonnet/Haiku.
  if (effort === 'max' && effective !== effort) {
    const key = `${model}:max-downgrade`;
    if (!warnedEffortDowngrades.has(key)) {
      warnedEffortDowngrades.add(key);
      console.warn(
        `[Claude Direct] effort=max requested on ${model}; downgrading to "high" (max is Opus-tier only).`,
      );
    }
  }

  return effective;
}

/**
 * Build the `thinking` parameter. Returns:
 *   - {type: 'adaptive'} for 4.6+ models (the recommended modern path).
 *   - {type: 'enabled', budget_tokens: N} for older models that still
 *     require the deprecated API.
 *   - undefined if the model doesn't support thinking at all.
 */
function mapThinking(
  model: string,
  effort: ModelCallOptions['effort'],
): ThinkingConfigParam | undefined {
  if (supportsAdaptiveThinking(model)) {
    // Adaptive thinking pairs with output_config.effort to control depth.
    // No budget_tokens — Claude decides per request.
    return { type: 'adaptive' };
  }

  if (supportsBudgetThinking(model)) {
    // Legacy budget mapping for older models.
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

  return undefined;
}

/**
 * For adaptive thinking we don't pre-allocate a token budget; the model
 * decides per request and the API enforces max_tokens as the hard ceiling.
 * For legacy budget_tokens, max_tokens must strictly exceed budget_tokens
 * (skill: "budget_tokens must be < max_tokens"). The +2048 cushion keeps
 * the response from being clipped right at the budget boundary.
 */
function pickMaxTokens(thinking: ThinkingConfigParam | undefined): number {
  if (thinking?.type === 'enabled') {
    return Math.max(DEFAULT_MAX_TOKENS, thinking.budget_tokens + 2_048);
  }
  return DEFAULT_MAX_TOKENS;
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

function totalUsageInputTokens(usage: Messages.Usage): number {
  return (
    usage.input_tokens +
    ('cache_creation_input_tokens' in usage &&
    typeof usage.cache_creation_input_tokens === 'number'
      ? usage.cache_creation_input_tokens
      : 0) +
    ('cache_read_input_tokens' in usage &&
    typeof usage.cache_read_input_tokens === 'number'
      ? usage.cache_read_input_tokens
      : 0)
  );
}

export class ClaudeDirectProvider implements ModelProvider {
  readonly name = 'claude-direct';
  private client: Anthropic;
  private readonly initialContextEndpointTrusted = hasStandardContextEndpoint('anthropic');

  contextCapacityTrusted(): boolean {
    return this.initialContextEndpointTrusted && hasStandardContextEndpoint('anthropic') &&
      this.client.baseURL?.replace(/\/+$/u, '') === 'https://api.anthropic.com';
  }

  constructor() {
    // Anthropic() reads ANTHROPIC_API_KEY from env by default. We assert
    // here so the failure message is clear at construction time, not deep
    // inside the first request.
    if (!process.env.ANTHROPIC_API_KEY) {
      throw new Error('ANTHROPIC_API_KEY required for claude-direct provider');
    }
    // Disable SDK-level retries: ProviderCallRunner owns retry policy and the
    // SDK default would create invisible adapter-internal attempts. Multi-turn
    // requests remain grouped until the runner continuation contract lands.
    this.client = new Anthropic({ maxRetries: 0 });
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

  defaultModelForRole(role: import('./types.js').ProviderRole): string {
    if (role === 'recon') return 'claude-haiku-4-5-20251001';
    if (role === 'meta_hunter') return 'claude-opus-4-7';
    return 'claude-sonnet-4-6';
  }

  supportsStructuredOutput(): boolean { return true; }
  supportsCustomTools(): boolean { return true; }
  supportsMcpServers(): boolean { return false; }
  supportsNativeFileInspection(): boolean { return false; }
  supportsInspectionAuthority(): boolean { return true; }
  isAvailable(): boolean { return Boolean(process.env.ANTHROPIC_API_KEY); }
  effectiveEffort(model: string, requested: EffortLevel): EffortLevel | null {
    return effectiveEffortForModel(model, requested);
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
      const result = await this.callOnce(options);

      if (spanId && tracer) {
        tracer.endSpan(spanId, {
          ...providerCorrelationAttributes(options),
          model: options.model,
          provider: 'claude-direct',
          effort: options.effort,
          requested_effort: options.effort,
          effective_effort: options.effort
            ? this.effectiveEffort(options.model, options.effort)
            : null,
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
        tracer.endSpan(spanId, {
          ...providerCorrelationAttributes(options),
          error: errorMsg,
        });
      }
      // Roadmap §2.1: thrown errors carry the typed classification.
      throw attachProviderFailure(err, this.classifyError(err, options.model));
    }
  }

  /**
   * Roadmap §2.1 classification driven by the Anthropic SDK's typed exception
   * hierarchy (with structural status checks for duck-typed equivalents):
   *   RateLimitError / 429         → rate_limit
   *   AuthenticationError / 401,403→ authentication
   *   529                          → overloaded
   *   5xx                          → provider_unavailable
   *   400 (schema-flavored)        → schema_contract, otherwise invalid_request
   * Everything else defers to the shared string/status classifier (which
   * covers our timeout:/ECONNRESET/ETIMEDOUT wrappers and policy refusals).
   */
  classifyError(err: unknown, model: string): ProviderFailure {
    if (err instanceof EmptyTerminalResponseError) {
      const defaults = providerFailureKindDefaults('provider_internal');
      return {
        kind: 'provider_internal',
        provider: 'claude-direct',
        model,
        message: err.message,
        ...defaults,
      };
    }
    let kind: ProviderFailureKind | null = null;
    if (classifyErrorKind(err) === 'quota_exhausted') kind = 'quota_exhausted';
    else if (err instanceof Anthropic.RateLimitError) kind = 'rate_limit';
    else if (err instanceof Anthropic.AuthenticationError) kind = 'authentication';
    else if (err instanceof Anthropic.APIError || (err !== null && typeof err === 'object' && typeof (err as { status?: unknown }).status === 'number')) {
      const status = (err as { status: number }).status;
      const message = err instanceof Error ? err.message : String(err);
      if (status === 401 || status === 403) kind = 'authentication';
      else if (status === 429) kind = 'rate_limit';
      else if (status === 529) kind = 'overloaded';
      else if (status === 500 || status === 502 || status === 503 || status === 504) kind = 'provider_unavailable';
      else if (status === 400) {
        kind = /schema|response_format|json_schema/i.test(message)
          ? 'schema_contract'
          : 'invalid_request';
      } else kind = 'invalid_request';
    }
    if (kind) {
      const defaults = providerFailureKindDefaults(kind);
      return {
        kind,
        provider: 'claude-direct',
        model,
        message: err instanceof Error ? err.message : String(err),
        retryAfterMs: retryAfterMsFromError(err),
        ...defaults,
      };
    }
    return classifyProviderError(err, 'claude-direct', model);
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

    const allTools: ToolDefinition[] = [...(options.tools ?? []), ...inspectionToolsForCall(options)];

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

    // User-message construction.
    //
    // When the caller provides `cacheableUserPrefix`, split the initial user
    // message into two text blocks: a cacheable prefix (marked with
    // cache_control: ephemeral) followed by the variable tail. Anthropic's
    // 5-min ephemeral cache then reuses the prefix on subsequent calls
    // whose prefix bytes match exactly. Otherwise fall back to a single
    // text string (no caching on the user message).
    //
    // Cache minimums: 1024 tokens on Sonnet 4.6 / 4096 on Opus 4.7 / Haiku
    // 4.5. Below the minimum the breakpoint is silently dropped (no error).
    // The cacheable hunter prefix carries the audit code corpus and is
    // virtually always above these floors for an explicit-scope run.
    const initialUserContent: MessageParam['content'] =
      typeof options.cacheableUserPrefix === 'string' &&
      options.cacheableUserPrefix.length > 0
        ? [
            {
              type: 'text',
              text: options.cacheableUserPrefix,
              cache_control: PROMPT_CACHE_CONTROL,
            },
            { type: 'text', text: options.prompt },
          ]
        : options.prompt;
    const messages: MessageParam[] = [{ role: 'user', content: initialUserContent }];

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

    // The system prompt is a stable prefix across every turn of a tool
    // loop AND across repeated calls for the same role. Wrapping it as a
    // text block with explicit cache_control marks the breakpoint right
    // after the system text so the cache is reused on every subsequent
    // turn — `cache_control` at the top-level only caches whatever the
    // SDK considers "the last cacheable block", which shifts as tool
    // results accumulate. Explicit placement is more reliable.
    //
    // The cacheable minimum is 1024 tokens on Sonnet 4.6 and 4096 on Opus
    // 4.6/4.7 / Haiku 4.5. If the system prompt is shorter than the model
    // minimum the breakpoint is silently ignored — no error, just no
    // savings. Argus's profile system prompts are ~10K–30K tokens so this
    // is well above the cacheable floor.
    const systemBlocks: TextBlockParam[] = [
      {
        type: 'text',
        text: options.systemPrompt,
        cache_control: PROMPT_CACHE_CONTROL,
      },
    ];

    console.log(
      `[Claude Direct] ${options.callName} start model=${options.model} maxTurns=${maxTurns} tools=${toolNames}`,
    );

    for (let turn = 0; turn < maxTurns; turn++) {
      turnCount++;
      const turnStartMs = Date.now();

      const thinking = mapThinking(options.model, options.effort);
      const effortForApi = mapEffort(options.model, options.effort);
      const maxTokens = pickMaxTokens(thinking);

      console.log(
        `[Claude Direct] ${options.callName} turn ${turn + 1}/${maxTurns} request thinking=${
          thinking?.type === 'adaptive'
            ? 'adaptive'
            : thinking?.type === 'enabled'
            ? `budget=${thinking.budget_tokens}`
            : 'off'
        } effort=${effortForApi ?? 'default'}`,
      );

      const outputConfig = {
        ...(effortForApi ? { effort: effortForApi } : {}),
        ...(options.outputSchema
          ? {
              format: {
                type: 'json_schema' as const,
                schema: normalizeSchemaForCodex(options.outputSchema),
              },
            }
          : {}),
      };

      const request: Messages.MessageCreateParamsNonStreaming = {
        model: options.model,
        system: systemBlocks,
        messages,
        max_tokens: maxTokens,
        ...(anthropicTools ? { tools: anthropicTools } : {}),
        ...(thinking ? { thinking } : {}),
        ...(Object.keys(outputConfig).length > 0 ? { output_config: outputConfig } : {}),
      };

      const response = await observeProviderRequest(
        options,
        { operation: 'messages.create', visibility: 'direct' },
        () => withAbortableTimeout(
          (signal) => this.client.messages.create(request, { signal }),
          PER_CALL_TIMEOUT_MS,
          `claude_direct_${options.callName}_turn${turn}`,
          options.signal,
        ),
        (value) => ({
          providerRequestId: value.id,
          usage: {
            input_tokens: totalUsageInputTokens(value.usage),
            output_tokens: value.usage.output_tokens,
            ...('cache_creation_input_tokens' in value.usage &&
              typeof value.usage.cache_creation_input_tokens === 'number'
              ? { cache_creation_input_tokens: value.usage.cache_creation_input_tokens }
              : {}),
            ...('cache_read_input_tokens' in value.usage &&
              typeof value.usage.cache_read_input_tokens === 'number'
              ? { cache_read_input_tokens: value.usage.cache_read_input_tokens }
              : {}),
          },
          costUsd: estimateCost(
            options.model,
            totalUsageInputTokens(value.usage),
            value.usage.output_tokens,
          ),
        }),
      ).catch((error) => {
        throw allToolCalls.length > 0 ? markToolEffectsCommitted(error) : error;
      });

      totalInputTokens += totalUsageInputTokens(response.usage);
      totalOutputTokens += response.usage.output_tokens;
      totalCacheCreationInputTokens +=
        'cache_creation_input_tokens' in response.usage &&
        typeof response.usage.cache_creation_input_tokens === 'number'
          ? response.usage.cache_creation_input_tokens
          : 0;
      totalCacheReadInputTokens +=
        'cache_read_input_tokens' in response.usage &&
        typeof response.usage.cache_read_input_tokens === 'number'
          ? response.usage.cache_read_input_tokens
          : 0;
      const stopDetails = (response as unknown as { stop_details?: { type?: string; reason?: string } }).stop_details;
      stopReason = stopDetails?.type === 'refusal' || stopDetails?.reason === 'refusal'
        ? 'refusal'
        : response.stop_reason;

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
        `[Claude Direct] ${options.callName} turn ${turn + 1}/${maxTurns} response stop=${
          response.stop_reason ?? 'unknown'
        } tool_uses=${toolUseBlocks.length} in=${totalUsageInputTokens(response.usage)} out=${
          response.usage.output_tokens
        } cache_read=${
          ('cache_read_input_tokens' in response.usage &&
          typeof response.usage.cache_read_input_tokens === 'number'
            ? response.usage.cache_read_input_tokens
            : 0)
        } duration_ms=${Date.now() - turnStartMs}`,
      );

      if (toolUseBlocks.length === 0) {
        // Roadmap §2.4: a terminal response carrying neither text nor tool
        // uses is a typed coverage failure, not a successful empty lane.
        // 'max_tokens' is truncation, which downstream machinery handles.
        if (textBlocks.length === 0 && !lastText.trim() && stopReason !== 'max_tokens') {
          throw new EmptyTerminalResponseError(stopReason);
        }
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
          try {
            result = await handler((block.input as Record<string, unknown>) ?? {});
          } catch (error) {
            // A handler can commit before rejecting; never replay the call.
            throw markToolEffectsCommitted(error);
          }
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
      if (turn === maxTurns - 1) stopReason = 'max_turns';
    }

    console.log(
      `[Claude Direct] ${options.callName} done turns=${turnCount} stop=${stopReason ?? 'unknown'} total_in=${totalInputTokens} total_out=${totalOutputTokens} cache_read=${totalCacheReadInputTokens} cache_create=${totalCacheCreationInputTokens} duration_ms=${Date.now() - startMs}`,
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
