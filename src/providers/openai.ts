/**
 * OpenAI Provider
 *
 * Raw openai package with a Responses-first transport. Argus's coordinator is
 * still the cross-role audit loop, but each provider call uses the newer
 * Responses API shape when available so structured outputs, reasoning, tool
 * loops, and tracing metadata map cleanly to OpenAI's current agent platform.
 *
 * Architecture:
 *   - Responses API by default for model + tools + structured output.
 *   - Chat Completions is selected only with ARGUS_OPENAI_API_MODE=chat.
 *     Transport changes are never retried inside one adapter invocation,
 *     because doing so would hide a physical request from the attempt ledger.
 *   - Tool schemas are JSON Schema (from ToolDefinition.inputSchema).
 *     No Zod at the provider boundary — eliminates the v3/v4 conflict.
 *
 * Requires OPENAI_API_KEY environment variable.
 */

import { hasStandardContextEndpoint } from './model-context-limits.js';
import type {
  ModelProvider,
  ModelCallOptions,
  ModelCallResult,
  ToolCallRecord,
  ToolDefinition,
  ToolResult,
  EffortLevel,
} from './types.js';
import {
  joinCacheableUserPrompt,
  linkAbortSignal,
  normalizeJsonSchemaForOpenAI,
  observeProviderRequest,
  providerCorrelationAttributes,
} from './transport-helpers.js';
import type { Tracer } from '../trace/tracer.js';
import { inspectionToolsForCall } from './transport-helpers.js';
import {
  attachProviderFailure,
  classifyProviderError,
  providerFailureKindDefaults,
  type ProviderFailure,
  type ProviderFailureKind,
} from './outcomes.js';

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

// Physical retries are owned by ProviderCallRunner. This adapter does not
// retry; its multi-turn loop is still one runner attempt pending per-turn
// continuation/accounting support.
const PER_CALL_TIMEOUT_MS = 300_000; // 5 min

/**
 * The Responses API returned a non-completed terminal status ('failed' or
 * 'cancelled'). Thrown so the runner records a typed coverage failure
 * instead of an empty "completed" lane (roadmap §2.1/§2.4).
 */
class ResponsesTerminalStatusError extends Error {
  constructor(
    readonly status: string,
    detail?: string,
  ) {
    super(`OpenAI Responses terminal status '${status}'${detail ? `: ${detail}` : ''}`);
    this.name = 'ResponsesTerminalStatusError';
  }
}

/**
 * A call ended with neither text nor tool calls — a degenerate completion.
 * Thrown so the runner records a typed coverage failure instead of an empty
 * "completed" lane (mirrors the Kimi adapter's empty-terminal guard).
 */
class EmptyTerminalResponseError extends Error {
  constructor(api: 'responses' | 'chat', stopReason: string | null) {
    super(`OpenAI ${api} call returned an empty terminal response (stop_reason=${stopReason ?? 'null'})`);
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

interface ResponsesUsage {
  input_tokens?: number;
  output_tokens?: number;
  total_tokens?: number;
}

interface ResponsesFunctionCall {
  type: 'function_call';
  call_id: string;
  name: string;
  arguments: string;
}

interface ResponsesMessageContent {
  type?: string;
  text?: string;
}

interface ResponsesOutputMessage {
  type: 'message';
  content?: ResponsesMessageContent[];
}

interface ResponsesCreateResponse {
  id: string;
  output?: Array<ResponsesFunctionCall | ResponsesOutputMessage | Record<string, unknown>>;
  output_text?: string;
  usage?: ResponsesUsage;
  status?: string;
  incomplete_details?: { reason?: string };
}

interface OpenAIResponsesToolDef {
  type: 'function';
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  strict?: boolean;
}

// ─── OpenAI Provider ───────────────────────────────────────────────────────

export class OpenAIProvider implements ModelProvider {
  readonly name = 'openai';

  /** Lazily resolved — avoids import when provider is not used. */
  private clientPromise: Promise<any> | null = null;
  private readonly initialContextEndpointTrusted = hasStandardContextEndpoint('openai');
  private capacityClient: { baseURL?: string } | null = null;

  contextCapacityTrusted(): boolean {
    return this.initialContextEndpointTrusted && hasStandardContextEndpoint('openai') &&
      (!this.clientPromise || this.capacityClient?.baseURL?.replace(/\/+$/u, '') === 'https://api.openai.com/v1');
  }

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

  defaultModelForRole(role: import('./types.js').ProviderRole): string {
    return role === 'recon' ? 'gpt-5-mini' : 'gpt-5';
  }

  supportsStructuredOutput(): boolean { return true; }
  supportsCustomTools(): boolean { return true; }
  supportsMcpServers(): boolean { return false; }
  supportsNativeFileInspection(): boolean { return false; }
  supportsInspectionAuthority(): boolean { return true; }
  isAvailable(): boolean { return Boolean(process.env.OPENAI_API_KEY); }
  effectiveEffort(_model: string, requested: EffortLevel): EffortLevel | null {
    return mapEffort(requested);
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
      const result = await this.callApi(options);

      if (spanId && tracer) {
        tracer.endSpan(spanId, {
          ...providerCorrelationAttributes(options),
          model: options.model,
          provider: 'openai',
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
   * Roadmap §2.1 classification for the raw-openai transport. The shared
   * string/status classifier already encodes this provider's mapping:
   * 429/rate_limit → rate_limit, overloaded → overloaded, 5xx →
   * provider_unavailable, ECONNRESET/ETIMEDOUT → transport, 400 schema →
   * schema_contract, 401/403 → authentication, refusal stop reasons →
   * policy_refusal.
   */
  classifyError(err: unknown, model: string): ProviderFailure {
    if (err instanceof ResponsesTerminalStatusError) {
      const kind: ProviderFailureKind =
        err.status === 'cancelled' ? 'cancelled' : 'provider_internal';
      const defaults = providerFailureKindDefaults(kind);
      return {
        kind,
        provider: 'openai',
        model,
        message: err.message,
        ...defaults,
      };
    }
    if (err instanceof EmptyTerminalResponseError) {
      const defaults = providerFailureKindDefaults('provider_internal');
      return {
        kind: 'provider_internal',
        provider: 'openai',
        model,
        message: err.message,
        ...defaults,
      };
    }
    return classifyProviderError(err, 'openai', model);
  }

  // ─── Core API Call ─────────────────────────────────────────────────────────

  private async callApi(options: ModelCallOptions): Promise<ModelCallResult> {
    if (process.env.ARGUS_OPENAI_API_MODE === 'chat') {
      return this.callChatCompletions(options);
    }

    try {
      return await this.callResponses(options);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (options.outputSchema && /schema|response_format|text\.format|json_schema/i.test(message)) {
        const schemaError = new Error(`[OpenAI] structured-output schema failed for ${options.callName}; refusing schema-less retry: ${message}`);
        if (err !== null && typeof err === 'object' &&
            (err as { toolEffectsCommitted?: unknown }).toolEffectsCommitted === true) {
          markToolEffectsCommitted(schemaError);
        }
        throw schemaError;
      }
      throw err;
    }
  }

  private buildTools(options: ModelCallOptions): ToolDefinition[] {
    const allTools: ToolDefinition[] = [...(options.tools ?? []), ...inspectionToolsForCall(options)];
    return allTools;
  }

  private async callResponses(options: ModelCallOptions): Promise<ModelCallResult> {
    const startMs = Date.now();
    const userPrompt = joinCacheableUserPrompt(options);
    const allTools = this.buildTools(options);
    const toolHandlers = new Map<string, ToolDefinition['handler']>();
    for (const t of allTools) {
      toolHandlers.set(t.name, t.handler);
    }

    const responseTools: OpenAIResponsesToolDef[] = allTools.map((t) => ({
      type: 'function',
      name: t.name,
      description: t.description,
      parameters: t.inputSchema,
      strict: false,
    }));

    const mappedEffort = options.effort ? mapEffort(options.effort) : null;
    const textFormat = options.outputSchema
      ? {
          format: {
            type: 'json_schema',
            name: 'argus_output',
            schema: normalizeJsonSchemaForOpenAI(options.outputSchema),
            strict: true,
          },
        }
      : undefined;

    const maxTurns = options.maxTurns ?? 1;
    const allToolCalls: ToolCallRecord[] = [];
    let totalInputTokens = 0;
    let totalOutputTokens = 0;
    let lastText = '';
    let stopReason: string | null = null;
    let turnCount = 0;
    let previousResponseId: string | undefined;
    let nextInput: unknown = [
      {
        role: 'user',
        content: userPrompt,
      },
    ];

    for (let turn = 0; turn < maxTurns; turn++) {
      turnCount++;

      const requestBody: Record<string, unknown> = {
        model: options.model,
        instructions: options.systemPrompt,
        input: nextInput,
        ...(previousResponseId ? { previous_response_id: previousResponseId } : {}),
        ...(responseTools.length > 0 ? { tools: responseTools, tool_choice: 'auto' } : {}),
        ...(mappedEffort ? { reasoning: { effort: mappedEffort } } : {}),
        ...(textFormat ? { text: textFormat } : {}),
      };

      // One request for this turn, with no adapter retry. The enclosing
      // multi-turn call is still one runner attempt pending continuation work.
      const client = await this.getClient();
      if (!client.responses?.create) {
        throw new Error('client.responses.create is unavailable');
      }
      const response: ResponsesCreateResponse = await observeProviderRequest(
        options,
        { operation: 'responses.create', visibility: 'direct' },
        () => withAbortableTimeout(
          (signal) => client.responses.create(requestBody, { signal }) as Promise<ResponsesCreateResponse>,
          PER_CALL_TIMEOUT_MS,
          `openai_responses_${options.callName}_turn${turn}`,
          options.signal,
        ),
        (value) => ({
          providerRequestId: value.id,
          usage: {
            input_tokens: value.usage?.input_tokens ?? 0,
            output_tokens: value.usage?.output_tokens ?? 0,
          },
          costUsd: estimateCost(
            options.model,
            value.usage?.input_tokens ?? 0,
            value.usage?.output_tokens ?? 0,
          ),
        }),
      ).catch((err: unknown) => {
        // A tool handler in an earlier turn may have committed an effect;
        // the runner must not replay this call after that point.
        throw allToolCalls.length > 0 ? markToolEffectsCommitted(err) : err;
      });

      // §2.4: a non-completed terminal status is a typed coverage failure,
      // never an empty "completed" lane.
      if (response.status === 'failed' || response.status === 'cancelled') {
        throw new ResponsesTerminalStatusError(
          response.status,
          (response as { error?: { message?: string } }).error?.message ??
            response.incomplete_details?.reason,
        );
      }

      previousResponseId = response.id;
      totalInputTokens += response.usage?.input_tokens ?? 0;
      totalOutputTokens += response.usage?.output_tokens ?? 0;
      stopReason = response.incomplete_details?.reason ?? response.status ?? null;

      const refusal = extractResponsesRefusal(response);
      if (refusal) {
        stopReason = 'refusal';
        lastText = refusal;
        break;
      }
      const text = extractResponsesText(response);
      if (text) lastText = text;

      const functionCalls = (response.output ?? []).filter(isResponsesFunctionCall);
      if (functionCalls.length === 0) {
        break;
      }

      const toolOutputs: Array<{ type: 'function_call_output'; call_id: string; output: string }> = [];
      for (const call of functionCalls) {
        const handler = toolHandlers.get(call.name);
        let parsedArgs: Record<string, unknown> | null;
        try {
          parsedArgs = JSON.parse(call.arguments || '{}') as Record<string, unknown>;
        } catch {
          parsedArgs = null;
        }

        let output: string;
        if (!parsedArgs) {
          output = `Error: malformed JSON arguments for tool '${call.name}'`;
        } else if (handler) {
          let result: ToolResult;
          try {
            result = await handler(parsedArgs);
          } catch (error) {
            // The handler may have committed an effect before rejecting. The
            // runner and Responses→Chat compatibility fallback must not replay
            // the bounded task after this point.
            throw markToolEffectsCommitted(error);
          }
          output = result.content.map((c) => c.text).join('\n');
          allToolCalls.push({
            toolName: call.name,
            input: parsedArgs,
          });
        } else {
          output = `Error: unknown tool '${call.name}'`;
        }
        toolOutputs.push({
          type: 'function_call_output',
          call_id: call.call_id,
          output,
        });
      }

      nextInput = toolOutputs;
      if (turn === maxTurns - 1) stopReason = 'max_turns';
    }

    // §2.4: an empty terminal response (no text, no tool calls) is a typed
    // coverage failure — mirrors the Kimi adapter's empty-terminal guard.
    // 'max_output_tokens' is truncation, which downstream machinery handles.
    if (!lastText.trim() && allToolCalls.length === 0 && stopReason !== 'max_output_tokens') {
      throw new EmptyTerminalResponseError('responses', stopReason);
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
      sessionId: previousResponseId ?? null,
      numTurns: turnCount,
      providerStatus: stopReason,
      diagnostics: {
        api: 'responses',
        tool_calls: allToolCalls.length,
      },
    };
  }

  private async callChatCompletions(options: ModelCallOptions): Promise<ModelCallResult> {
    const startMs = Date.now();
    const userPrompt = joinCacheableUserPrompt(options);

    // Collect all available tools: user-provided + file tools if cwd is set
    const allTools = this.buildTools(options);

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
      { role: 'user', content: userPrompt },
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

      // One request for this turn, with no adapter retry. The enclosing
      // multi-turn call is still one runner attempt pending continuation work.
      const client = await this.getClient();
      const response: ChatCompletionResponse = await observeProviderRequest(
        options,
        { operation: 'chat.completions.create', visibility: 'direct' },
        () => withAbortableTimeout(
          (signal) => client.chat.completions.create(requestBody, { signal }) as Promise<ChatCompletionResponse>,
          PER_CALL_TIMEOUT_MS,
          `openai_${options.callName}_turn${turn}`,
          options.signal,
        ),
        (value) => ({
          providerRequestId: value.id,
          usage: {
            input_tokens: value.usage?.prompt_tokens ?? 0,
            output_tokens: value.usage?.completion_tokens ?? 0,
          },
          costUsd: estimateCost(
            options.model,
            value.usage?.prompt_tokens ?? 0,
            value.usage?.completion_tokens ?? 0,
          ),
        }),
      ).catch((err: unknown) => {
        // A tool handler in an earlier turn may have committed an effect;
        // the runner must not replay this call after that point.
        throw allToolCalls.length > 0 ? markToolEffectsCommitted(err) : err;
      });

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
          let parsedArgs: Record<string, unknown> | null;
          try {
            parsedArgs = JSON.parse(tc.function.arguments);
          } catch {
            parsedArgs = null;
          }

          if (!parsedArgs) {
            toolResultText = `Error: malformed JSON arguments for tool '${toolName}'`;
          } else {
            let result: ToolResult;
            try {
              result = await handler(parsedArgs);
            } catch (error) {
              throw markToolEffectsCommitted(error);
            }
            toolResultText = result.content.map((c) => c.text).join('\n');

            // Record for Argus's findings collection
            allToolCalls.push({
              toolName,
              input: parsedArgs,
            });
          }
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
      if (turn === maxTurns - 1) stopReason = 'max_turns';
      if (stopReason === 'stop') {
        break;
      }
    }

    // §2.4: an empty terminal response (no text, no tool calls) is a typed
    // coverage failure — mirrors the Kimi adapter's empty-terminal guard.
    // 'length' is truncation, which downstream machinery handles.
    if (!lastText.trim() && allToolCalls.length === 0 && stopReason !== 'length') {
      throw new EmptyTerminalResponseError('chat', stopReason);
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
        // Runner-level retries own the physical-attempt budget and ledger.
        // The SDK defaults to two invisible retries unless explicitly disabled.
        const client = new OpenAI({ maxRetries: 0 }); // reads OPENAI_API_KEY from env
        this.capacityClient = client;
        return client;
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

function isResponsesFunctionCall(item: unknown): item is ResponsesFunctionCall {
  if (!item || typeof item !== 'object') return false;
  const record = item as Record<string, unknown>;
  return (
    record.type === 'function_call' &&
    typeof record.call_id === 'string' &&
    typeof record.name === 'string' &&
    typeof record.arguments === 'string'
  );
}

function extractResponsesText(response: ResponsesCreateResponse): string {
  if (typeof response.output_text === 'string' && response.output_text.length > 0) {
    return response.output_text;
  }

  const parts: string[] = [];
  for (const item of response.output ?? []) {
    if (!item || typeof item !== 'object') continue;
    const record = item as ResponsesOutputMessage;
    if (record.type !== 'message' || !Array.isArray(record.content)) continue;
    for (const content of record.content) {
      if (typeof content.text === 'string') {
        parts.push(content.text);
      }
    }
  }
  return parts.join('\n');
}

function extractResponsesRefusal(response: ResponsesCreateResponse): string {
  const parts: string[] = [];
  for (const item of response.output ?? []) {
    if (!item || typeof item !== 'object') continue;
    const record = item as ResponsesOutputMessage;
    if (record.type !== 'message' || !Array.isArray(record.content)) continue;
    for (const content of record.content) {
      const candidate = content as { refusal?: unknown };
      if (typeof candidate.refusal === 'string' && candidate.refusal.trim()) {
        parts.push(candidate.refusal.trim());
      }
    }
  }
  return parts.join('\n');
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
