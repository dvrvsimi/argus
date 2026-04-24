/**
 * Anthropic Provider
 *
 * Wraps @anthropic-ai/claude-agent-sdk with provider interface.
 * Supports Claude Agent SDK features such as effort levels, built-in tools,
 * MCP servers, and Agent-SDK session reuse.
 */

import { query, type Query } from '@anthropic-ai/claude-agent-sdk';
import type {
  ModelProvider,
  ModelCallOptions,
  ModelCallResult,
  ToolCallRecord,
} from './types.js';
import type { Tracer } from '../trace/tracer.js';

// ─── Retry Configuration ────────────────────────────────────────────────────

const MAX_RETRIES = 5;
const INITIAL_BACKOFF_MS = 30_000; // 30s — Max subscription is rate-limited
const PER_CALL_TIMEOUT_MS = 600_000; // 10 min hard timeout per attempt (large codebases need more time)

function isRetryable(err: unknown): boolean {
  if (err instanceof Error) {
    const msg = err.message;
    return (
      msg.includes('429') ||
      msg.includes('rate_limit') ||
      msg.includes('overloaded') ||
      msg.includes('529') ||
      msg.includes('timeout') ||
      msg.includes('ECONNRESET') ||
      msg.includes('ETIMEDOUT')
    );
  }
  return false;
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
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

// ─── Anthropic Provider ─────────────────────────────────────────────────────

export class AnthropicProvider implements ModelProvider {
  readonly name = 'anthropic';

  supportsModel(model: string): boolean {
    return model.startsWith('claude-');
  }

  supportsEffort(): boolean {
    return true;
  }

  supportsBuiltInTools(): boolean {
    return true;
  }

  async call(
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ModelCallResult> {
    const startMs = Date.now();
    let spanId: string | undefined;

    if (tracer && parentSpanId) {
      spanId = tracer.startSpan('agent_call', options.callName, parentSpanId);
    }

    const textParts: string[] = [];
    const toolCalls: ToolCallRecord[] = [];
    let costUsd = 0;
    let usage = { input_tokens: 0, output_tokens: 0 };
    let sessionId: string | null = null;
    let stopReason: string | null = null;
    let numTurns = 0;
    let successfulAttempt = 0;

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      if (attempt > 0) {
        const backoffMs = INITIAL_BACKOFF_MS * Math.pow(2, attempt - 1);
        console.error(`[RETRY] Attempt ${attempt + 1}/${MAX_RETRIES + 1}, waiting ${backoffMs / 1000}s...`);
        await sleep(backoffMs);
        // Reset collectors for retry
        textParts.length = 0;
        toolCalls.length = 0;
        costUsd = 0;
        usage = { input_tokens: 0, output_tokens: 0 };
        sessionId = null;
        stopReason = null;
        numTurns = 0;
      }

      try {
        const consumeResult = async (): Promise<void> => {
          // Built-in tools to enable when cwd is set
          const builtInTools = options.cwd ? ['Read', 'Grep', 'Glob'] : [];

          // allowedTools is constructed by sdk-client and passed here.
          // We add built-in tools since they also need to be in the allowlist.
          const allAllowedTools = [
            ...(options.allowedTools ?? []),
            ...builtInTools,
          ];

          // MCP servers are passed directly from options
          // Type assertion needed because ModelCallOptions.mcpServers is Record<string, unknown>
          // but SDK expects specific McpServerConfig types. Callers provide correctly typed configs.
          const hasMcpServers = options.mcpServers && Object.keys(options.mcpServers).length > 0;

          const q: Query = query({
            prompt: options.prompt,
            options: {
              model: options.model,
              systemPrompt: options.systemPrompt,
              tools: builtInTools,
              mcpServers: hasMcpServers ? (options.mcpServers as any) : undefined,
              allowedTools: allAllowedTools,
              maxTurns: options.maxTurns ?? 1,
              permissionMode: 'dontAsk',
              ...(options.cwd ? { cwd: options.cwd } : {}),
              ...(options.effort ? { effort: options.effort } : {}),
              ...(options.resume ? { resume: options.resume } : {}),
              ...(options.maxBudgetUsd ? { maxBudgetUsd: options.maxBudgetUsd } : {}),
            },
          });

          for await (const message of q) {
            switch (message.type) {
              case 'assistant': {
                // Capture session ID for resumable sessions
                sessionId = message.session_id ?? sessionId;
                if (message.message?.content) {
                  for (const block of message.message.content) {
                    if (block.type === 'text' && 'text' in block) {
                      textParts.push(block.text as string);
                    }
                    if (block.type === 'tool_use' && 'name' in block) {
                      toolCalls.push({
                        toolName: block.name as string,
                        input: (block.input as Record<string, unknown>) ?? {},
                      });
                    }
                  }
                }
                break;
              }

              case 'result': {
                costUsd = message.total_cost_usd ?? 0;
                numTurns = (message.num_turns as number) ?? 0;
                stopReason = (message.stop_reason as string) ?? null;

                if (message.usage) {
                  usage = {
                    input_tokens: message.usage.input_tokens ?? 0,
                    output_tokens: message.usage.output_tokens ?? 0,
                  };
                }

                if (message.subtype === 'success') {
                  if (textParts.length === 0 && message.result) {
                    textParts.push(message.result);
                  }
                } else {
                  const errorDetail = message.subtype ?? 'unknown_error';
                  console.error(
                    `[SDK] Call '${options.callName}' ended with ${errorDetail}` +
                    (stopReason ? ` (stop_reason: ${stopReason})` : ''),
                  );
                }
                break;
              }

              default:
                break;
            }
          }
        };

        await withTimeout(consumeResult(), PER_CALL_TIMEOUT_MS, options.callName);
        successfulAttempt = attempt;
        break;
      } catch (err) {
        if (!isRetryable(err) || attempt === MAX_RETRIES) {
          const errorMsg = err instanceof Error ? err.message : String(err);
          if (spanId && tracer) {
            tracer.endSpan(spanId, { error: errorMsg, retries: attempt });
          }
          throw err;
        }
        console.error(
          `[RETRY] ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    const durationMs = Date.now() - startMs;

    if (spanId && tracer) {
      tracer.endSpan(spanId, {
        model: options.model,
        effort: options.effort,
        token_usage: usage,
        cost_usd: costUsd,
        stop_reason: stopReason,
        findings_count: toolCalls.filter(
          (t) => t.toolName === 'mcp__argus__report_finding',
        ).length,
        retries: successfulAttempt,
      });
    }

    return {
      text: textParts.join('\n'),
      toolCalls,
      costUsd,
      usage,
      durationMs,
      stopReason,
      sessionId,
      numTurns,
    };
  }
}
