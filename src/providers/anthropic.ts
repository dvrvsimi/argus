/**
 * Anthropic Provider
 *
 * Wraps @anthropic-ai/claude-agent-sdk with provider interface.
 * This path uses the Claude Agent SDK which runs Claude Code as a
 * subprocess and authenticates via the user's Claude Max OAuth session
 * (NOT ANTHROPIC_API_KEY). Costs flow through the Max subscription, not
 * per-token API billing. Do NOT migrate this provider to @anthropic-ai/sdk
 * — that would silently switch billing to per-token API mode.
 *
 * Supports Claude Agent SDK features such as effort levels, built-in tools,
 * MCP servers, session resume, abort control, and structured outputs.
 */

import { AbortError, createSdkMcpServer, query, tool as sdkTool, type Query } from '@anthropic-ai/claude-agent-sdk';
import { z } from 'zod';
import type {
  ModelProvider,
  ModelCallOptions,
  ModelCallResult,
  ToolCallRecord,
  ToolDefinition,
} from './types.js';
import {
  joinCacheableUserPrompt,
  linkAbortSignal,
  observeProviderRequest,
  providerCorrelationAttributes,
  inspectionToolsForCall,
} from './transport-helpers.js';
import type { Tracer } from '../trace/tracer.js';
import { envPositiveInt } from '../utils/env.js';
import {
  attachProviderFailure,
  classifyProviderError,
  providerFailureKindDefaults,
  type ProviderFailure,
} from './outcomes.js';

// ─── Retry / Timeout Configuration ──────────────────────────────────────────
//
// Design: streaming-activity (idle) timer, NOT a hard wall-clock from call
// start. A `maxTurns=40` hunter at `effort=max` can legitimately need >10 min
// of model+tool-use work while continuously producing messages. Killing it on
// wall-clock and retrying with full backoff burned 25+ min per failed hunter
// and stalled audits indefinitely. The streaming SDK yields a message on
// every assistant chunk, tool_use, tool_result, and final result — so "no
// message for N seconds" is a real stall, while a stream of messages is
// healthy work.
//
// On idle/hard-ceiling, we now `abortController.abort()` so the SDK tears
// down the subprocess cleanly. Without this, the subprocess can keep running
// after we abandon the iterator.
//
// We also separate retry policy by error class:
//   - rate-limit / overloaded (429/529): retry with backoff, these are
//     transient on the provider side.
//   - network errors (ECONNRESET/ETIMEDOUT): retry once.
//   - idle-timeout / hard-ceiling / abort: DO NOT retry. The same inputs
//     will produce the same stall; let the orchestrator fall back to a
//     lower effort / a different hunter / abort the round.
//
// Backoff: 5s base (was 15s). Claude Max OAuth billing means we don't pay
// per-token, so there's no prompt-cache TTL to preserve across retries.
// Faster recovery beats slower.

const IDLE_TIMEOUT_MS = envPositiveInt('ARGUS_IDLE_TIMEOUT_MS') ?? 300_000; // 5 min baseline (low/medium effort)
const HARD_CEILING_MS = envPositiveInt('ARGUS_HARD_CEILING_MS') ?? 2_700_000; // 45 min absolute
// Meta-hunters (chain-hunter / path-hunter / slot-graph / adversarial) run at
// max effort with generous turn headroom (metaHunterMaxTurns ≈ 70). A thrashing
// chain-hunter can otherwise burn the full 45-min global ceiling for zero
// output — run11 saw hunter_chain-hunter_meta_b0 hit 2700s with $0 and 0
// candidates. Cap any `_meta_` call at a shorter wall-clock budget (still
// generous for legit deep composition). This ALSO serves as the wall-clock
// watchdog when partial-message heartbeats are unavailable (blind-mode idle
// fallback). Tunable via ARGUS_META_HARD_CEILING_MS.
//
// Raised 25 min → 40 min (polymarket-run2): the slot-graph batch-0 call hit the
// 1500s (25 min) ceiling and was killed mid-extraction, and chain-hunter
// batch-1 ran long while STILL streaming partials (668 partial events) — i.e.
// it was making real progress, not stuck, but the 25-min meta ceiling capped
// it anyway, leaving ~half the chain surface uncovered. 40 min gives a
// genuinely-long-but-progressing meta call room to finish while staying below
// the 45-min global net (a meta call that needs >40 min is almost certainly
// stuck and the global ceiling still catches it).
const META_HARD_CEILING_MS = envPositiveInt('ARGUS_META_HARD_CEILING_MS') ?? 2_400_000; // 40 min
// Physical retries are owned by ProviderCallRunner. This adapter issues one
// Agent-SDK query per runner attempt and performs no hidden retry; the SDK may
// still make multiple model turns inside that query until runner-visible
// per-turn accounting is implemented.

/**
 * The Agent SDK ended the call with a non-success result subtype
 * (error_max_turns, error_during_execution, error_max_budget_usd). Thrown so
 * the runner records a typed coverage failure instead of an empty
 * "completed" lane (roadmap §2.1/§2.4).
 */
class AnthropicErrorTermination extends Error {
  constructor(
    readonly subtype: string,
    readonly resultStopReason: string | null,
  ) {
    super(
      `Anthropic agent call terminated without success: ${subtype}` +
        (resultStopReason ? ` (stop_reason: ${resultStopReason})` : ''),
    );
    this.name = 'AnthropicErrorTermination';
  }
}

function isAnthropicErrorTermination(err: unknown): err is AnthropicErrorTermination {
  return err instanceof AnthropicErrorTermination;
}

/**
 * Scale the idle-streaming timeout by effort. High/xhigh/max engage deep
 * thinking that legitimately has multi-minute gaps between streamed
 * messages — the 3-min baseline kills them mid-think.
 *
 * History:
 *   - Audit `4ca5ef50` (run 3): baseline 180s killed 8/12 hunter calls.
 *     Introduced 1×/2×/3×/5× scaling.
 *   - Audit `38734108` (new run, post-fix): still saw 3 timeouts at the
 *     scaled ceilings (540s on xhigh, 900s on max, 180s on
 *     precision-boundaries at medium). Bumping multipliers further.
 *
 * Current multipliers — tuned to absorb the longest known good run:
 *   `low`     1×   ( 3 min) — recon-class, single response
 *   `medium`  2×   ( 6 min) — was 1×; precision-boundaries timed out at 180s
 *   `high`    3×   ( 9 min) — was 2×
 *   `xhigh`   6×   (18 min) — was 3×; observed 540s timeout on xhigh
 *   `max`    10×   (30 min) — was 5×; observed 900s timeout on max
 *
 * Hard ceiling (45 min by default) remains the absolute safety net. A
 * hunter that legitimately needs >30 min of silence between messages is
 * almost certainly stuck, and the hard ceiling will catch it.
 */
function idleTimeoutForEffort(effort: string | undefined): number {
  switch (effort) {
    case 'max':
      return IDLE_TIMEOUT_MS * 10; // 30 min between streamed messages
    case 'xhigh':
      return IDLE_TIMEOUT_MS * 6;  // 18 min
    case 'high':
      return IDLE_TIMEOUT_MS * 3;  // 9 min
    case 'medium':
      return IDLE_TIMEOUT_MS * 2;  // 6 min
    case 'low':
    default:
      return IDLE_TIMEOUT_MS;      // 3 min baseline
  }
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

function isIdleTimeout(err: unknown): boolean {
  const m = errorMessage(err);
  return m.startsWith('idle-timeout:') || m.startsWith('hard-ceiling:');
}

function isAborted(err: unknown): boolean {
  if (err instanceof AbortError) return true;
  const m = errorMessage(err);
  return m.includes('AbortError') || m.includes('aborted') || m.includes('AbortSignal');
}

// ─── Scoped file-tool MCP server (roadmap §1.3) ─────────────────────────────
//
// When an access policy is attached to the call, the unrestricted SDK
// built-in Read/Grep/Glob are DISABLED and the Argus-owned scope-enforcing
// variants (utils/file-tools.ts createScopedFileTools) are exposed instead
// through an in-process SDK MCP server — the same mechanism engine/tools.ts
// uses for report_finding. Tool policy logic lives in the file-tools layer;
// this is only the SDK-shaped wiring.

const SCOPED_FILE_TOOL_SERVER = 'argus_scope';
const SCOPED_FILE_TOOL_NAMES = ['Read', 'Grep', 'Glob'].map(
  (name) => `mcp__${SCOPED_FILE_TOOL_SERVER}__${name}`,
);

const ScopedReadShape = {
  file_path: z.string().describe('Path to the file to read.'),
  offset: z.number().optional().describe('1-indexed line number to start reading from.'),
  limit: z.number().optional().describe('Maximum number of lines to read (max 2000).'),
  max_bytes: z.number().optional().describe('Maximum bytes in the returned bounded range.'),
  byte_offset: z.number().optional().describe('Zero-based byte offset for long-line fragments; follow returned nextByteOffset.'),
  source_hash: z.string().optional().describe('Expected full-source SHA256 when continuing an earlier read.'),
};

const ScopedGrepShape = {
  pattern: z.string().describe('Regex pattern to search for.'),
  path: z.string().optional().describe('File or directory to search in.'),
  glob: z.string().optional().describe('Glob filter for files.'),
  output_mode: z
    .enum(['content', 'files_with_matches', 'count'])
    .optional()
    .describe('Whether to return matching lines, matching file paths, or counts.'),
  head_limit: z.number().optional().describe('Maximum results per bounded page; 0 uses the safe default.'),
  offset: z.number().optional().describe('Number of leading results to skip.'),
  cursor: z.string().optional().describe('Opaque next_cursor from the same query and inspection session.'),
  type: z.string().optional().describe('File type filter.'),
  '-B': z.number().optional().describe('Context-line requests are rejected by the structured broker.'),
  '-A': z.number().optional().describe('Context-line requests are rejected by the structured broker.'),
  '-C': z.number().optional().describe('Context-line requests are rejected by the structured broker.'),
  context: z.number().optional().describe('Context-line requests are rejected by the structured broker.'),
  multiline: z.boolean().optional().describe('Multiline requests are rejected by the structured broker.'),
  '-i': z.boolean().optional().describe('Case-insensitive search.'),
  '-n': z.boolean().optional().describe('Show line numbers in content mode.'),
};

const ScopedGlobShape = {
  pattern: z.string().describe('Glob pattern to match.'),
  path: z.string().optional().describe('Directory to search in.'),
  head_limit: z.number().optional().describe('Maximum paths per bounded page.'),
  cursor: z.string().optional().describe('Opaque next_cursor from this exact query and inspection session.'),
};

function createScopedFileToolServer(defs: ToolDefinition[]) {
  const shapes = {
    Read: ScopedReadShape,
    Grep: ScopedGrepShape,
    Glob: ScopedGlobShape,
  } as const;
  const tools = defs.map((def) =>
    sdkTool(
      def.name,
      def.description,
      shapes[def.name as keyof typeof shapes],
      async (args) => {
        const result = await def.handler(args as Record<string, unknown>);
        return {
          content: result.content.map((c) => ({ type: 'text' as const, text: c.text })),
          ...(result.isError ? { isError: true } : {}),
        };
      },
    ),
  );
  return createSdkMcpServer({
    name: SCOPED_FILE_TOOL_SERVER,
    version: '1.0.0',
    tools,
  });
}

// ─── Anthropic Provider ─────────────────────────────────────────────────────

export class AnthropicProvider implements ModelProvider {
  readonly name = 'anthropic';

  contextCapacityTrusted(): boolean {
    // settingSources:[] excludes user/project settings, but does not pin the
    // SDK's effective managed model mapping, context or subscription limits.
    // Even an API key cannot establish the effective runtime model identity.
    // Keep capacity conservative until a runtime-bound attestation exists.
    return false;
  }

  supportsModel(model: string): boolean {
    return model.startsWith('claude-');
  }

  supportsEffort(): boolean {
    return true;
  }

  supportsBuiltInTools(): boolean {
    return true;
  }

  defaultModelForRole(role: import('./types.js').ProviderRole): string {
    if (role === 'recon') return 'claude-haiku-4-5-20251001';
    if (role === 'meta_hunter') return 'claude-opus-4-7';
    return 'claude-sonnet-4-6';
  }

  supportsStructuredOutput(): boolean { return true; }
  // Arbitrary ToolDefinition handlers are not bridged into the Agent SDK;
  // callers must supply MCP servers on this transport.
  supportsCustomTools(): boolean { return false; }
  supportsMcpServers(): boolean { return true; }
  supportsNativeFileInspection(): boolean { return true; }
  supportsInspectionAuthority(): boolean { return true; }
  isAvailable(): boolean { return true; }
  effectiveEffort(_model: string, requested: import('./types.js').EffortLevel): import('./types.js').EffortLevel {
    return requested;
  }

  /**
   * Roadmap §2.1 classification. This provider's specifics: the idle/hard-
   * ceiling watchdog produces deadline_exceeded, bare aborts are cancelled;
   * everything else defers to the shared string/status classifier, which
   * already mirrors this provider's retry classes (rate_limit/overloaded,
   * transport, policy_refusal).
   */
  classifyError(err: unknown, model: string): ProviderFailure {
    if (isAnthropicErrorTermination(err)) {
      const defaults = providerFailureKindDefaults('provider_internal');
      return {
        kind: 'provider_internal',
        provider: 'anthropic',
        model,
        message: errorMessage(err),
        ...defaults,
      };
    }
    if (isIdleTimeout(err)) {
      const defaults = providerFailureKindDefaults('deadline_exceeded');
      return {
        kind: 'deadline_exceeded',
        provider: 'anthropic',
        model,
        message: errorMessage(err),
        ...defaults,
      };
    }
    if (isAborted(err)) {
      const defaults = providerFailureKindDefaults('cancelled');
      return {
        kind: 'cancelled',
        provider: 'anthropic',
        model,
        message: errorMessage(err),
        ...defaults,
      };
    }
    return classifyProviderError(err, 'anthropic', model);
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

    // Mutable result collectors for the single SDK query this call executes
    // (physical retries are owned by ProviderCallRunner, not this adapter).
    const textParts: string[] = [];
    const toolCalls: ToolCallRecord[] = [];
    let costUsd = 0;
    let usage: ModelCallResult['usage'] = { input_tokens: 0, output_tokens: 0 };
    let sessionId: string | null = null;
    let stopReason: string | null = null;
    let numTurns = 0;
    // Stream-event keepalive counter. When includePartialMessages is
    // enabled, every API stream event (text_delta, thinking_delta,
    // input_json_delta, ping) arrives as a `stream_event` message and
    // resets the idle watchdog. Tracked here so we can surface a
    // diagnostic on call-end ("keepalive: N partial events received")
    // and confirm the fix is actually doing its job in trace logs.
    let partialEventCount = 0;
    // Total iterator messages consumed (assistant/tool_result/result/etc.,
    // excluding partial stream_events). Used by the blind-mode idle fallback:
    // if we've seen messages but zero partials, heartbeats aren't being
    // honored and the idle watchdog must defer to the wall-clock ceiling.
    let messageCount = 0;

    // Hoisted closure over the collectors above; executes exactly one SDK
    // query per logical call.
    const consumeResult = async (abortController: AbortController): Promise<void> => {
      // Scope enforcement (roadmap §1.3): when an access policy is attached,
      // the unrestricted SDK built-in Read/Grep/Glob are replaced by the
      // Argus-owned scoped tools, served over an in-process MCP server.
      // No policy ⇒ today's whole-repo built-in behavior (non-orchestrator
      // call paths).
      const scopedServer =
        options.inspection?.mode === 'brokered' || (!options.inspection && options.accessPolicy && options.cwd)
          ? createScopedFileToolServer(inspectionToolsForCall(options))
          : null;
      const scopedToolNames = scopedServer ? SCOPED_FILE_TOOL_NAMES : [];

      // Built-in tools to enable when cwd is set (skipped when scoped tools
      // are active — the built-ins have no per-path scope restriction).
      const builtInTools = !options.inspection && options.cwd && !scopedServer ? ['Read', 'Grep', 'Glob'] : [];

      // allowedTools is constructed by sdk-client and passed here.
      // We add built-in tools since they also need to be in the allowlist.
      const allAllowedTools = [
        ...(options.allowedTools ?? []),
        ...builtInTools,
        ...scopedToolNames,
      ];

      // MCP servers are passed directly from options.
      // Type assertion needed because ModelCallOptions.mcpServers is
      // Record<string, unknown> but SDK expects specific McpServerConfig
      // types. Callers provide correctly typed configs.
      const mcpServers = {
        ...(options.mcpServers ?? {}),
        ...(scopedServer ? { [SCOPED_FILE_TOOL_SERVER]: scopedServer } : {}),
      };
      const hasMcpServers = Object.keys(mcpServers).length > 0;

      const effectiveMaxTurns = options.maxTurns ?? 1;
      if (process.env.ARGUS_DEBUG_TURNS === 'true') {
        console.error(
          `[SDK CALL] call=${options.callName} model=${options.model} maxTurns=${effectiveMaxTurns} ` +
            `cwd=${options.cwd ? 'set' : 'unset'} builtIn=[${builtInTools.join(',')}] ` +
            `allowed=[${allAllowedTools.join(',')}] mcp=${hasMcpServers ? 'yes' : 'no'} ` +
            `effort=${options.effort ?? 'default'}`,
        );
      }

      // Only force strict JSON-schema output when this is a NON-tool-using
      // single-response call. Tool-using calls (hunters, falsifier, etc.)
      // use MCP/built-in tools to act and report; constraining their final
      // response to a schema fights the tool-use loop and causes timeouts.
      // The narrow case where this matters is recon-style synthesis calls
      // that emit one structured JSON. Heuristic: forward outputFormat only
      // when the call has no MCP servers AND no built-in tools registered.
      const isToolUsingCall = hasMcpServers || builtInTools.length > 0;
      const forwardOutputFormat = options.outputSchema && !isToolUsingCall;

      // Claude Agent SDK subprocess path. The SDK constructs the user
      // message internally and manages its own prompt caching at the
      // tooluse-loop granularity — we cannot pass cache_control breakpoints
      // through to it. When the caller provided `cacheableUserPrefix`,
      // join prefix + tail back into a single string so the SDK sees the
      // same total prompt content it would have received if no split
      // happened. The cache benefit (~$3-4/Midnight-run) only realizes on
      // the claude-direct provider path; this provider just stays
      // semantically equivalent.
      const promptForSdk = joinCacheableUserPrompt(options);
      const q: Query = query({
        prompt: promptForSdk,
        options: {
          abortController,
          model: options.model,
          systemPrompt: options.systemPrompt,
          // The SDK's query() default loads user/project/local settings,
          // including CLAUDE.md from `cwd`. Audit repositories are untrusted
          // evidence and must not be allowed to inject developer guidance or
          // hooks into the hunter. Argus supplies its complete system prompt,
          // tools, and permissions explicitly, so filesystem settings are not
          // needed for these embedded model calls.
          settingSources: [],
          tools: builtInTools,
          mcpServers: hasMcpServers ? (mcpServers as any) : undefined,
          allowedTools: allAllowedTools,
          maxTurns: effectiveMaxTurns,
          permissionMode: 'dontAsk',
          // Heartbeat for the idle watchdog. Without this, extended-
          // thinking blocks produce ZERO iterator yields — the SDK only
          // emits `assistant` / `result` messages at content-block
          // boundaries, so a 5-minute internal think looks identical to
          // a stuck subprocess. `includePartialMessages: true` forwards
          // every raw API stream event (text_delta, thinking_delta,
          // ping, content_block_*) as `SDKPartialAssistantMessage`
          // events. Every yield resets our idle timer at line 322 →
          // the watchdog now sees real activity during thinking.
          //
          // No extra tokens / billing — partial messages are wire-level
          // multiplexing of the same API stream, not additional API
          // calls.
          //
          // Opt out via ARGUS_DISABLE_PARTIAL_MESSAGES=1 if a future
          // SDK release changes the event semantics in a breaking way.
          includePartialMessages:
            process.env.ARGUS_DISABLE_PARTIAL_MESSAGES !== '1',
          ...(options.cwd ? { cwd: options.cwd } : {}),
          ...(options.effort ? { effort: options.effort } : {}),
          ...(options.resume ? { resume: options.resume } : {}),
          ...(options.maxBudgetUsd ? { maxBudgetUsd: options.maxBudgetUsd } : {}),
          ...(forwardOutputFormat
            ? {
                outputFormat: {
                  type: 'json_schema' as const,
                  schema: options.outputSchema as Record<string, unknown>,
                },
              }
            : {}),
        },
      });

      // Manual iteration so we can race each next() against an idle timer.
      // The streaming SDK yields a message on every assistant chunk, tool
      // call, tool result, and final result — every yield is evidence the
      // call is making progress, and resets the idle timer.
      //
      // On idle / hard-ceiling, we abort the AbortController which signals
      // the SDK to tear down the subprocess. The iterator then surfaces an
      // AbortError, which we re-throw as our typed idle/ceiling error so
      // the retry logic can classify it correctly.
      const iterator = q[Symbol.asyncIterator]();
      const callStartMs = Date.now();
      let timedOutReason: string | null = null;
      // Meta-hunter calls get a tighter ceiling than the global safety net so a
      // thrashing chain-hunter can't burn 45 min for zero output (run11).
      const isMetaCall = options.callName.includes('_meta_');
      const effectiveCeilingMs = isMetaCall
        ? Math.min(HARD_CEILING_MS, META_HARD_CEILING_MS)
        : HARD_CEILING_MS;

      try {
        while (true) {
          const elapsedMs = Date.now() - callStartMs;
          const remainingCeilingMs = effectiveCeilingMs - elapsedMs;
          if (remainingCeilingMs <= 0) {
            timedOutReason = `hard-ceiling: ${options.callName} exceeded ${effectiveCeilingMs / 1000}s total`;
            abortController.abort();
            throw new Error(timedOutReason);
          }
          // Idle budget for THIS message: shorter of the effort-scaled idle
          // window or the remaining hard-ceiling budget. The ceiling is
          // the absolute safety net; the idle window catches real stalls.
          // Scaling avoids killing deep-thinking xhigh/max hunters whose
          // legitimate streaming gaps exceed the baseline.
          //
          // BLIND-MODE FALLBACK (polymarket-run1): when the SDK does NOT
          // honor includePartialMessages, ZERO stream_event heartbeats arrive
          // during extended thinking, so the idle watchdog can't tell a
          // deep-thinking call from a stuck one — it killed legitimate hunters
          // at 360s/540s ("partial events seen: 0"). Once we've consumed at
          // least one message AND still seen zero partials, we KNOW heartbeats
          // aren't flowing on this SDK version, so the idle window is
          // meaningless: fall back to a wall-clock-only watchdog (idle budget =
          // remaining hard-ceiling) so long legitimate calls survive. When
          // partials ARE flowing, a gap really is a stall and we keep the
          // effort-scaled idle window. Override the fallback with
          // ARGUS_FORCE_IDLE_WATCHDOG=1 (always honor the idle window).
          const heartbeatsUnavailable =
            process.env.ARGUS_FORCE_IDLE_WATCHDOG !== '1' &&
            messageCount > 0 &&
            partialEventCount === 0;
          const idleBudgetMs = heartbeatsUnavailable
            ? remainingCeilingMs
            : Math.min(idleTimeoutForEffort(options.effort), remainingCeilingMs);

          let idleTimer: ReturnType<typeof setTimeout> | undefined;
          const idle = new Promise<never>((_, reject) => {
            idleTimer = setTimeout(() => {
              timedOutReason = heartbeatsUnavailable
                ? `hard-ceiling: ${options.callName} no activity for ${idleBudgetMs / 1000}s with ` +
                  `partial-message heartbeats unavailable (wall-clock watchdog; raise ` +
                  `ARGUS_HARD_CEILING_MS / ARGUS_META_HARD_CEILING_MS if legitimate)`
                : `idle-timeout: ${options.callName} no streaming activity for ${idleBudgetMs / 1000}s ` +
                  `(partial events seen: ${partialEventCount}` +
                  `${
                    partialEventCount === 0
                      ? '; includePartialMessages may not be honored by this SDK version'
                      : ''
                  })`;
              // Abort first so the subprocess actually stops; then reject.
              abortController.abort();
              reject(new Error(timedOutReason));
            }, idleBudgetMs);
          });

          let step: IteratorResult<unknown>;
          try {
            step = (await Promise.race([
              iterator.next(),
              idle,
            ])) as IteratorResult<unknown>;
          } finally {
            if (idleTimer) clearTimeout(idleTimer);
          }

          if (step.done) break;
          const message = step.value as Record<string, any>;

          // Count every non-partial message. Drives the blind-mode idle
          // fallback: messages flowing but zero partials ⇒ heartbeats not
          // honored ⇒ defer the idle window to the wall-clock ceiling.
          if (message?.type !== 'stream_event') messageCount++;

          switch (message?.type) {
            case 'stream_event': {
              // Raw API-stream event forwarded by includePartialMessages.
              // We don't extract anything from it (the final `assistant`
              // message arrives at content-block boundaries and is the
              // canonical source of text/tool_use). Its job here is to
              // be a HEARTBEAT — the act of receiving it already reset
              // the idle timer at line 343. We track the count so a
              // failed call can prove its watchdog was being fed.
              partialEventCount++;
              if (process.env.ARGUS_DEBUG_PARTIAL === '1' && partialEventCount === 1) {
                console.error(
                  `[provider] ${options.callName}: first stream_event received — partial-message keepalive is live`,
                );
              }
              break;
            }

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
                // Surface cache tokens if the agent SDK ever populates them.
                // Today this is usually undefined for OAuth-flow calls but
                // the field is reserved in the result shape. Normalize the
                // shared provider contract so input_tokens is total prompt
                // input and the cache counters remain subsets.
                const cacheCreationInputTokens =
                  typeof message.usage.cache_creation_input_tokens === 'number'
                    ? message.usage.cache_creation_input_tokens
                    : 0;
                const cacheReadInputTokens =
                  typeof message.usage.cache_read_input_tokens === 'number'
                    ? message.usage.cache_read_input_tokens
                    : 0;
                usage = {
                  input_tokens: (message.usage.input_tokens ?? 0) +
                    cacheCreationInputTokens + cacheReadInputTokens,
                  output_tokens: message.usage.output_tokens ?? 0,
                  ...(cacheCreationInputTokens > 0
                    ? { cache_creation_input_tokens: cacheCreationInputTokens }
                    : {}),
                  ...(cacheReadInputTokens > 0
                    ? { cache_read_input_tokens: cacheReadInputTokens }
                    : {}),
                };
              }

              if (message.subtype === 'success') {
                if (textParts.length === 0 && message.result) {
                  textParts.push(message.result);
                }
              } else {
                // Never let an SDK error termination surface as an empty
                // successful result — throw so it classifies as a typed
                // coverage failure.
                throw new AnthropicErrorTermination(
                  (message.subtype as string) ?? 'unknown_error',
                  stopReason,
                );
              }
              break;
            }

            default:
              break;
          }
        }
      } catch (innerErr) {
        // If our idle/hard-ceiling timer fired, surface that explicit reason
        // even if the iterator later threw AbortError as a cascade.
        if (timedOutReason && isAborted(innerErr)) {
          throw new Error(timedOutReason);
        }

        // Best-effort cleanup: abort + return on iterator. Some SDK paths
        // hold subprocess resources past Promise rejection; both signals
        // help ensure teardown.
        if (!abortController.signal.aborted) {
          abortController.abort();
        }
        try {
          await iterator.return?.(undefined);
        } catch {
          /* ignore cleanup error */
        }
        throw innerErr;
      }
    };

    // The Agent SDK exposes one query/session boundary but not each internal
    // API request. Account for that boundary explicitly as opaque instead of
    // pretending a multi-turn session is one known wire request.
    const abortController = new AbortController();
    const unlinkExternalAbort = linkAbortSignal(abortController, options.signal);
    try {
      await observeProviderRequest(
        options,
        {
          operation: 'claude-agent-sdk.query',
          visibility: 'opaque-sdk-session',
          opacityReason:
            'Claude Agent SDK does not expose per-wire request lifecycle callbacks',
        },
        () => consumeResult(abortController),
        () => ({
          providerRequestId: sessionId ?? undefined,
          usage,
          costUsd,
        }),
      );
      if (
        textParts.join('').trim().length === 0 &&
        toolCalls.length === 0 &&
        stopReason !== 'max_tokens'
      ) {
        throw new AnthropicErrorTermination('empty_success', stopReason);
      }
    } catch (err) {
      const errorMsg = errorMessage(err);
      if (spanId && tracer) {
        tracer.endSpan(spanId, {
          ...providerCorrelationAttributes(options),
          error: errorMsg,
        });
      }
      // Roadmap §2.1: thrown errors carry the typed classification.
      throw attachProviderFailure(err, this.classifyError(err, options.model));
    } finally {
      unlinkExternalAbort();
    }

    const durationMs = Date.now() - startMs;

    if (spanId && tracer) {
      tracer.endSpan(spanId, {
        ...providerCorrelationAttributes(options),
        model: options.model,
        effort: options.effort,
        requested_effort: options.effort,
        effective_effort: options.effort
          ? this.effectiveEffort(options.model, options.effort)
          : null,
        token_usage: usage,
        cost_usd: costUsd,
        stop_reason: stopReason,
        findings_count: toolCalls.filter(
          (t) => t.toolName === 'mcp__argus__report_finding',
        ).length,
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
