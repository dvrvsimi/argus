/**
 * Provider Abstraction Layer Types
 *
 * Defines interfaces for model providers (Anthropic, OpenAI, etc.)
 * allowing Argus to swap between providers at runtime.
 */

import type { Tracer } from '../trace/tracer.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import type { ProviderFailure } from './outcomes.js';
import type { InspectionSession } from '../inspection/inspection-session.js';
import type { ProviderDispatchAdmission } from './dispatch-admission.js';
import type { PromptBudgetDecision } from '../context/prompt-budget.js';

// Typed provider outcomes (roadmap §2.1–§2.3) live in outcomes.ts; types.ts
// remains the public face of the provider contract.
export type {
  ProviderFailureKind,
  RedactedProviderDiagnostics,
  ProviderFailure,
  ProviderAttempt,
  ProviderCallOutcome,
  CallIntent,
} from './outcomes.js';

// ─── Effort Levels ──────────────────────────────────────────────────────────

export type EffortLevel = 'low' | 'medium' | 'high' | 'xhigh' | 'max';

/** Replay safety of an in-process tool handler. Omitted metadata is unsafe. */
export type ToolEffect = 'read-only' | 'idempotent' | 'non-idempotent';

// ─── Tool Definitions ───────────────────────────────────────────────────────

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  /**
   * Whether replaying this handler is safe. Providers/runners MUST treat an
   * omitted value as `non-idempotent`; arbitrary handlers may commit state
   * before returning or throwing.
   */
  effect?: ToolEffect;
  handler: (args: Record<string, unknown>) => Promise<ToolResult>;
}

export interface ToolResult {
  /** Host-only query-correction metadata; never a claim of complete source coverage. */
  inspectionRecovery?: { key: string; state: 'retry' | 'resolved' };
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

/** Trusted call authority; never a model-supplied filesystem permission. */
export type CallInspectionAuthority =
  | { readonly mode: 'supplied-source-only' }
  | { readonly mode: 'brokered'; readonly session: InspectionSession };

/**
 * Minimal Anthropic-SDK-shaped client interface. A structural subset of the
 * real SDK's `messages.create`, used by the PoC generator (and historically the
 * legacy orchestrator) so callers can inject a mock client in tests. Relocated
 * here from the now-deleted legacy orchestrator.ts.
 */
export interface AnthropicLike {
  messages: {
    create(params: {
      model: string;
      max_tokens: number;
      system: string;
      messages: Array<{ role: string; content: string }>;
      tools?: Array<{ name: string; description: string; input_schema: Record<string, any> }>;
      tool_choice?: { type: string; name?: string };
    }): Promise<{
      content: Array<{ type: string; text?: string; name?: string; input?: Record<string, any> }>;
    }>;
  };
}

// ─── Model Call Options ─────────────────────────────────────────────────────

export interface ModelCallOptions {
  /** The prompt to send (usually contains code + instructions). */
  prompt: string;
  /**
   * Stable cacheable prefix for the user prompt. When supported by the
   * provider (claude-direct), the prefix is marked with Anthropic
   * cache_control:ephemeral and the variable tail flows in `prompt`.
   * Providers that don't expose cache_control on user prompts (e.g.,
   * anthropic via Claude Agent SDK) MUST join prefix + prompt back into
   * the single string they pass downstream, preserving total content.
   * See AgentCallOptions docstring for full provider-support table.
   */
  cacheableUserPrefix?: string;
  /** System prompt for this call. */
  systemPrompt: string;
  /** Which model to use (e.g., 'claude-sonnet-4-6', 'gpt-5'). */
  model: string;
  /** Identifier for this call (used in span names). */
  callName: string;
  /** Tool definitions to make available. */
  tools?: ToolDefinition[];
  /** Tools to auto-approve (e.g., 'mcp__argus__report_finding'). */
  allowedTools?: string[];
  /** Max turns for the agent loop. Default: 1 (single response). */
  maxTurns?: number;
  /** Runner-selected per-attempt role deadline; adapters may impose a smaller ceiling. */
  attemptTimeoutMs?: number;
  /** Legacy tool root; explicit inspection authority takes precedence. */
  cwd?: string;
  /** Explicit authority takes precedence over legacy cwd-based file tools. */
  inspection?: CallInspectionAuthority;
  /**
   * Corpus classification and scope for brokered Read/Grep/Glob. A bound
   * inspection session must match this policy; policy alone never grants
   * native filesystem authority. Undefined inspection retains legacy direct
   * adapter behavior for compatibility callers.
   */
  accessPolicy?: RepositoryAccessPolicy;
  /** Effort level for this call. */
  effort?: EffortLevel;
  /** Progress callback for long-running operations. */
  onProgress?: (phase: string, progress: number, message?: string) => void;
  /**
   * Content-free liveness heartbeat. Adapters invoke this on transport bytes,
   * stream events, and tool callbacks so orchestration can distinguish a
   * stalled call from slow legitimate work. It must never carry payloads.
   */
  onActivity?: () => void;
  /** Strict structured output contract for providers that support JSON schemas. */
  outputSchema?: Record<string, unknown>;

  /**
   * Named prompt components used only to build content-free provenance
   * manifests. Provider adapters receive these labels but must never transmit
   * them separately or persist their plaintext in telemetry.
   */
  promptComponents?: Readonly<Record<string, string>>;

  // ─── Provider-Specific Options (passed through, ignored if unsupported) ────

  /** Resume token/session ID for providers that support conversational reuse. */
  resume?: string;
  /** Per-call spend cap in USD for providers that support it. */
  maxBudgetUsd?: number;
  /** Provider-specific MCP server configurations. */
  mcpServers?: Record<string, unknown>;

  /** Abort the logical call and any active provider transport. */
  signal?: AbortSignal;

  /**
   * Runner-injected accounting context. Adapters use this only to expose
   * their real transport boundary; callers should not populate it directly.
   */
  providerRequestContext?: ProviderRequestContext;
}

// ─── Model Call Result ──────────────────────────────────────────────────────

export interface ToolCallRecord {
  toolName: string;
  input: Record<string, unknown>;
}

export interface ModelCallResult {
  /** The text response from the model. */
  text: string;
  /** Tool calls made during the response. */
  toolCalls: ToolCallRecord[];
  /** Cost of this call in USD. */
  costUsd: number;
  /** Token usage. */
  usage: {
    /** Total prompt input, including cache-created/read input when reported. */
    input_tokens: number;
    output_tokens: number;
    /** Cache counters are subsets of input_tokens, retained for economics. */
    cache_creation_input_tokens?: number;
    cache_read_input_tokens?: number;
  };
  /** Duration in milliseconds. */
  durationMs: number;
  /** How the call ended. */
  stopReason: string | null;
  /** Provider-specific session/container ID when available. */
  sessionId: string | null;
  /** Number of turns used. */
  numTurns: number;
  /** Provider diagnostic status when available. */
  providerStatus?: string | null;
  /** Provider-specific execution diagnostics. */
  diagnostics?: Record<string, unknown> | null;
}

export type ProviderRequestVisibility =
  | 'direct'
  | 'opaque-sdk-session'
  | 'opaque-cli-session'
  | 'unobserved-adapter-session';

/** One adapter-observable provider request nested under a runner attempt. */
export interface ProviderRequestRecord {
  requestId: string;
  callId: string;
  attemptId: string;
  routeReason: string;
  operation: string;
  visibility: ProviderRequestVisibility;
  /** Provider request/session identifier when the transport exposes one. */
  providerRequestId?: string;
  startedAt: string;
  durationMs: number;
  outcome: 'completed' | 'failed' | 'cancelled';
  usage?: ModelCallResult['usage'];
  costUsd?: number;
  /** Sanitized and bounded transport failure summary. */
  error?: string;
  /** Why exact wire-request cardinality is unavailable. */
  opacityReason?: string;
  /** Content-free admission of the actual serialized upstream request. */
  admission?: { payloadSha256: string; payloadBytes: number; budget: PromptBudgetDecision };
}

export interface ProviderRequestContext {
  callId: string;
  attemptId: string;
  routeReason: string;
  promptManifestId: string;
  record(request: ProviderRequestRecord): void;
  /** Runner-owned, single-use upstream dispatch grants for mediated transports. */
  dispatchAdmission?: ProviderDispatchAdmission;
}

// ─── Provider Interface ─────────────────────────────────────────────────────

export interface ModelProvider {
  /** Provider name (e.g., 'anthropic', 'openai'). */
  readonly name: string;

  /** Read-only local metadata, never requests or secret-bearing diagnostics.
   * True only when vendor model limits apply to the active endpoint/runtime. */
  contextCapacityTrusted?(model: string, role: ProviderRole): boolean;

  /**
   * Check if this provider supports the given model.
   * @param model Model identifier (e.g., 'claude-sonnet-4-6')
   */
  supportsModel(model: string): boolean;

  /**
   * Check if this provider supports effort levels.
   * Anthropic Claude supports effort; OpenAI only for o-series/GPT-5.
   */
  supportsEffort(): boolean;

  /**
   * Check if this provider supports built-in file tools (Read/Grep/Glob).
   * Only Anthropic SDK has these; others need custom implementations.
   */
  supportsBuiltInTools(): boolean;

  /** Provider-native default chosen only for a role-default call. */
  defaultModelForRole?(role: ProviderRole): string;

  /** Hard routing capability checks used by ProviderCallRunner. */
  supportsStructuredOutput?(): boolean;
  /** In-process ToolDefinition handlers supplied through ModelCallOptions.tools. */
  supportsCustomTools?(): boolean;
  /** Provider-native MCP server configuration supplied through mcpServers. */
  supportsMcpServers?(): boolean;
  supportsNativeFileInspection?(): boolean;
  supportsInspectionAuthority?(): boolean;
  /** True forbids fabricating an opaque request when no upstream dispatch occurred. */
  usesDispatchAdmission?(): boolean;

  /** Synchronous credential/binary preflight used for automatic routing. */
  isAvailable?(): boolean;
  /** Non-secret explanation when a transport is deliberately unavailable. */
  unavailabilityReason?(): string;

  /**
   * Provider-specific, side-effect-free configuration validation for a
   * selected model/role. Used before repository acquisition or model calls.
   */
  validateConfiguration?(model: string, role: ProviderRole): void;
  /** Offline asynchronous transport conformance; no live provider dispatch. */
  prepareConfiguration?(model: string, role: ProviderRole): Promise<void>;

  /**
   * Effective effort sent by this provider for one requested level/model.
   * `null` means the provider/model cannot apply an effort control. This is
   * recorded separately from the request so deliberate downgrades are visible.
   */
  effectiveEffort?(model: string, requested: EffortLevel): EffortLevel | null;

  /**
   * Execute a model call.
   * @param options Call configuration
   * @param tracer Optional tracer for span logging
   * @param parentSpanId Optional parent span for tracing
   */
  call(
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ModelCallResult>;

  /**
   * Classify an error thrown by `call()` into a typed ProviderFailure
   * (roadmap §2.1). Optional: the ProviderCallRunner falls back to the
   * generic classifier in outcomes.ts when a provider doesn't implement it.
   * Thrown errors SHOULD also carry `.providerFailure` (see
   * attachProviderFailure) so typed consumers can read the classification
   * directly off the error.
   */
  classifyError?(err: unknown, model: string): ProviderFailure;
}

// ─── Provider Role ──────────────────────────────────────────────────────────

export type ProviderRole = 'recon' | 'hunter' | 'meta_hunter' | 'falsifier' | 'validator';

// ─── Router Configuration ───────────────────────────────────────────────────

export type ProviderName = 'anthropic' | 'openai' | 'codex' | 'claude-direct' | 'kimi' | 'auto';
export type ConcreteProviderName = Exclude<ProviderName, 'auto'>;

export interface RouterConfig {
  /** Default provider for all roles. */
  defaultProvider: ProviderName;
  /** Per-role provider overrides. */
  providerOverrides?: Partial<Record<ProviderRole, ProviderName>>;
  /**
   * Roadmap §2.3: policy refusals are terminal by default. When explicitly
   * enabled, the runner forwards the same bounded task to a fallback provider
   * exactly once, preserving the original refusal in the attempt log.
   */
  refusalFallback?: boolean;
  /**
   * Exact provider used for the one refusal fallback and for unsalvaged
   * platform-filter failures. When omitted, the runner retains the legacy
   * best-available refusal policy. `auto` is not accepted because a pinned
   * fallback must be replayable and preflightable.
   */
  refusalFallbackProvider?: ConcreteProviderName;
  /**
   * Roadmap §2.3: explicit (strict) provider selection does not fall back to
   * another provider after a failure unless this is explicitly enabled.
   * Auto-mode calls may always fall back on fallback-eligible failures.
   */
  providerFallback?: boolean;
  /**
   * Exact provider used for fallback-eligible non-refusal failures. When set,
   * `providerFallback` is enabled and the runner must not substitute another
   * registered provider. This keeps routes such as Codex -> Kimi explicit.
   */
  providerFallbackProvider?: ConcreteProviderName;
  /**
   * Runner-level retry budget per provider. Adapter-internal retry loops are
   * disabled so every physical attempt is visible here.
   * The built-in default is 2; set 1 to disable same-provider retries.
   */
  maxAttemptsPerProvider?: number;
  /** Total recovery-route attempt budget for one logical call. Default: 1. */
  maxFallbackAttempts?: number;
  /** Audit-scoped coordinator wave parallelism for calls initially routed to each provider. */
  maxConcurrentAttemptsByProvider?: Partial<Record<ConcreteProviderName, number>>;
  /** Initial delay before a same-provider transient retry. Default: 5 seconds. */
  retryBaseDelayMs?: number;
  /** Upper bound for exponential backoff / Retry-After delays. Default: 60 seconds. */
  retryMaxDelayMs?: number;
  /** Total elapsed-time budget for same-provider retry waits. Default: 180 seconds. */
  retryMaxElapsedMs?: number;
  /** Symmetric jitter fraction applied to exponential delays. Default: 0.2. */
  retryJitterRatio?: number;
}
